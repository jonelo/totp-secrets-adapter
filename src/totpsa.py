#!/usr/bin/env python3

'''
Copyright (c) 2024-2026 Johann N. Löfflmann

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.


This adapter reads exported TOTP secrets and stores those by calling
the interface of a target authenticator that is running on your personal computer,
or converts them into another export format.

See also https://github.com/jonelo/totp-secrets-adapter

Supported sources:
- https://github.com/scito/extract_otp_secrets (json, csv)
- Apple Passwords (csv)
- https://docs.2fauth.app (json)
- otpauth URIs, one per line (e.g. the otpauth export of 2FAuth)
- https://bitwarden.com (unencrypted json, csv)

Supported targets:
- https://github.com/JeNeSuisPasDave/authenticator (cli+stdin)
- all formats of the supported sources
'''

import argparse
import contextlib
import csv
import json
import glob
import os
import re
import shutil
import sys
import subprocess
import tempfile
import uuid
from collections import Counter, namedtuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from getpass import getpass
from typing import Optional
from urllib.parse import parse_qs, quote, unquote, urlencode

__version__ = "2.1.1"

DEFAULT_AUTHENTICATOR = "authenticator"
AUTHENTICATOR_URL = "https://github.com/JeNeSuisPasDave/authenticator"
SUPPORTED_MAJOR_VERSION = 1
VERSION_PATTERN = re.compile(r"^authenticator version (\d+)\.(\d+)\.(\d+)")
DUMMY_ID = "dummy:dummy"
NO_DATA_FILE = "No data file was found"
# the authenticator always exits with 0, success can only be told by its output
ADD_OK = "OK"
DELETE_OK = "Deleted 1 configuration."
WRONG_PASSPHRASE = "Passphrase is incorrect"
PROMPTS = re.compile(r"(Enter|Confirm) (passphrase|shared secret): ")

SOURCE_APPLE = "apple-passwords"
SOURCE_EXTRACT_JSON = "extract-otp-secrets-json"
SOURCE_EXTRACT_CSV = "extract-otp-secrets-csv"
SOURCE_2FAUTH_JSON = "2fauth-json"
SOURCE_OTPAUTH = "otpauth-uris"
SOURCE_BITWARDEN_JSON = "bitwarden-json"
SOURCE_BITWARDEN_CSV = "bitwarden-csv"
TARGET_AUTHENTICATOR = "authenticator"
BITWARDEN_FORMATS = (SOURCE_BITWARDEN_JSON, SOURCE_BITWARDEN_CSV)
SOURCES = (SOURCE_APPLE, SOURCE_EXTRACT_JSON, SOURCE_EXTRACT_CSV,
           SOURCE_2FAUTH_JSON, SOURCE_OTPAUTH) + BITWARDEN_FORMATS
TARGETS = (TARGET_AUTHENTICATOR,) + SOURCES

EXTRACT_FIELDS = ("name", "secret", "issuer", "type", "counter", "url")
EXTRACT_REQUIRED = ("issuer", "name", "secret")
APPLE_FIELDS = ("Title", "URL", "Username", "Password", "Notes", "OTPAuth")
APPLE_REQUIRED = ("Title", "OTPAuth")
APPLE_PASS_THROUGH = APPLE_FIELDS[:-1]   # everything except OTPAuth
# 2FAuth only recognizes an export whose "app" starts with "2fauth_"
TWOFAUTH_APP_PREFIX = "2fauth_"
TWOFAUTH_APP = TWOFAUTH_APP_PREFIX + "totp-secrets-adapter"
TWOFAUTH_REQUIRED = ("otp_type", "account", "service", "secret")
TWOFAUTH_NULLABLE = ("service",)
TWOFAUTH_TYPES = {"totp": "totp", "hotp": "hotp", "steamtotp": "steam"}
TWOFAUTH_PASS_THROUGH = ("icon", "icon_mime", "icon_file", "legacy_uri")
# groups: type, label, query; "#" has no special meaning, see is_well_encoded()
OTPAUTH_URL = re.compile(r"otpauth://(totp|hotp|steam)(?:/([^?]*))?(?:\?(.*))?",
                         re.IGNORECASE | re.DOTALL)
# 2FAuth only imports a text file if every line starts like this
OTPAUTH_LINE = re.compile(r"^otpauth://(totp|hotp|steam)/", re.IGNORECASE)
# the header of the current export; importers find the columns by their names
BITWARDEN_FIELDS = ("folder", "favorite", "type", "name", "notes", "fields", "reprompt",
                    "archivedDate",
                    "login_uri", "login_username", "login_password", "login_totp")
BITWARDEN_REQUIRED = ("type", "name", "login_totp")
BITWARDEN_LOGIN = "login"       # value of the column "type" in the CSV format
BITWARDEN_LOGIN_TYPE = 1        # value of "type" in the JSON format
# the fields of a Bitwarden entry that are kept (OtpRecord.bitwarden)
BITWARDEN_PASS_THROUGH = ("name", "notes", "username", "password", "uris",
                          "folder", "favorite", "reprompt", "archived")
CUSTOM_FIELDS = "custom fields"
# Bitwarden stores Steam Guard secrets as steam://<secret>
STEAM_SCHEME = "steam://"
STEAM_ISSUER = "steam"           # in lower case

OTP_TYPES = ("totp", "hotp", "steam")
EXTRACT_TYPES = ("totp", "hotp")
TYPE_NAMES = {"totp": "time-based (TOTP)", "hotp": "counter-based (HOTP)",
              "steam": "Steam Guard"}
SUPPORTED_TYPES = {
    TARGET_AUTHENTICATOR: ("totp", "hotp"),
    SOURCE_APPLE: ("totp",),
    SOURCE_EXTRACT_JSON: EXTRACT_TYPES,
    SOURCE_EXTRACT_CSV: EXTRACT_TYPES,
    SOURCE_2FAUTH_JSON: OTP_TYPES,
    SOURCE_OTPAUTH: OTP_TYPES,
    SOURCE_BITWARDEN_JSON: ("totp", "steam"),
    SOURCE_BITWARDEN_CSV: ("totp", "steam"),
}
DEFAULT_DIGITS = 6
STEAM_DIGITS = 5
DEFAULT_PERIOD = 30
DEFAULT_ALGORITHM = "SHA1"


class InputError(Exception):
    '''Invalid input; the message describes the problem.'''


@dataclass
class OtpRecord:
    '''One OTP secret in the normalized form that all readers produce and all
    writers consume.

    Attributes:
        issuer: name of the service, may be empty.
        name: account name.
        secret: base32 encoded shared secret.
        type: one of OTP_TYPES ("totp", "hotp", "steam").
        counter: counter of a HOTP record, None for the other types.
        digits: number of digits of a password.
        period: validity of a TOTP password in seconds.
        algorithm: hash algorithm in upper case, e.g. "SHA1".
        otpauth: the original otpauth URL of the source, written back verbatim
            by the writers (see otpauth_url()); None if the source had none.
        apple: the columns APPLE_PASS_THROUGH of an Apple Passwords entry,
            None for other sources.
        twofauth: the fields TWOFAUTH_PASS_THROUGH of a 2FAuth entry, None for
            other sources.
        bitwarden: the fields BITWARDEN_PASS_THROUGH of a Bitwarden entry in a
            form that does not depend on CSV or JSON (uris is a list of str,
            folder a str, favorite a bool, reprompt an int, archived the
            archivedDate as str or None), None for other sources.
    '''
    issuer: str
    name: str
    secret: str
    type: str = "totp"
    counter: Optional[int] = None
    digits: int = DEFAULT_DIGITS
    period: int = DEFAULT_PERIOD
    algorithm: str = DEFAULT_ALGORITHM
    # data of the source that is written back unchanged if the target has a
    # place for it; not part of the OTP data, so not compared
    otpauth: Optional[str] = field(default=None, compare=False)
    apple: Optional[dict] = field(default=None, compare=False)
    twofauth: Optional[dict] = field(default=None, compare=False)
    bitwarden: Optional[dict] = field(default=None, compare=False)

    @property
    def id(self):
        '''The identifier of the record in messages and in the authenticator.

        Returns:
            "issuer:name" as str.
        '''
        return f"{self.issuer}:{self.name}"


def parse_args():
    '''Parses and checks the command line arguments.

    Returns:
        argparse.Namespace with files, source (None if not given), target,
        output (the file of --output or --output-overwrite, None for target
        authenticator), overwrite (True for --output-overwrite) and
        authenticator (None if not given).

    Raises:
        SystemExit: exit code 0 after --help or --version; exit code 2 if no
            file is given or the options are invalid or do not fit the target.
    '''
    parser = argparse.ArgumentParser(
        description="Reads exported TOTP secrets and stores them in Dave's "
                    "authenticator,\nor converts them into another format.",
        epilog="examples:\n"
               "  %(prog)s *.json\n"
               "  %(prog)s --authenticator "
               "~/.venvs/authenticator/bin/authenticator *.json\n"
               "  %(prog)s --target apple-passwords --output apple.csv *.json\n"
               "  %(prog)s --source apple-passwords --target "
               "extract-otp-secrets-json --output otp.json Passwords.csv\n"
               "  %(prog)s -s apple-passwords -t extract-otp-secrets-csv "
               "-o otp.csv Passwords.csv\n"
               "  %(prog)s -t 2fauth-json -O 2fauth_import.json 2fauth_export_otpauth.txt\n"
               "  %(prog)s -t bitwarden-json -o bitwarden.json Passwords.csv",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "-v", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "files", nargs="*", metavar="file",
        help="exported secrets; wildcards (* and ?) are expanded "
             "by the script if the shell does not do it")
    parser.add_argument(
        "-s", "--source", choices=SOURCES, metavar="FORMAT",
        help=f"format of the input files: {', '.join(SOURCES)} (default: "
             "detected from the file extension and the CSV header)")
    parser.add_argument(
        "-t", "--target", choices=TARGETS, metavar="TARGET", default=TARGET_AUTHENTICATOR,
        help=f"where the secrets go: {', '.join(TARGETS)} "
             f"(default: {TARGET_AUTHENTICATOR})")
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "-o", "--output", metavar="FILE",
        help="output file for the targets other than authenticator; "
             "an existing file is never overwritten")
    output.add_argument(
        "-O", "--output-overwrite", metavar="FILE",
        help="like --output, but an existing file is overwritten")
    parser.add_argument(
        "-a", "--authenticator", metavar="PATH",
        help="path or name of Dave's authenticator executable "
             f"(default: {DEFAULT_AUTHENTICATOR} from PATH)")
    args = parser.parse_args()
    if not args.files:
        parser.print_usage()
        sys.exit(2)
    args.overwrite = args.output_overwrite is not None
    args.output = args.output or args.output_overwrite
    if args.target == TARGET_AUTHENTICATOR:
        if args.output is not None:
            parser.error("--output and --output-overwrite are not allowed with "
                         f"--target {TARGET_AUTHENTICATOR}")
    else:
        if args.output is None:
            parser.error(f"--output or --output-overwrite is required with --target {args.target}")
        if args.authenticator is not None:
            parser.error(f"--authenticator is only allowed with --target {TARGET_AUTHENTICATOR}")
    return args


def collect_files(args):
    '''Returns the input files and expands wildcards.

    The script expands wildcards itself, because not all shells perform
    globbing before they pass the arguments to the script. The matches of a
    pattern are sorted, because the first file determines the line ending of
    the output. A pattern that matches no file is reported with a warning.

    Args:
        args: list of file names and patterns with * or ?, as given on the
            command line.

    Returns:
        list of file names; names of existing files and entries without
        wildcards are passed unchanged, the latter even if the file does not
        exist. Empty if only non-matching patterns were given.
    '''
    secret_files = []
    for entry in args:
        if ("*" in entry or "?" in entry) and not os.path.exists(entry):
            files = sorted(glob.glob(entry))
            if not files:
                print(f"Warning: {entry} does not match any file.")
            secret_files.extend(files)
        else:
            secret_files.append(entry)
    return secret_files


# ---------------------------------------------------------------- otpauth URLs

def default_digits(otp_type):
    '''Returns the default number of digits of an OTP type.

    Args:
        otp_type: one of OTP_TYPES.

    Returns:
        STEAM_DIGITS (5) for "steam", DEFAULT_DIGITS (6) otherwise.
    '''
    return STEAM_DIGITS if otp_type == "steam" else DEFAULT_DIGITS


def parse_int(value, what, minimum):
    '''Converts a value to an int with a lower bound.

    Args:
        value: str or int to convert; None is reported as not a number.
        what: name of the value for the error messages, e.g. "counter".
        minimum: smallest allowed number.

    Returns:
        The number as int.

    Raises:
        InputError: value is not a number or is smaller than minimum.
    '''
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise InputError(f"{what} is not a number: {value}")
    if number < minimum:
        raise InputError(f"{what} must be at least {minimum}: {value}")
    return number


def is_well_encoded(url):
    '''Tells whether the reserved characters in an otpauth URL are encoded.

    2FAuth decodes the URLs of its otpauth export, so a "#" or "&" in a name is
    not distinguishable from a delimiter anymore, and other programs misread
    the URL.

    Args:
        url: otpauth URL as str.

    Returns:
        False if the URL contains a "#" or a query field without "=" (the rest
        of a value with "&"), True otherwise.
    '''
    query = url.partition("?")[2]
    return "#" not in url and all("=" in part for part in query.split("&") if part)


def split_label(label):
    '''Splits the label of an otpauth URL into issuer and account.

    An encoded colon (%3A) only separates them if there is no literal one,
    otherwise it is part of the issuer or the account.

    Args:
        label: label as str, still encoded.

    Returns:
        tuple (issuer, account) of decoded str; issuer is "" if there is none.
    '''
    if ":" in label:
        parts = [unquote(part) for part in label.split(":", 1)]
    else:
        parts = unquote(label).split(":", 1)
    issuer, account = parts if len(parts) == 2 else ("", parts[0])
    return issuer.strip(), account.strip()


def parse_otpauth(url):
    '''Splits an otpauth URL (Key Uri Format) into its parts.

    Missing optional parameters get their defaults (digits depend on the type).
    An issuer parameter that is cut off at a "&" that is not encoded (see
    is_well_encoded()) is completed from the label.

    Args:
        url: otpauth URL as str, e.g. "otpauth://totp/Issuer:alice?secret=...".

    Returns:
        dict with the keys type (lower case), label_issuer (issuer part of the
        label, "" if there is none), account, secret, issuer (the issuer
        parameter, "" if missing), counter (int for HOTP, None otherwise),
        digits, period and algorithm (upper case).

    Raises:
        InputError: the URL is not an otpauth URL of a type in OTP_TYPES, has
            no secret, a HOTP URL has no valid counter, or digits or period are
            not positive numbers. The message never contains the URL, because
            the URL contains the secret.
    '''
    match = OTPAUTH_URL.fullmatch(url.strip())
    if match is None:
        raise InputError(f"not an otpauth URL of a supported type ({', '.join(OTP_TYPES)})")
    otp_type = match.group(1).lower()
    label_issuer, account = split_label((match.group(2) or "").lstrip("/"))
    params = {key.lower(): values[0] for key, values in parse_qs(match.group(3) or "").items()}
    if not params.get("secret", "").strip():
        raise InputError("the otpauth URL has no secret")
    issuer = params.get("issuer", "")
    if label_issuer.startswith(f"{issuer}&") and not is_well_encoded(url):
        issuer = label_issuer
    parts = {
        "type": otp_type,
        "label_issuer": label_issuer,
        "account": account,
        "secret": params["secret"],
        "issuer": issuer,
        "counter": None,
        "digits": parse_int(params.get("digits", default_digits(otp_type)), "digits", 1),
        "period": parse_int(params.get("period", DEFAULT_PERIOD), "period", 1),
        "algorithm": params.get("algorithm", DEFAULT_ALGORITHM).upper(),
    }
    if otp_type == "hotp":
        parts["counter"] = parse_int(params.get("counter"), "counter", 0)
    return parts


def build_otpauth(record):
    '''Builds the otpauth URL of a record.

    Optional parameters are only included if they differ from their defaults;
    the counter is always included for HOTP, the period never.

    Args:
        record: OtpRecord.

    Returns:
        otpauth URL as str, e.g. "otpauth://totp/Issuer:alice?secret=...&issuer=Issuer".
    '''
    label = quote(record.name, safe="@")
    if record.issuer:
        label = f"{quote(record.issuer, safe='@')}:{label}"
    params = {"secret": record.secret}
    if record.issuer:
        params["issuer"] = record.issuer
    if record.type == "hotp":
        params["counter"] = record.counter
    if record.algorithm != DEFAULT_ALGORITHM:
        params["algorithm"] = record.algorithm
    if record.digits != default_digits(record.type):
        params["digits"] = record.digits
    if record.type != "hotp" and record.period != DEFAULT_PERIOD:
        params["period"] = record.period
    return f"otpauth://{record.type}/{label}?{urlencode(params, quote_via=quote)}"


def otpauth_url(record):
    '''Returns the otpauth URL of a record for the writers.

    Args:
        record: OtpRecord.

    Returns:
        the original otpauth URL if there is one and other programs can read it
        (see is_well_encoded()), a newly built one otherwise.
    '''
    if record.otpauth and is_well_encoded(record.otpauth):
        return record.otpauth
    return build_otpauth(record)


# ---------------------------------------------------------------- sources

def require_fields(fields, required, nullable=()):
    '''Makes sure that a record of a source has all fields that are needed.

    Args:
        fields: dict with the fields of the record.
        required: names of the required fields, including "secret".
        nullable: names of the required fields that may be None.

    Raises:
        InputError: a required field is missing or None, or the secret is blank.
    '''
    missing = [key for key in required
               if key not in fields or (fields[key] is None and key not in nullable)
               or (key == "secret" and not str(fields[key]).strip())]
    if missing:
        raise InputError(f"lacks {', '.join(missing)}")


def record_from_extract(fields):
    '''Creates a record from the fields of extract_otp_secrets (json or csv).

    Digits, period and algorithm are only part of the otpauth URL in the field
    url; an invalid url is ignored with a warning and the defaults are used.

    Args:
        fields: dict with the keys of EXTRACT_FIELDS; issuer, name and secret
            are required, type defaults to "totp".

    Returns:
        OtpRecord; otpauth is set to the url if it is valid.

    Raises:
        InputError: a required field is missing (see require_fields()), the
            type is not in EXTRACT_TYPES, or a HOTP record has no valid counter.
    '''
    require_fields(fields, EXTRACT_REQUIRED)
    otp_type = str(fields.get("type") or "totp").lower()
    if otp_type not in EXTRACT_TYPES:
        raise InputError(f"type {otp_type} is not supported")
    record = OtpRecord(issuer=str(fields["issuer"]), name=str(fields["name"]),
                       secret=str(fields["secret"]), type=otp_type)
    if otp_type == "hotp":
        record.counter = parse_int(fields.get("counter"), "counter", 0)
    # digits, period and algorithm are only part of the otpauth URL
    url = fields.get("url")
    if url:
        try:
            parts = parse_otpauth(str(url))
        except InputError as e:
            print(f"Warning: {record.id}: url ignored ({e})")
        else:
            record.digits = parts["digits"]
            record.period = parts["period"]
            record.algorithm = parts["algorithm"]
            record.otpauth = str(url)
    return record


def read_json(secret_file):
    '''Reads a JSON file (UTF-8, with or without BOM).

    Args:
        secret_file: path of the file.

    Returns:
        The decoded JSON value (list, dict, ...).

    Raises:
        InputError: the file is not valid UTF-8 or not valid JSON.
        OSError: the file cannot be opened or read.
    '''
    try:
        with open(secret_file, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise InputError(f"not a valid JSON file ({e})")


def is_2fauth_export(data):
    '''Tells whether decoded JSON data looks like a 2FAuth export.

    Args:
        data: the decoded JSON value of a file.

    Returns:
        True if data is a dict whose "app" starts with "2fauth_" and whose
        "data" is a list, False otherwise.
    '''
    return (isinstance(data, dict) and isinstance(data.get("data"), list)
            and str(data.get("app", "")).startswith(TWOFAUTH_APP_PREFIX))


def read_extract_json(secret_file, errors):
    '''Reads the JSON export of extract_otp_secrets (a list of objects).

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: record #<n> <problem>" is appended
            to for each invalid record; the other records are still read.

    Returns:
        list of OtpRecord of the valid records.

    Raises:
        InputError: the file is no valid JSON or does not contain a list.
        OSError: the file cannot be opened or read.
    '''
    data = read_json(secret_file)
    if not isinstance(data, list):
        raise InputError("expected a list of records")
    records = []
    for index, fields in enumerate(data, start=1):
        try:
            if not isinstance(fields, dict):
                raise InputError("is not an object")
            records.append(record_from_extract(fields))
        except InputError as e:
            errors.append(f"{secret_file}: record #{index} {e}")
    return records


def read_csv_rows(secret_file):
    '''Reads a CSV file (UTF-8, with or without BOM) with a header line.

    Args:
        secret_file: path of the file.

    Returns:
        tuple (header, rows): header is the list of column names (empty for an
        empty file), rows is a list of tuples (line number, fields): fields is
        a dict that maps the column names to the values of a row, line number
        is the last line of the row, as values may contain line breaks.

    Raises:
        InputError: the file is not valid UTF-8 or not valid CSV.
        OSError: the file cannot be opened or read.
    '''
    try:
        with open(secret_file, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            return reader.fieldnames or [], [(reader.line_num, fields) for fields in reader]
    except (csv.Error, UnicodeDecodeError) as e:
        raise InputError(f"not a valid CSV file ({e})")


def read_extract_csv(secret_file, errors):
    '''Reads the CSV export of extract_otp_secrets.

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: line <n> <problem>" is appended to
            for each invalid line; the other lines are still read.

    Returns:
        list of OtpRecord of the valid lines.

    Raises:
        InputError: the file is no valid CSV or its header is not exactly
            EXTRACT_FIELDS.
        OSError: the file cannot be opened or read.
    '''
    header, rows = read_csv_rows(secret_file)
    if tuple(header) != EXTRACT_FIELDS:
        raise InputError(f"the first line must be {','.join(EXTRACT_FIELDS)}")
    records = []
    for line_number, fields in rows:
        try:
            records.append(record_from_extract(fields))
        except InputError as e:
            errors.append(f"{secret_file}: line {line_number} {e}")
    return records


def read_apple_passwords(secret_file, errors):
    '''Reads a CSV export of Apple Passwords.

    Entries without OTPAuth are skipped and only counted in a message. Title
    and Username are the fallbacks for issuer and name if the otpauth URL has
    none; the columns APPLE_PASS_THROUGH are kept in OtpRecord.apple.

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: line <n> <problem>" is appended to
            for each invalid otpauth URL; the other lines are still read.

    Returns:
        list of OtpRecord of the entries with a valid one-time password.

    Raises:
        InputError: the file is no valid CSV or lacks a column of APPLE_REQUIRED.
        OSError: the file cannot be opened or read.
    '''
    header, rows = read_csv_rows(secret_file)
    missing = [key for key in APPLE_REQUIRED if key not in header]
    if missing:
        raise InputError(f"not an Apple Passwords export (column {', '.join(missing)} missing)")
    records = []
    without_otp = 0
    for line_number, fields in rows:
        url = (fields.get("OTPAuth") or "").strip()
        if not url:
            without_otp += 1
            continue
        try:
            parts = parse_otpauth(url)
        except InputError as e:
            errors.append(f"{secret_file}: line {line_number} {e}")
            continue
        records.append(record_from_otpauth(
            parts, fields["OTPAuth"], fields.get("Title") or "", fields.get("Username") or "",
            apple={key: fields.get(key) or "" for key in APPLE_PASS_THROUGH}))
    report_without_otp(secret_file, without_otp)
    return records


def report_without_otp(secret_file, without_otp):
    '''Prints how many entries of a file were skipped because they have no
    one-time password.

    Args:
        secret_file: path of the file.
        without_otp: number of skipped entries; nothing is printed for 0.
    '''
    if without_otp:
        entries = "entry" if without_otp == 1 else "entries"
        print(f"{secret_file}: {without_otp} {entries} without a one-time password skipped")


def read_2fauth_json(secret_file, errors):
    '''Reads the JSON export of 2FAuth.

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: record #<n> <problem>" is appended
            to for each invalid item of "data"; the other items are still read.

    Returns:
        list of OtpRecord of the valid items.

    Raises:
        InputError: the file is no valid JSON or no 2FAuth export
            (see is_2fauth_export()).
        OSError: the file cannot be opened or read.
    '''
    data = read_json(secret_file)
    if not is_2fauth_export(data):
        raise InputError(f"not a 2FAuth export (an object with \"app\": "
                         f"\"{TWOFAUTH_APP_PREFIX}...\" and \"data\" is expected)")
    records = []
    for index, item in enumerate(data["data"], start=1):
        try:
            records.append(record_from_2fauth(item))
        except InputError as e:
            errors.append(f"{secret_file}: record #{index} {e}")
    return records


def record_from_2fauth(item):
    '''Creates a record from an item of the "data" list of a 2FAuth export.

    The fields TWOFAUTH_PASS_THROUGH (icon data and legacy_uri) are kept in
    OtpRecord.twofauth; legacy_uri may be stale and is therefore not used for
    the OTP data.

    Args:
        item: dict with at least the keys of TWOFAUTH_REQUIRED, those of
            TWOFAUTH_NULLABLE may be None; digits, algorithm, period and
            counter are optional.

    Returns:
        OtpRecord; missing digits, period and algorithm get their defaults, a
        missing HOTP counter becomes 0.

    Raises:
        InputError: item is no dict, a required field is missing (see
            require_fields()), the otp_type is not in TWOFAUTH_TYPES, or digits,
            period or counter are invalid.
    '''
    if not isinstance(item, dict):
        raise InputError("is not an object")
    require_fields(item, TWOFAUTH_REQUIRED, TWOFAUTH_NULLABLE)
    otp_type = TWOFAUTH_TYPES.get(str(item["otp_type"]).lower())
    if otp_type is None:
        raise InputError(f"otp_type {item['otp_type']} is not supported")
    record = OtpRecord(
        issuer=str(item["service"] or ""), name=str(item["account"]),
        secret=str(item["secret"]), type=otp_type,
        digits=default_digits(otp_type),
        algorithm=str(item.get("algorithm") or DEFAULT_ALGORITHM).upper(),
        twofauth={key: item.get(key) for key in TWOFAUTH_PASS_THROUGH})
    if item.get("digits") is not None:
        record.digits = parse_int(item["digits"], "digits", 1)
    if otp_type == "hotp":
        record.counter = parse_int(item.get("counter") or 0, "counter", 0)
    elif item.get("period") is not None:
        record.period = parse_int(item["period"], "period", 1)
    return record


def read_otpauth_uris(secret_file, errors):
    '''Reads a text file with one otpauth URI per line; empty lines are ignored.

    2FAuth writes its Steam Guard accounts as TOTP with 5 digits and the issuer
    "Steam"; they become records of the type "steam".

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: line <n> <problem>" is appended to
            for each invalid URI; the other lines are still read.

    Returns:
        list of OtpRecord of the valid URIs.

    Raises:
        InputError: the file is not valid UTF-8.
        OSError: the file cannot be opened or read.
    '''
    try:
        with open(secret_file, "r", encoding="utf-8-sig", newline="") as f:
            lines = f.read().splitlines()
    except UnicodeDecodeError as e:
        raise InputError(f"not a text file ({e})")
    records = []
    for line_number, line in enumerate(lines, start=1):
        uri = line.strip()
        if not uri:
            continue
        try:
            record = record_from_otpauth(parse_otpauth(uri), uri)
        except InputError as e:
            errors.append(f"{secret_file}: line {line_number} {e}")
            continue
        if (record.type == "totp" and record.issuer.lower() == STEAM_ISSUER
                and record.digits == STEAM_DIGITS):
            record.type = "steam"
        records.append(record)
    return records


def record_from_otpauth(parts, otpauth, issuer_fallback="", name_fallback="", **pass_through):
    '''Creates a record from the parts of an otpauth URL.

    The URL itself is kept to be written back unchanged.

    Args:
        parts: dict returned by parse_otpauth().
        otpauth: the otpauth URL the parts come from, stored in OtpRecord.otpauth.
        issuer_fallback: issuer if the URL has neither an issuer parameter nor
            an issuer in its label.
        name_fallback: name if the URL has no account in its label.
        **pass_through: further OtpRecord fields, i.e. apple, twofauth or
            bitwarden.

    Returns:
        OtpRecord.
    '''
    return OtpRecord(
        issuer=parts["issuer"] or parts["label_issuer"] or issuer_fallback,
        name=parts["account"] or name_fallback,
        secret=parts["secret"], type=parts["type"], counter=parts["counter"],
        digits=parts["digits"], period=parts["period"],
        algorithm=parts["algorithm"], otpauth=otpauth, **pass_through)


def parse_bitwarden_totp(value):
    '''Splits the one-time password field of a Bitwarden entry into its parts.

    Bitwarden accepts an otpauth URL, steam://<secret> for Steam Guard, or the
    bare base32 secret of a TOTP with the default parameters. A bare secret
    is normalized to upper case without blanks.

    Args:
        value: content of login_totp (CSV) or login.totp (JSON) as str.

    Returns:
        tuple (parts, otpauth): parts is a dict like the one parse_otpauth()
        returns, otpauth is the value if it is an otpauth URL, None otherwise.

    Raises:
        InputError: the otpauth URL is invalid or the secret is empty.
    '''
    value = value.strip()
    if value.lower().startswith("otpauth://"):
        return parse_otpauth(value), value
    otp_type = "totp"
    if value.lower().startswith(STEAM_SCHEME):
        otp_type = "steam"
        value = value[len(STEAM_SCHEME):]
    secret = "".join(value.split()).upper()
    if not secret:
        raise InputError("the one-time password has no secret")
    return {"type": otp_type, "label_issuer": "", "account": "", "secret": secret,
            "issuer": "", "counter": None, "digits": default_digits(otp_type),
            "period": DEFAULT_PERIOD, "algorithm": DEFAULT_ALGORITHM}, None


def record_from_bitwarden(entry, totp):
    '''Creates a record from a Bitwarden entry.

    The name and the username of the entry are the fallbacks for issuer and
    name if the one-time password has none.

    Args:
        entry: dict with the keys of BITWARDEN_PASS_THROUGH, stored in
            OtpRecord.bitwarden.
        totp: the one-time password field (see parse_bitwarden_totp()).

    Returns:
        OtpRecord; otpauth is only set if totp is an otpauth URL.

    Raises:
        InputError: totp is invalid.
    '''
    parts, otpauth = parse_bitwarden_totp(totp)
    return record_from_otpauth(parts, otpauth, entry["name"], entry["username"],
                               bitwarden=entry)


def lost_bitwarden_data(item):
    '''Tells which data of a login in a Bitwarden JSON export is not kept.

    Args:
        item: dict of the login, an element of "items".

    Returns:
        list of str that describe the data, empty if everything is kept.
    '''
    login = item["login"]
    lost = []
    if item.get("fields"):
        lost.append(CUSTOM_FIELDS)
    if login.get("fido2Credentials"):
        lost.append("passkeys")
    if item.get("passwordHistory"):
        lost.append("password history")
    if any(uri.get("match") is not None for uri in bitwarden_uris(login)):
        lost.append("URI match settings")
    return lost


def warn_about_lost_data(secret_file, lost):
    '''Warns about the data of Bitwarden entries that is not kept.

    Args:
        secret_file: path of the file.
        lost: collections.Counter that maps the description of the data, e.g.
            CUSTOM_FIELDS, to the number of entries that have it.
    '''
    for what, count in lost.items():
        entries = "entry" if count == 1 else "entries"
        print(f"Warning: {secret_file}: the {what} of {count} {entries} are not kept.")


def read_bitwarden_csv(secret_file, errors):
    '''Reads the CSV export of Bitwarden (individual vault).

    Entries that are no login or have no one-time password are skipped and
    only counted in a message; custom fields are not kept.

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: line <n> <problem>" is appended to
            for each invalid one-time password; the other lines are still read.

    Returns:
        list of OtpRecord of the entries with a valid one-time password.

    Raises:
        InputError: the file is no valid CSV or lacks a column of
            BITWARDEN_REQUIRED.
        OSError: the file cannot be opened or read.
    '''
    header, rows = read_csv_rows(secret_file)
    missing = [key for key in BITWARDEN_REQUIRED if key not in header]
    if missing:
        raise InputError(f"not a Bitwarden export (column {', '.join(missing)} missing)")
    records = []
    without_otp = 0
    lost = Counter()
    for line_number, fields in rows:
        totp = (fields.get("login_totp") or "").strip()
        if fields.get("type") != BITWARDEN_LOGIN or not totp:
            without_otp += 1
            continue
        if (fields.get("fields") or "").strip():
            lost[CUSTOM_FIELDS] += 1
        entry = {
            "name": fields.get("name") or "",
            "notes": fields.get("notes") or "",
            "username": fields.get("login_username") or "",
            "password": fields.get("login_password") or "",
            "uris": [uri.strip() for uri in (fields.get("login_uri") or "").split(",")
                     if uri.strip()],
            "folder": fields.get("folder") or "",
            "favorite": fields.get("favorite") == "1",
            "reprompt": 1 if fields.get("reprompt") == "1" else 0,
            "archived": fields.get("archivedDate") or None,
        }
        try:
            records.append(record_from_bitwarden(entry, totp))
        except InputError as e:
            errors.append(f"{secret_file}: line {line_number} {e}")
    report_without_otp(secret_file, without_otp)
    warn_about_lost_data(secret_file, lost)
    return records


def is_bitwarden_export(data):
    '''Tells whether decoded JSON data looks like a Bitwarden export.

    Encrypted exports count as well, so that they are reported as such.

    Args:
        data: the decoded JSON value of a file.

    Returns:
        True if data is a dict with a list "items" or with "encrypted": true,
        False otherwise.
    '''
    return isinstance(data, dict) and (isinstance(data.get("items"), list)
                                       or data.get("encrypted") is True)


def bitwarden_uris(login):
    '''Returns the URIs of a login in a Bitwarden JSON export.

    Args:
        login: dict, the value of "login" of an item.

    Returns:
        list of the dicts in "uris" that have a "uri"; empty if there are none.
    '''
    uris = login.get("uris")
    if not isinstance(uris, list):
        return []
    return [uri for uri in uris if isinstance(uri, dict) and uri.get("uri")]


def read_bitwarden_json(secret_file, errors):
    '''Reads the unencrypted JSON export of Bitwarden.

    Items that are no login or have no one-time password are skipped and only
    counted in a message; a warning names the data that is not kept (see
    lost_bitwarden_data()).

    Args:
        secret_file: path of the file.
        errors: list that a message "<file>: record #<n> <problem>" is appended
            to for each invalid item; the other items are still read.

    Returns:
        list of OtpRecord of the items with a valid one-time password.

    Raises:
        InputError: the file is no valid JSON, an encrypted export or no
            Bitwarden export (see is_bitwarden_export()).
        OSError: the file cannot be opened or read.
    '''
    data = read_json(secret_file)
    if not is_bitwarden_export(data):
        raise InputError("not a Bitwarden export (an object with \"items\" is expected)")
    if data.get("encrypted") is True:
        raise InputError("an encrypted Bitwarden export cannot be read, "
                         "please export the vault as .json without encryption")
    folders = {folder.get("id"): folder.get("name") or ""
               for folder in data.get("folders") or [] if isinstance(folder, dict)}
    records = []
    without_otp = 0
    lost = Counter()
    for index, item in enumerate(data["items"], start=1):
        if not isinstance(item, dict):
            errors.append(f"{secret_file}: record #{index} is not an object")
            continue
        login = item.get("login")
        totp = login.get("totp") if isinstance(login, dict) else None
        if (item.get("type") != BITWARDEN_LOGIN_TYPE or not isinstance(totp, str)
                or not totp.strip()):
            without_otp += 1
            continue
        lost.update(lost_bitwarden_data(item))
        entry = {
            "name": str(item.get("name") or ""),
            "notes": str(item.get("notes") or ""),
            "username": str(login.get("username") or ""),
            "password": str(login.get("password") or ""),
            "uris": [str(uri["uri"]) for uri in bitwarden_uris(login)],
            "folder": folders.get(item.get("folderId"), "") if item.get("folderId") else "",
            "favorite": item.get("favorite") is True,
            "reprompt": 1 if item.get("reprompt") == 1 else 0,
            "archived": item.get("archivedDate") or None,
        }
        try:
            records.append(record_from_bitwarden(entry, totp))
        except InputError as e:
            errors.append(f"{secret_file}: record #{index} {e}")
    report_without_otp(secret_file, without_otp)
    warn_about_lost_data(secret_file, lost)
    return records


READERS = {
    SOURCE_APPLE: read_apple_passwords,
    SOURCE_EXTRACT_JSON: read_extract_json,
    SOURCE_EXTRACT_CSV: read_extract_csv,
    SOURCE_2FAUTH_JSON: read_2fauth_json,
    SOURCE_OTPAUTH: read_otpauth_uris,
    SOURCE_BITWARDEN_JSON: read_bitwarden_json,
    SOURCE_BITWARDEN_CSV: read_bitwarden_csv,
}


def detect_source(secret_file):
    '''Detects the format of a file by its extension and its content.

    .json: a list is extract_otp_secrets, a 2FAuth export is 2FAuth, an
    object with "items" is Bitwarden; .txt: otpauth URIs; .csv: the header
    decides between extract_otp_secrets, Apple Passwords and Bitwarden.

    Args:
        secret_file: path of the file.

    Returns:
        one of SOURCES.

    Raises:
        InputError: the format cannot be detected, or the JSON or CSV content
            is invalid.
        OSError: the file cannot be opened or read.
    '''
    with open(secret_file, "rb"):
        pass  # reports a missing or unreadable file as such
    extension = os.path.splitext(secret_file)[1].lower()
    if extension == ".json":
        data = read_json(secret_file)
        if isinstance(data, list):
            return SOURCE_EXTRACT_JSON
        if is_2fauth_export(data):
            return SOURCE_2FAUTH_JSON
        if is_bitwarden_export(data):
            return SOURCE_BITWARDEN_JSON
    if extension == ".txt":
        return SOURCE_OTPAUTH
    if extension == ".csv":
        header, _ = read_csv_rows(secret_file)
        if tuple(header) == EXTRACT_FIELDS:
            return SOURCE_EXTRACT_CSV
        if all(key in header for key in APPLE_REQUIRED):
            return SOURCE_APPLE
        if all(key in header for key in BITWARDEN_REQUIRED):
            return SOURCE_BITWARDEN_CSV
    raise InputError("cannot detect the format, please use --source")


def load_records(secret_files, source):
    '''Reads and validates all files.

    This happens before anything is written or the authenticator is touched;
    all problems of all files are collected and printed to stderr at once.

    Args:
        secret_files: list of file paths.
        source: one of SOURCES for all files, or None to detect the format of
            each file with detect_source().

    Returns:
        list of (file, records) tuples in the order of secret_files; records
        is a list of OtpRecord.

    Raises:
        SystemExit: exit code 1 if a file cannot be read or contains invalid
            input.
    '''
    loaded = []
    errors = []
    for secret_file in secret_files:
        try:
            file_source = source or detect_source(secret_file)
            loaded.append((secret_file, READERS[file_source](secret_file, errors)))
        except OSError as e:
            errors.append(f"{secret_file}: {e.strerror}")
        except InputError as e:
            errors.append(f"{secret_file}: {e}")
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        sys.exit(1)
    return loaded


# ---------------------------------------------------------------- file targets

def cannot_write(path, error):
    '''Reports that the output file cannot be created or written and exits.

    Args:
        path: path of the output file.
        error: the OSError that occurred.

    Raises:
        SystemExit: always, exit code 1.
    '''
    print(f"Error: {path} cannot be written ({error.strerror}).", file=sys.stderr)
    sys.exit(1)


@contextlib.contextmanager
def open_output(path, overwrite=False):
    '''Creates the output file, readable by the user only (mode 0600).

    Without overwrite the file is created with O_EXCL. With overwrite the data
    is written into a temporary file in the same directory that replaces the
    old one when it is complete, so the old file survives a failure and never
    keeps more permissive access rights. An incomplete file is always removed,
    because it may contain secrets.

    Args:
        path: path of the output file.
        overwrite: True to replace an existing file.

    Yields:
        the file opened for writing text (UTF-8, newline="" so that the writers
        control the line endings).

    Raises:
        SystemExit: exit code 1 if the file already exists and overwrite is
            False, or if it cannot be created, written or replaced.
    '''
    try:
        if overwrite:
            directory, name = os.path.split(path)
            fd, written_path = tempfile.mkstemp(
                dir=directory or ".", prefix=f".{name}.", suffix=".tmp")
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written_path = path
    except FileExistsError:
        print(f"Error: {path} already exists, it is not overwritten "
              f"(use --output-overwrite to replace it).", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        cannot_write(path, e)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            yield f
        if overwrite:
            os.replace(written_path, path)
    except OSError as e:
        os.unlink(written_path)
        cannot_write(path, e)
    except BaseException:
        os.unlink(written_path)
        raise


def extract_fields(record):
    '''Converts a record into the fields of extract_otp_secrets.

    Args:
        record: OtpRecord.

    Returns:
        dict with the keys of EXTRACT_FIELDS; counter is "" for non-HOTP
        records, url is the one of otpauth_url().
    '''
    return {
        "name": record.name,
        "secret": record.secret,
        "issuer": record.issuer,
        "type": record.type,
        "counter": record.counter if record.type == "hotp" else "",
        "url": otpauth_url(record),
    }


Layout = namedtuple("Layout", "line_ending final_newline")


def detect_layout(path):
    '''Detects the line ending of a file and whether it ends with a line break.

    Args:
        path: path of the file.

    Returns:
        Layout(line_ending, final_newline): line_ending is the line ending of
        the first line, "\\r\\n" or "\\n" ("\\n" if the file has no line break);
        final_newline is True if the file ends with "\\n".

    Raises:
        OSError: the file cannot be opened or read.
    '''
    with open(path, "rb") as f:
        data = f.read()
    first_line_end = data.find(b"\n")
    crlf = first_line_end > 0 and data[first_line_end - 1:first_line_end] == b"\r"
    return Layout("\r\n" if crlf else "\n", data.endswith(b"\n"))


def write_extract_json(records, f, layout):
    '''Writes records in the JSON format of extract_otp_secrets.

    Args:
        records: list of OtpRecord.
        f: text file opened for writing.
        layout: Layout of the first input file; unused, JSON always uses "\\n".
    '''
    # json.dump always uses "\n", JSON is not line-based
    json.dump([extract_fields(record) for record in records], f,
              indent=2, ensure_ascii=False)
    f.write("\n")


def write_extract_csv(records, f, layout):
    '''Writes records in the CSV format of extract_otp_secrets.

    Args:
        records: list of OtpRecord.
        f: text file opened for writing with newline="".
        layout: Layout of the first input file; its line ending is used.
    '''
    writer = csv.DictWriter(f, fieldnames=EXTRACT_FIELDS, lineterminator=layout.line_ending)
    writer.writeheader()
    for record in records:
        writer.writerow(extract_fields(record))


def write_apple_passwords(records, f, layout):
    '''Writes records as an Apple Passwords import file.

    Records from Apple Passwords get their original columns back, records
    from Bitwarden their name, first URI, username, password and notes; for
    the others Title is the issuer (or the name if there is no issuer) and
    Username is the name.

    Args:
        records: list of OtpRecord.
        f: text file opened for writing with newline="".
        layout: Layout of the first input file; its line ending is used.
    '''
    writer = csv.writer(f, lineterminator=layout.line_ending)
    writer.writerow(APPLE_FIELDS)
    for record in records:
        if record.apple:
            apple = record.apple
        elif record.bitwarden:
            bitwarden = record.bitwarden
            apple = {"Title": bitwarden["name"] or record.issuer or record.name,
                     "URL": next(iter(bitwarden["uris"]), ""),
                     "Username": bitwarden["username"],
                     "Password": bitwarden["password"],
                     "Notes": bitwarden["notes"]}
        else:
            apple = {"Title": record.issuer or record.name, "Username": record.name}
        writer.writerow([apple.get(key, "") for key in APPLE_PASS_THROUGH]
                        + [otpauth_url(record)])


def twofauth_item(record):
    '''Converts a record into an item of the "data" list of a 2FAuth export.

    Args:
        record: OtpRecord; the fields in OtpRecord.twofauth are written back.

    Returns:
        dict with all fields 2FAuth requires; service is None if the issuer is
        empty, period is None for HOTP, counter is None for the other types,
        legacy_uri is the original one, else the one of otpauth_url().
    '''
    pass_through = record.twofauth or {}
    legacy_uri = pass_through.get("legacy_uri")
    return {
        "otp_type": {"steam": "steamtotp"}.get(record.type, record.type),
        "account": record.name,
        "service": record.issuer or None,
        "icon": pass_through.get("icon"),
        "icon_mime": pass_through.get("icon_mime"),
        "icon_file": pass_through.get("icon_file"),
        "secret": record.secret,
        "digits": record.digits,
        "algorithm": record.algorithm.lower(),
        "period": None if record.type == "hotp" else record.period,
        "counter": record.counter if record.type == "hotp" else None,
        "legacy_uri": legacy_uri if legacy_uri is not None else otpauth_url(record),
    }


def write_2fauth_json(records, f, layout):
    '''Writes records as a 2FAuth JSON export with the current time (UTC).

    Args:
        records: list of OtpRecord.
        f: text file opened for writing.
        layout: Layout of the first input file; unused, JSON always uses "\\n".
    '''
    # json.dump always uses "\n", JSON is not line-based
    export = {
        "app": TWOFAUTH_APP,
        "schema": 1,
        "datetime": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "data": [twofauth_item(record) for record in records],
    }
    json.dump(export, f, indent=4, ensure_ascii=False)
    f.write("\n")


def describes(uri, record):
    '''Tells whether an otpauth URI alone contains all data of a record.

    The issuer of an Apple Passwords entry, for example, may come from its
    title. 2FAuth rejects the whole file if a URI has no label
    (otpauth://totp?...).

    Args:
        uri: otpauth URI as str, or None.
        record: OtpRecord.

    Returns:
        True if uri has a label and a supported type and parses to a record
        with the same OTP data, False otherwise (also for None or an invalid URI).
    '''
    if not uri or not OTPAUTH_LINE.match(uri):
        return False
    try:
        return record_from_otpauth(parse_otpauth(uri), uri) == record
    except InputError:
        return False


def write_otpauth_uris(records, f, layout):
    '''Writes records as otpauth URIs, one per line.

    The original URI is written if it is complete (see describes()) and well
    encoded (see otpauth_url()), a newly built one otherwise.

    Args:
        records: list of OtpRecord.
        f: text file opened for writing with newline="".
        layout: Layout of the first input file; its line ending is used, and a
            final line break is only written if the input file has one.
    '''
    # the URI is the only place for the data, so it must be complete
    uris = [otpauth_url(record) if describes(record.otpauth, record)
            else build_otpauth(record) for record in records]
    f.write(layout.line_ending.join(uris))
    if uris and layout.final_newline:
        f.write(layout.line_ending)


def bitwarden_entry(record):
    '''Returns the Bitwarden fields of a record.

    Records from Bitwarden get their fields back, records from Apple Passwords
    their Title, URL, Username, Password and Notes; for the others the name is
    the issuer (or the name if there is no issuer) and the username is the
    name.

    Args:
        record: OtpRecord.

    Returns:
        dict with the keys of BITWARDEN_PASS_THROUGH; name is never empty.
    '''
    entry = {"name": "", "notes": "", "username": record.name, "password": "",
             "uris": [], "folder": "", "favorite": False, "reprompt": 0, "archived": None}
    if record.bitwarden:
        entry.update(record.bitwarden)
    elif record.apple:
        entry.update(name=record.apple.get("Title", ""), notes=record.apple.get("Notes", ""),
                     username=record.apple.get("Username", ""),
                     password=record.apple.get("Password", ""),
                     uris=[record.apple["URL"]] if record.apple.get("URL") else [])
    entry["name"] = entry["name"] or record.issuer or record.name
    return entry


def bitwarden_totp(record):
    '''Returns the one-time password field of a record for Bitwarden.

    Args:
        record: OtpRecord.

    Returns:
        steam://<secret> for Steam Guard; the bare secret for a record from
        Bitwarden that had one; else the one of otpauth_url().
    '''
    if record.type == "steam":
        return f"{STEAM_SCHEME}{record.secret}"
    # a Bitwarden record without otpauth URL had a bare secret
    if record.bitwarden and record.otpauth is None:
        return record.secret
    # Bitwarden only recognizes an otpauth URL at the start of the field
    return otpauth_url(record).strip()


def write_bitwarden_csv(records, f, layout):
    '''Writes records as a Bitwarden CSV import file (individual vault).

    Args:
        records: list of OtpRecord.
        f: text file opened for writing with newline="".
        layout: Layout of the first input file; its line ending is used.
    '''
    writer = csv.writer(f, lineterminator=layout.line_ending)
    writer.writerow(BITWARDEN_FIELDS)
    for record in records:
        entry = bitwarden_entry(record)
        writer.writerow([entry["folder"], "1" if entry["favorite"] else "", BITWARDEN_LOGIN,
                         entry["name"], entry["notes"], "", entry["reprompt"],
                         entry["archived"] or "",
                         ",".join(entry["uris"]), entry["username"], entry["password"],
                         bitwarden_totp(record)])


def write_bitwarden_json(records, f, layout):
    '''Writes records as an unencrypted Bitwarden JSON import file.

    Every folder gets a new random id.

    Args:
        records: list of OtpRecord.
        f: text file opened for writing.
        layout: Layout of the first input file; unused, JSON always uses "\\n".
    '''
    folder_ids = {}
    items = []
    for record in records:
        entry = bitwarden_entry(record)
        if entry["folder"] and entry["folder"] not in folder_ids:
            folder_ids[entry["folder"]] = str(uuid.uuid4())
        items.append({
            "folderId": folder_ids.get(entry["folder"]),
            "type": BITWARDEN_LOGIN_TYPE,
            "reprompt": entry["reprompt"],
            "archivedDate": entry["archived"],
            "name": entry["name"],
            "notes": entry["notes"] or None,
            "favorite": entry["favorite"],
            "login": {
                "uris": [{"match": None, "uri": uri} for uri in entry["uris"]],
                "username": entry["username"] or None,
                "password": entry["password"] or None,
                "totp": bitwarden_totp(record),
            },
        })
    export = {
        "encrypted": False,
        "folders": [{"id": folder_id, "name": name} for name, folder_id in folder_ids.items()],
        "items": items,
    }
    # json.dump always uses "\n", JSON is not line-based
    json.dump(export, f, indent=2, ensure_ascii=False)
    f.write("\n")


WRITERS = {
    SOURCE_APPLE: write_apple_passwords,
    SOURCE_EXTRACT_JSON: write_extract_json,
    SOURCE_EXTRACT_CSV: write_extract_csv,
    SOURCE_2FAUTH_JSON: write_2fauth_json,
    SOURCE_OTPAUTH: write_otpauth_uris,
    SOURCE_BITWARDEN_JSON: write_bitwarden_json,
    SOURCE_BITWARDEN_CSV: write_bitwarden_csv,
}


def supported_by(target, record):
    '''Tells whether a target can store the type of a record.

    Args:
        target: one of TARGETS.
        record: OtpRecord.

    Returns:
        True if the target supports the type of the record; False otherwise,
        after printing that the record is skipped.
    '''
    if record.type in SUPPORTED_TYPES[target]:
        return True
    print(f"skipping record {record.id}: {target} does not support "
          f"{TYPE_NAMES[record.type]} one-time passwords")
    return False


def warn_about_dropped_data(records, target):
    '''Warns if pass-through data of the records has no place in the target.

    Covers the extra columns of Apple Passwords entries, the icons of 2FAuth
    entries and the fields of Bitwarden entries.

    Args:
        records: list of OtpRecord that are written.
        target: one of SOURCES (a file target).
    '''
    if target != SOURCE_APPLE and target not in BITWARDEN_FORMATS:
        from_apple = sum(1 for record in records if record.apple)
        if from_apple:
            print(f"Warning: the columns {', '.join(APPLE_PASS_THROUGH)} of "
                  f"{from_apple} Apple Passwords entries are not part of {target} "
                  f"and are not written.")
    if target != SOURCE_2FAUTH_JSON:
        with_icon = sum(1 for record in records
                        if record.twofauth and record.twofauth.get("icon_file"))
        if with_icon:
            print(f"Warning: the icons of {with_icon} 2FAuth entries are not part "
                  f"of {target} and are not written.")
    from_bitwarden = [record.bitwarden for record in records if record.bitwarden]
    if target == SOURCE_APPLE:
        partly = sum(1 for entry in from_bitwarden
                     if entry["folder"] or entry["favorite"] or entry["reprompt"]
                     or entry["archived"] or len(entry["uris"]) > 1)
        if partly:
            print(f"Warning: the folder, favorite, reprompt, archive date and further URIs "
                  f"of {partly} Bitwarden entries are not part of {target} and are not written.")
    elif target not in BITWARDEN_FORMATS and from_bitwarden:
        print(f"Warning: the name, notes, username, password and URIs of "
              f"{len(from_bitwarden)} Bitwarden entries are not part of {target} "
              f"and are not written.")


def export_records(loaded, target, output, overwrite):
    '''Writes the records of all files into one output file of a file target.

    Records whose type the target does not support are skipped. The output
    uses the line ending of the first input file. Ends with a warning that the
    file contains unencrypted secrets.

    Args:
        loaded: list of (file, records) tuples returned by load_records().
        target: one of SOURCES (a file target).
        output: path of the output file.
        overwrite: True to replace an existing output file.

    Raises:
        SystemExit: exit code 1 if there is no record to write (no file is
            created or replaced then) or the output file cannot be written (see
            open_output()).
        OSError: the first input file cannot be read again.
    '''
    records = [record for _, records in loaded for record in records
               if supported_by(target, record)]
    if not records:
        print(f"Error: there are no records to write, {output} is not written.",
              file=sys.stderr)
        sys.exit(1)
    warn_about_dropped_data(records, target)
    # the output uses the line ending of the first input file
    layout = detect_layout(loaded[0][0])
    with open_output(output, overwrite) as f:
        WRITERS[target](records, f, layout)
    print(f"{len(records)} record(s) written to {output}.")
    print(f"Warning: {output} contains unencrypted secrets, "
          f"delete it as soon as you do not need it anymore.")


# ---------------------------------------------------------------- authenticator

def run_authenticator(exe, args, stdin_text):
    '''Calls the authenticator CLI and feeds stdin_text to its prompts.

    stdin is always a pipe, the CLI never reads from the terminal.

    Args:
        exe: path of the authenticator executable.
        args: list of command line arguments, e.g. ["add", "issuer:name"];
            must never contain secrets or the passphrase.
        stdin_text: str with the answers to the prompts, one per line; "" for
            none.

    Returns:
        subprocess.CompletedProcess with returncode and stdout and stderr as str.

    Raises:
        SystemExit: exit code 1 if exe cannot be executed.
    '''
    try:
        return subprocess.run([exe, *args], input=stdin_text,
                              capture_output=True, text=True)
    except OSError as e:
        print(f"Error: {exe} cannot be executed ({e.strerror}).", file=sys.stderr)
        sys.exit(1)


def resolve_authenticator(path):
    '''Finds the authenticator executable.

    Args:
        path: name (searched in PATH) or path of the executable; a leading ~
            is expanded.

    Returns:
        the full path of the executable as str.

    Raises:
        SystemExit: exit code 1 if the executable cannot be found or is not
            executable.
    '''
    exe = shutil.which(os.path.expanduser(path))
    if exe is None:
        print(f"Error: {path} not found or not executable, please install it "
              f"first (pip install authenticator) or pass its path with "
              f"--authenticator.", file=sys.stderr)
        sys.exit(1)
    return exe


def check_authenticator(exe):
    '''Makes sure that exe is a supported version of Dave's authenticator.

    This is checked before any secret is sent to it; the found version is
    printed.

    Args:
        exe: full path of the executable (see resolve_authenticator()).

    Raises:
        SystemExit: exit code 1 if "exe --version" fails or does not print
            "authenticator version 1.x.y".
    '''
    result = run_authenticator(exe, ["--version"], "")
    output = result.stdout.strip()
    match = VERSION_PATTERN.match(output)
    if (result.returncode != 0 or match is None
            or int(match.group(1)) != SUPPORTED_MAJOR_VERSION):
        found = (output or result.stderr.strip() or "no output").splitlines()[0]
        print(f"Error: {exe} is not a supported authenticator (found: {found}). "
              f"Supported: {AUTHENTICATOR_URL} version "
              f"{SUPPORTED_MAJOR_VERSION}.x", file=sys.stderr)
        sys.exit(1)
    print(f"Using authenticator {'.'.join(match.groups())} ({exe})")


def succeeded(result, marker):
    '''Tells whether a call of the authenticator succeeded.

    The authenticator always exits with 0, so success can only be told by its
    output, e.g. "Enter passphrase: Enter shared secret: OK".

    Args:
        result: subprocess.CompletedProcess of run_authenticator().
        marker: expected end of the last output line, e.g. ADD_OK or DELETE_OK.

    Returns:
        True if the exit code is 0 and the last line of stdout ends with
        marker, False otherwise.
    '''
    lines = result.stdout.rstrip().splitlines()
    return result.returncode == 0 and bool(lines) and lines[-1].endswith(marker)


def without_prompts(output):
    '''Removes the prompts of the authenticator from its output.

    Args:
        output: stdout or stderr of the authenticator as str.

    Returns:
        output without the prompts and without leading and trailing whitespace.
    '''
    return PROMPTS.sub("", output).strip()


def print_failure(result):
    '''Prints stdout and stderr of a failed authenticator call without the
    prompts; empty outputs are omitted.

    Args:
        result: subprocess.CompletedProcess of run_authenticator().
    '''
    for output in (result.stdout, result.stderr):
        if without_prompts(output):
            print(without_prompts(output))


def data_file_exists(exe):
    '''Tells whether the authenticator already has a data file.

    Calls "list" with empty stdin, so no passphrase is needed.

    Args:
        exe: full path of the authenticator executable.

    Returns:
        False if the output starts with "No data file was found", True otherwise.
    '''
    return not run_authenticator(exe, ["list"], "").stdout.startswith(NO_DATA_FILE)


def ask_passphrase(new_data_file):
    '''Asks for the passphrase of the data file without echoing it.

    Args:
        new_data_file: True if the data file is created, then the passphrase
            has to be confirmed.

    Returns:
        the passphrase as str.

    Raises:
        SystemExit: exit code 1 if the passphrase is empty (the authenticator
            would silently cancel) or the confirmation does not match.
    '''
    passphrase = getpass("Enter passphrase: ")
    # the authenticator silently cancels on an empty passphrase
    if not passphrase.strip():
        print("Error: the passphrase must not be empty.", file=sys.stderr)
        sys.exit(1)
    if new_data_file and getpass("Confirm passphrase: ") != passphrase:
        print("Error: the passphrases do not match.", file=sys.stderr)
        sys.exit(1)
    return passphrase


def verify_passphrase(exe, passphrase):
    '''Checks the passphrase of an existing data file with a read-only
    "list" before any record is added.

    Args:
        exe: full path of the authenticator executable.
        passphrase: passphrase to check, passed via stdin.

    Raises:
        SystemExit: exit code 1 if the passphrase is incorrect.
    '''
    if WRONG_PASSPHRASE in run_authenticator(exe, ["list"], f"{passphrase}\n").stdout:
        print("Error: the passphrase is incorrect.", file=sys.stderr)
        sys.exit(1)


def create_data_file(exe, passphrase):
    '''Initializes the data file by adding a dummy record.

    The record DUMMY_ID has to be removed with delete_dummy_record() later.

    Args:
        exe: full path of the authenticator executable.
        passphrase: passphrase of the new data file, passed via stdin.

    Raises:
        SystemExit: exit code 1 if the data file could not be initialized; the
            output of the authenticator is printed.
    '''
    result = run_authenticator(exe, ["add", DUMMY_ID],
                               f"yes\n{passphrase}\n{passphrase}\nAA\n")
    if not succeeded(result, ADD_OK):
        print("Error: the data file could not be initialized.", file=sys.stderr)
        print_failure(result)
        sys.exit(1)


def add_options(record):
    '''Returns the options of "authenticator add" for the non-default
    parameters of a record.

    Args:
        record: OtpRecord.

    Returns:
        list of str, e.g. ["--counter", "0"] for HOTP, ["--period", "60"] for a
        non-default TOTP period, plus ["--length", "8"] for non-default digits;
        empty if all parameters are defaults.
    '''
    options = []
    if record.type == "hotp":
        options += ["--counter", str(record.counter)]
    elif record.period != DEFAULT_PERIOD:
        options += ["--period", str(record.period)]
    if record.digits != DEFAULT_DIGITS:
        options += ["--length", str(record.digits)]
    return options


def add_record(exe, record, passphrase):
    '''Adds one record to the authenticator; the passphrase and the secret are
    passed via stdin.

    Args:
        exe: full path of the authenticator executable.
        record: OtpRecord to add.
        passphrase: passphrase of the data file.

    Returns:
        True if the record was added; False otherwise, after printing the
        output of the authenticator.
    '''
    result = run_authenticator(exe, ["add", record.id, *add_options(record)],
                               f"{passphrase}\n{record.secret}\n")
    if not succeeded(result, ADD_OK):
        print(f"failed to add {record.id}")
        print_failure(result)
        return False
    return True


def delete_dummy_record(exe, passphrase):
    '''Removes the record DUMMY_ID that create_data_file() added.

    A failure is only reported as a warning with the output of the
    authenticator.

    Args:
        exe: full path of the authenticator executable.
        passphrase: passphrase of the data file.
    '''
    result = run_authenticator(exe, ["delete", DUMMY_ID], f"{passphrase}\nyes\n")
    if not succeeded(result, DELETE_OK):
        print(f"Warning: the record {DUMMY_ID} could not be removed, "
              f"please delete it manually.")
        print_failure(result)


def import_records(exe, loaded, passphrase):
    '''Adds all records to the authenticator.

    Records of unsupported types and records with an algorithm other than
    SHA1 are skipped.

    Args:
        exe: full path of the authenticator executable.
        loaded: list of (file, records) tuples returned by load_records().
        passphrase: passphrase of the data file.

    Returns:
        tuple (imported, failed, skipped) with the numbers of records.
    '''
    imported = failed = skipped = 0
    for secret_file, records in loaded:
        print(f"\nProcessing file {secret_file} ...")
        for record in records:
            if not supported_by(TARGET_AUTHENTICATOR, record):
                skipped += 1
                continue
            if record.algorithm != DEFAULT_ALGORITHM:
                print(f"skipping record {record.id}: the authenticator does not "
                      f"support {record.algorithm}")
                skipped += 1
                continue
            print(f"processing record {record.id}")
            if add_record(exe, record, passphrase):
                imported += 1
            else:
                failed += 1
    return imported, failed, skipped


def list_records(exe, passphrase):
    '''Prints the records of the data file (without the prompts); stderr of
    the authenticator goes to stderr.

    Args:
        exe: full path of the authenticator executable.
        passphrase: passphrase of the data file.
    '''
    result = run_authenticator(exe, ["list"], f"{passphrase}\n")
    print(without_prompts(result.stdout))
    if result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr)


def import_into_authenticator(loaded, authenticator):
    '''Imports the records of all files into Dave's authenticator.

    Checks the executable, asks for the passphrase, creates the data file if
    needed (the dummy record is removed again even if the import fails) or
    verifies the passphrase of the existing one, adds the records and finally
    lists the content of the data file.

    Args:
        loaded: list of (file, records) tuples returned by load_records().
        authenticator: name or path of the authenticator executable.

    Raises:
        SystemExit: exit code 1 if the authenticator is missing or not
            supported, the passphrase is empty, incorrect or not confirmed,
            the data file cannot be created, or at least one record could not
            be added.
    '''
    exe = resolve_authenticator(authenticator)
    check_authenticator(exe)

    new_data_file = not data_file_exists(exe)
    passphrase = ask_passphrase(new_data_file)

    if new_data_file:
        print("Data file not found, initializing data file ...")
        create_data_file(exe, passphrase)
    else:
        print("Data file is already there.")
        verify_passphrase(exe, passphrase)

    try:
        imported, failed, skipped = import_records(exe, loaded, passphrase)
    finally:
        if new_data_file:
            delete_dummy_record(exe, passphrase)

    print(f"\n{imported} record(s) imported, {failed} failed, {skipped} skipped.\n")
    list_records(exe, passphrase)
    if failed:
        sys.exit(1)


def main():
    '''Entry point: parses the arguments, reads all input files and imports
    the records into the authenticator or writes them into the output file.

    Raises:
        SystemExit: exit code 2 for missing or invalid arguments, 1 if no input
            file was found or a later step fails (see load_records(),
            import_into_authenticator(), export_records()).
    '''
    args = parse_args()

    secret_files = collect_files(args.files)
    if not secret_files:
        print("No input files found.")
        sys.exit(1)
    loaded = load_records(secret_files, args.source)

    if args.target == TARGET_AUTHENTICATOR:
        import_into_authenticator(loaded, args.authenticator or DEFAULT_AUTHENTICATOR)
    else:
        export_records(loaded, args.target, args.output, args.overwrite)


if __name__ == "__main__":
    main()
