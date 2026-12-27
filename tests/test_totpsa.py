#!/usr/bin/env python3

'''
Tests of totpsa.py, standard library only. Run them in the root directory of
the repository:

    python3 -m unittest discover -s tests

All secrets are made up. Dave's authenticator is never called.
'''

import contextlib
import csv
import errno
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import totpsa  # noqa: E402 (needs the path set above)

SECRET = "JBSWY3DPEHPK3PXP"


class AdapterTestCase(unittest.TestCase):
    '''Provides a temporary directory and a way to run the script.'''

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.dir = temp_dir.name

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, content):
        '''Writes str, or any other value as JSON, and returns the path.'''
        if not isinstance(content, str):
            content = json.dumps(content)
        with open(self.path(name), "w", encoding="utf-8", newline="") as f:
            f.write(content)
        return self.path(name)

    def read(self, name):
        with open(self.path(name), encoding="utf-8", newline="") as f:
            return f.read()

    def run_main(self, *args):
        '''Runs main() and returns (exit code, stdout, stderr).'''
        stdout, stderr = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(sys, "argv", ["totpsa.py", *args]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                totpsa.main()
            except SystemExit as e:
                code = e.code
        return code, stdout.getvalue(), stderr.getvalue()

    def convert(self, target, source_file, output="output"):
        '''Converts a file successfully; returns (content of the output, stdout).'''
        code, stdout, stderr = self.run_main("-t", target, "-o", self.path(output), source_file)
        self.assertEqual((code, stderr), (0, ""))
        return self.read(output), stdout

    def load(self, source_file):
        '''Returns the records of one valid file.'''
        with contextlib.redirect_stdout(io.StringIO()):
            [(_, records)] = totpsa.load_records([source_file], None)
        return records


class OtpauthTest(unittest.TestCase):

    def record(self, url):
        return totpsa.record_from_otpauth(totpsa.parse_otpauth(url), url)

    def test_error_does_not_reveal_the_secret(self):
        for url in (f"otpauth://yaotp/x?secret={SECRET}", f"https://x/?secret={SECRET}"):
            with self.subTest(url=url), self.assertRaises(totpsa.InputError) as raised:
                totpsa.parse_otpauth(url)
            self.assertNotIn(SECRET, str(raised.exception))

    def test_malformed_url_is_an_input_error(self):
        with self.assertRaises(totpsa.InputError):
            totpsa.parse_otpauth(f"otpauth://[x/a?secret={SECRET}")

    def test_infinite_number_is_an_input_error(self):
        with self.assertRaises(totpsa.InputError):
            totpsa.parse_int(float("inf"), "digits", 1)

    def test_label(self):
        for label, expected in (("Shop:alice", ("Shop", "alice")),
                                ("Shop%3Aalice", ("Shop", "alice")),
                                ("Shop%3Aa%3Ab", ("Shop", "a:b")),
                                ("Shop:%20alice", ("Shop", "alice")),
                                ("A%3AB:alice", ("A:B", "alice")),
                                ("alice", ("", "alice"))):
            with self.subTest(label=label):
                record = self.record(f"otpauth://totp/{label}?secret={SECRET}")
                self.assertEqual((record.issuer, record.name), expected)

    def test_url_without_label(self):
        self.assertEqual(self.record(f"otpauth://totp?secret={SECRET}").name, "")

    def test_built_url_describes_the_record(self):
        for record in (totpsa.OtpRecord("A:B", "alice", SECRET),
                       totpsa.OtpRecord("AT&T #1?", "al+ice@example.com", SECRET),
                       totpsa.OtpRecord("Shop", "alice", SECRET, type="hotp", counter=7),
                       totpsa.OtpRecord("Shop", "alice", SECRET, digits=8, period=60,
                                        algorithm="SHA256"),
                       totpsa.OtpRecord("Steam", "joe", SECRET, type="steam", digits=5)):
            with self.subTest(record=record.id):
                self.assertTrue(totpsa.describes(totpsa.build_otpauth(record), record))


class TwoFAuthTest(AdapterTestCase):

    def export(self, **changes):
        item = {"otp_type": "totp", "account": "alice", "service": "Shop", "icon": None,
                "icon_mime": None, "icon_file": None, "secret": SECRET, "digits": 6,
                "algorithm": "sha1", "period": 30, "counter": None, "legacy_uri": "x"}
        item.update(changes)
        return self.write("2fauth.json", {"app": "2fauth_v5", "schema": 1, "data": [item]})

    def test_account_without_service(self):
        output, _ = self.convert("2fauth-json", self.export(service=None))
        self.assertIsNone(json.loads(output)["data"][0]["service"])

    def test_steam_of_the_otpauth_export(self):
        # 2FAuth writes Steam accounts as TOTP with 5 digits
        source = self.write(
            "2fauth.txt", f"otpauth://totp/Steam:joe?digits=5&issuer=Steam&secret={SECRET}\n")
        [record] = self.load(source)
        self.assertEqual(record.type, "steam")
        self.assertFalse("steam" in totpsa.SUPPORTED_TYPES["authenticator"])
        output, _ = self.convert("otpauth-uris", source)
        self.assertTrue(output.startswith("otpauth://steam/Steam:joe?"), output)
        output, _ = self.convert("2fauth-json", source, "output.json")
        self.assertEqual(json.loads(output)["data"][0]["otp_type"], "steamtotp")

    def test_other_totp_of_steam_stays_totp(self):
        source = self.write("a.txt", f"otpauth://totp/Steam:joe?issuer=Steam&secret={SECRET}\n")
        self.assertEqual(self.load(source)[0].type, "totp")

    def test_decoded_uris(self):
        # 2FAuth decodes the URIs of its otpauth export
        source = self.write(
            "2fauth.txt",
            f"otpauth://totp/Shop #1:alice?issuer=Shop #1&period=60&secret={SECRET}\n"
            f"otpauth://totp/AT&T:bob?digits=8&issuer=AT&T&secret={SECRET}\n")
        expected = [totpsa.OtpRecord("Shop #1", "alice", SECRET, period=60),
                    totpsa.OtpRecord("AT&T", "bob", SECRET, digits=8)]
        self.assertEqual(self.load(source), expected)
        # every target gets correctly encoded URIs
        for target, name in (("otpauth-uris", "out.txt"), ("apple-passwords", "apple.csv"),
                             ("extract-otp-secrets-json", "extract.json"),
                             ("bitwarden-json", "bitwarden.json")):
            with self.subTest(target=target):
                output, _ = self.convert(target, source, name)
                self.assertIn("Shop%20%231", output)
                self.assertIn("AT%26T", output)
                self.assertEqual(self.load(self.path(name)), expected)

    def test_correctly_encoded_uri_is_kept(self):
        content = f"otpauth://totp/My%20Shop:alice?secret={SECRET}&issuer=My%20Shop&image=x\n"
        output, _ = self.convert("otpauth-uris", self.write("a.txt", content))
        self.assertEqual(output, content)


class EmptySecretTest(AdapterTestCase):

    def assert_lacks_secret(self, source_file):
        code, _, stderr = self.run_main("-t", "otpauth-uris", "-o", self.path("out"), source_file)
        self.assertEqual(code, 1)
        self.assertIn("lacks secret", stderr)
        self.assertFalse(os.path.exists(self.path("out")))

    def test_extract_csv(self):
        self.assert_lacks_secret(self.write(
            "a.csv", "name,secret,issuer,type,counter,url\nalice,,Shop,totp,,\n"))

    def test_extract_json(self):
        self.assert_lacks_secret(self.write(
            "a.json", [{"name": "alice", "issuer": "Shop", "secret": " "}]))

    def test_2fauth(self):
        self.assert_lacks_secret(self.write("a.json", {"app": "2fauth_v5", "data": [
            {"otp_type": "totp", "account": "alice", "service": "Shop", "secret": ""}]}))


class CsvLineNumberTest(AdapterTestCase):

    def assert_reported_line(self, content, line):
        code, _, stderr = self.run_main("-t", "otpauth-uris", "-o", self.path("out"),
                                        self.write("a.csv", content))
        self.assertEqual(code, 1)
        self.assertIn(f"a.csv: line {line} ", stderr)

    def test_apple_passwords(self):
        self.assert_reported_line(
            "Title,URL,Username,Password,Notes,OTPAuth\n"
            f"A,,u,p,\"1\n2\n3\",otpauth://totp/A:u?secret={SECRET}\n"
            "B,,u,p,,otpauth://totp/B:u?digits=6\n", 5)

    def test_bitwarden(self):
        self.assert_reported_line(
            "type,name,notes,login_totp\n"
            f"login,A,\"1\n2\",{SECRET}\n"
            "login,B,,otpauth://totp/B:u?digits=6\n", 4)

    def test_extract(self):
        self.assert_reported_line(
            "name,secret,issuer,type,counter,url\n"
            f"\"a\nb\",{SECRET},Shop,totp,,\n"
            f"c,{SECRET},Shop,unknown,,\n", 4)


class BitwardenTest(AdapterTestCase):

    def export(self, login, **item):
        return self.write("vault.json", {"encrypted": False, "folders": [], "items": [
            {"type": 1, "name": "Shop", "login": {"totp": SECRET, **login}, **item}]})

    def test_warns_about_lost_data(self):
        source = self.export(
            {"fido2Credentials": [{"credentialId": "x"}],
             "uris": [{"match": 3, "uri": "https://example.com"}]},
            fields=[{"name": "a", "value": "b"}], passwordHistory=[{"password": "old"}])
        _, stdout = self.convert("bitwarden-json", source)
        for lost in ("custom fields", "passkeys", "password history", "URI match settings"):
            with self.subTest(lost=lost):
                self.assertIn(f"the {lost} of 1 entry are not kept", stdout)

    def test_no_warning_without_lost_data(self):
        source = self.export({"fido2Credentials": [], "username": "alice",
                              "uris": [{"match": None, "uri": "https://example.com"}]},
                             passwordHistory=None)
        _, stdout = self.convert("bitwarden-json", source)
        self.assertNotIn("not kept", stdout)

    def test_bare_secret_is_kept(self):
        output, _ = self.convert("bitwarden-json", self.export({"username": "alice"}))
        self.assertEqual(json.loads(output)["items"][0]["login"]["totp"], SECRET)

    def test_badly_encoded_url_keeps_its_parameters(self):
        url = f"otpauth://totp/Shop #1:alice?digits=8&secret={SECRET}"
        source = self.export({"totp": url})
        output, _ = self.convert("bitwarden-json", source)
        self.assertEqual(json.loads(output)["items"][0]["login"]["totp"],
                         f"otpauth://totp/Shop%20%231:alice?secret={SECRET}"
                         "&issuer=Shop%20%231&digits=8")


class OutputTest(AdapterTestCase):

    def setUp(self):
        super().setUp()
        self.source = self.write("a.txt", f"otpauth://totp/Shop:alice?secret={SECRET}\n")

    def failing_writer(self, error):
        def write(records, f, layout):
            f.write(SECRET)
            f.flush()
            raise error
        return mock.patch.dict(totpsa.WRITERS, {"otpauth-uris": write})

    def test_failed_write_leaves_no_file(self):
        with self.failing_writer(OSError(errno.ENOSPC, "No space left on device")):
            for option in ("-o", "-O"):
                with self.subTest(option=option):
                    code, _, stderr = self.run_main(
                        "-t", "otpauth-uris", option, self.path("out"), self.source)
                    self.assertEqual(code, 1)
                    self.assertIn("No space left on device", stderr)
                    self.assertEqual(os.listdir(self.dir), ["a.txt"])

    def test_unexpected_error_leaves_no_file(self):
        with self.failing_writer(KeyboardInterrupt()):
            for option in ("-o", "-O"):
                with self.subTest(option=option):
                    with self.assertRaises(KeyboardInterrupt):
                        self.run_main("-t", "otpauth-uris", option, self.path("out"), self.source)
                    self.assertEqual(os.listdir(self.dir), ["a.txt"])

    def test_failed_overwrite_keeps_the_old_file(self):
        self.write("out", "old")
        with self.failing_writer(OSError(errno.ENOSPC, "No space left on device")):
            self.run_main("-t", "otpauth-uris", "-O", self.path("out"), self.source)
        self.assertEqual(self.read("out"), "old")

    def test_existing_file(self):
        self.write("out", "old")
        code, _, stderr = self.run_main("-t", "otpauth-uris", "-o", self.path("out"), self.source)
        self.assertEqual(code, 1)
        self.assertIn("already exists", stderr)
        self.assertEqual(self.read("out"), "old")
        code, _, _ = self.run_main("-t", "otpauth-uris", "-O", self.path("out"), self.source)
        self.assertEqual(code, 0)
        self.assertEqual(self.read("out"), self.read("a.txt"))

    @unittest.skipIf(os.name == "nt", "Windows has no POSIX file modes")
    def test_output_is_readable_by_the_user_only(self):
        for option in ("-o", "-O"):
            with self.subTest(option=option):
                self.run_main("-t", "otpauth-uris", option, self.path("out"), self.source)
                self.assertEqual(stat.S_IMODE(os.stat(self.path("out")).st_mode), 0o600)

    def test_no_records(self):
        source = self.write("Passwords.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                                             "Shop,,alice,p,,\n")
        self.write("old", "old")
        for option, name in (("-o", "new"), ("-O", "new"), ("-O", "old")):
            with self.subTest(option=option, name=name):
                code, _, stderr = self.run_main(
                    "-t", "apple-passwords", option, self.path(name), source)
                self.assertEqual(code, 1)
                self.assertIn("no records", stderr)
        self.assertFalse(os.path.exists(self.path("new")))
        self.assertEqual(self.read("old"), "old")

    def test_apple_passwords_is_reproduced(self):
        content = ("Title,URL,Username,Password,Notes,OTPAuth\n"
                   f"Shop,https://example.com/,alice,\"p,1\",\"1\n2\","
                   f"otpauth://totp/?secret={SECRET}\n")
        output, _ = self.convert("apple-passwords", self.write("Passwords.csv", content))
        self.assertEqual(output, content)
        output, _ = self.convert("extract-otp-secrets-csv", self.path("Passwords.csv"), "b.csv")
        [row] = csv.DictReader(io.StringIO(output))
        self.assertEqual((row["issuer"], row["name"]), ("Shop", "alice"))


class CollectFilesTest(AdapterTestCase):

    def test_matches_are_sorted(self):
        paths = [self.path("b.json"), self.path("a.json")]
        with mock.patch.object(totpsa.glob, "glob", return_value=paths):
            self.assertEqual(totpsa.collect_files([self.path("*.json")]), sorted(paths))

    @unittest.skipIf(os.name == "nt", "not allowed in file names of Windows")
    def test_existing_file_with_wildcard_in_its_name(self):
        self.write("a1.json", [])
        path = self.write("a?.json", [])
        self.assertEqual(totpsa.collect_files([path]), [path])


class VersionTest(unittest.TestCase):

    def test_version_matches_the_release_notes(self):
        with open(os.path.join(ROOT, "RELEASE_NOTES.md"), encoding="utf-8") as f:
            current = re.search(r"^## version (\S+?),? ", f.read(), re.MULTILINE).group(1)
        self.assertEqual(totpsa.__version__, current)


if __name__ == "__main__":
    unittest.main()
