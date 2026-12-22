from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("macos_sign_notarize", ROOT / "scripts/macos-sign-notarize.py")
assert SPEC is not None and SPEC.loader is not None
MACOS_RELEASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MACOS_RELEASE)

IDENTITY = f"Developer ID Application: Example Owner ({MACOS_RELEASE.TEAM_ID})"
DETAILS = f"""\
Executable=ck-cingulate
Identifier=ck-cingulate
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=79597 flags=0x10000(runtime) hashes=2482+2 location=embedded
Authority={IDENTITY}
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=22 Dec 2026 at 00:25:44
TeamIdentifier={MACOS_RELEASE.TEAM_ID}
"""


class SignatureTests(unittest.TestCase):
    def run_check(self, details=DETAILS, strict_code=0, display_code=0):
        calls = []

        def fake_run(args, *, capture_output, text, env):
            self.assertTrue(capture_output and text)
            self.assertEqual(env["LC_ALL"], "C")
            calls.append(args)
            if args[:3] == ["codesign", "--verify", "--strict"]:
                return CompletedProcess(args, strict_code, "", "invalid signature" if strict_code else "")
            if args[:2] == ["codesign", "-dv"]:
                return CompletedProcess(args, display_code, "", details if not display_code else "not signed")
            raise AssertionError(f"unexpected command: {args}")

        stdout, stderr = StringIO(), StringIO()
        with patch.object(MACOS_RELEASE.subprocess, "run", side_effect=fake_run), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = MACOS_RELEASE.check_signature(Path("ck-cingulate"))
        return code, stdout.getvalue(), stderr.getvalue(), calls

    def test_valid_developer_id_signature(self):
        code, stdout, stderr, calls = self.run_check()
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, "")
        self.assertIn("codesign --verify --strict passed", stdout)
        self.assertIn("signed by the Developer ID Application certificate of our team", stdout)
        self.assertIn(f"TeamIdentifier={MACOS_RELEASE.TEAM_ID}", stdout)
        self.assertIn("Identifier=ck-cingulate", stdout)
        self.assertIn("hardened runtime and secure timestamp verified", stdout)
        self.assertEqual(calls[0], ["codesign", "--verify", "--strict", "ck-cingulate"])

    def test_missing_or_wrong_signature_fields_refused(self):
        cases = {
            "missing authority": (
                "\n".join(line for line in DETAILS.splitlines() if not line.startswith("Authority=")),
                "Developer ID Application authority",
            ),
            "wrong authority": (DETAILS.replace(IDENTITY, "Developer ID Application: Example Owner (AAAAAAAAAA)"),
                                "wrong Developer ID Application authority"),
            "missing team": (DETAILS.replace(f"TeamIdentifier={MACOS_RELEASE.TEAM_ID}\n", ""),
                             "TeamIdentifier"),
            "wrong team": (DETAILS.replace(f"TeamIdentifier={MACOS_RELEASE.TEAM_ID}", "TeamIdentifier=AAAAAAAAAA"),
                           "TeamIdentifier"),
            "team not set": (DETAILS.replace(f"TeamIdentifier={MACOS_RELEASE.TEAM_ID}", "TeamIdentifier=not set"),
                             "TeamIdentifier"),
            "missing identifier": (DETAILS.replace("Identifier=ck-cingulate\n", ""), "Identifier"),
            "wrong identifier": (DETAILS.replace("Identifier=ck-cingulate", "Identifier=other"), "Identifier"),
            "missing runtime": (DETAILS.replace("flags=0x10000(runtime)", "flags=0x0(none)"),
                                "hardened runtime"),
            "unparseable runtime": (DETAILS.replace("flags=0x10000(runtime)", "flags=unknown"),
                                    "hardened runtime"),
            "missing timestamp": (DETAILS.replace("Timestamp=22 Dec 2026 at 00:25:44\n", ""),
                                  "secure signing timestamp"),
            "timestamp not set": (DETAILS.replace("Timestamp=22 Dec 2026 at 00:25:44", "Timestamp=not set"),
                                  "secure signing timestamp"),
        }
        for name, (details, message) in cases.items():
            with self.subTest(name=name):
                code, stdout, stderr, _ = self.run_check(details)
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn("REFUSING:", stderr)
                self.assertIn(message, stderr)

    def test_strict_verification_failure_refused(self):
        code, stdout, stderr, calls = self.run_check(strict_code=1)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("codesign --verify --strict failed: invalid signature", stderr)
        self.assertEqual(len(calls), 1)

    def test_unreadable_signature_refused(self):
        code, stdout, stderr, _ = self.run_check(display_code=1)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("reading the code signature failed: not signed", stderr)


class SigningTests(unittest.TestCase):
    def run_sign(self, identities=None):
        if identities is None:
            identities = [IDENTITY]
        found = "".join(
            f"  {index}) {'A' * 40} \"{identity}\"\n" for index, identity in enumerate(identities, 1)
        ) + f"     {len(identities)} valid identities found\n"
        calls = []

        def fake_run(args, *, capture_output, text, env):
            calls.append(args)
            if args[0] == "security":
                return CompletedProcess(args, 0, found, "")
            if args[:2] == ["codesign", "--force"]:
                return CompletedProcess(args, 0, "", "")
            if args[:3] == ["codesign", "--verify", "--strict"]:
                return CompletedProcess(args, 0, "", "")
            if args[:2] == ["codesign", "-dv"]:
                return CompletedProcess(args, 0, "", DETAILS)
            raise AssertionError(f"unexpected command: {args}")

        stdout, stderr = StringIO(), StringIO()
        with patch.object(MACOS_RELEASE.subprocess, "run", side_effect=fake_run), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = MACOS_RELEASE.sign(Path("ck-cingulate"))
        return code, stdout.getvalue(), stderr.getvalue(), calls

    def test_signs_with_developer_id_runtime_timestamp_and_identifier(self):
        code, _, stderr, calls = self.run_sign()
        self.assertEqual(code, 0, stderr)
        self.assertEqual(calls[1], [
            "codesign", "--force", "--sign", IDENTITY, "--options", "runtime", "--timestamp",
            "--identifier", "ck-cingulate", "ck-cingulate",
        ])

    def test_missing_or_multiple_developer_identities_refused(self):
        other_team = "Developer ID Application: Example Owner (AAAAAAAAAA)"
        for identities in [[], [other_team], [IDENTITY, IDENTITY]]:
            with self.subTest(identities=identities):
                code, _, stderr, calls = self.run_sign(identities)
                self.assertEqual(code, 1)
                self.assertIn("exactly one valid Developer ID Application", stderr)
                self.assertEqual(len(calls), 1)


class NotarizationTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.key = self.scratch / "notary-key.p8"
        self.key.write_text("private-key-material")
        self.archive = self.scratch / "ck-cingulate-darwin-arm64.zip"
        self.archive.write_bytes(b"ZIP bytes")
        self.credentials = {
            MACOS_RELEASE.NOTARY_KEY_PATH: str(self.key),
            MACOS_RELEASE.NOTARY_KEY_ID: "key-id",
            MACOS_RELEASE.NOTARY_ISSUER_ID: "issuer-id",
        }

    def run_notary(self, response, submit_code=0, log_text="Apple log: package is invalid"):
        calls = []

        def fake_run(args, *, capture_output, text, env):
            self.assertTrue(capture_output and text)
            calls.append(args)
            if args[:3] == ["xcrun", "notarytool", "submit"]:
                return CompletedProcess(args, submit_code, response, "")
            if args[:3] == ["xcrun", "notarytool", "log"]:
                return CompletedProcess(args, 0, log_text, "")
            raise AssertionError(f"unexpected command: {args}")

        stdout, stderr = StringIO(), StringIO()
        with patch.dict(os.environ, self.credentials, clear=True), \
                patch.object(MACOS_RELEASE.subprocess, "run", side_effect=fake_run), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = MACOS_RELEASE.notarize(self.archive)
        return code, stdout.getvalue(), stderr.getvalue(), calls

    def test_accepted_response_passes(self):
        response = json.dumps({"id": "submission-123", "status": "Accepted", "message": "Ready for distribution"})
        code, stdout, stderr, calls = self.run_notary(response)
        self.assertEqual(code, 0, stderr)
        self.assertIn("status=Accepted (submission submission-123)", stdout)
        self.assertEqual(stderr, "")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:4], ["xcrun", "notarytool", "submit", str(self.archive)])
        self.assertIn("--wait", calls[0])
        self.assertIn("--output-format", calls[0])
        self.assertNotIn("private-key-material", calls[0])

    def test_every_non_accepted_status_refused_and_apple_log_printed(self):
        for status in ["Invalid", "In Progress"]:
            with self.subTest(status=status):
                response = json.dumps({"id": "submission-123", "status": status})
                code, _, stderr, calls = self.run_notary(response)
                self.assertEqual(code, 1)
                self.assertIn("notarization status", stderr)
                self.assertIn("Apple notary log for submission submission-123:", stderr)
                self.assertIn("Apple log: package is invalid", stderr)
                self.assertEqual(calls[1][:4], ["xcrun", "notarytool", "log", "submission-123"])

    def test_unparseable_or_incomplete_response_refused(self):
        responses = [
            "",
            "not JSON",
            "[]",
            "null",
            '{"id":"submission-123"}',
            '{"status":"Accepted"}',
            '{"id":"submission-123","status":""}',
            '{"id":"submission-123","status":17}',
            '{"id":17,"status":"Accepted"}',
        ]
        for response in responses:
            with self.subTest(response=response):
                code, _, stderr, _ = self.run_notary(response)
                self.assertEqual(code, 1)
                self.assertIn("REFUSING:", stderr)
                self.assertRegex(stderr, "could not parse|not a JSON object|no submission id|no status")

    def test_submission_failure_refused_even_with_accepted_json(self):
        response = json.dumps({"id": "submission-123", "status": "Accepted"})
        code, _, stderr, calls = self.run_notary(response, submit_code=1)
        self.assertEqual(code, 1)
        self.assertIn("REFUSING:", stderr)
        self.assertEqual(len(calls), 2)

    def test_missing_credentials_refused(self):
        for missing in self.credentials:
            with self.subTest(missing=missing):
                environment = {name: value for name, value in self.credentials.items() if name != missing}
                with patch.dict(os.environ, environment, clear=True), redirect_stderr(StringIO()) as stderr:
                    code = MACOS_RELEASE.notarize(self.archive)
                self.assertEqual(code, 1)
                self.assertIn(missing, stderr.getvalue())

    def test_missing_key_file_refused(self):
        self.key.unlink()
        with patch.dict(os.environ, self.credentials, clear=True), redirect_stderr(StringIO()) as stderr:
            code = MACOS_RELEASE.notarize(self.archive)
        self.assertEqual(code, 1)
        self.assertIn("not a readable file", stderr.getvalue())


class PackagedBinaryVerificationTests(unittest.TestCase):
    def test_online_notarization_check_is_required(self):
        completed = CompletedProcess([], 0, "", "")
        with patch.object(MACOS_RELEASE, "check_signature", return_value=0), \
                patch.object(MACOS_RELEASE, "run_tool", return_value=completed) as run, \
                redirect_stdout(StringIO()):
            code = MACOS_RELEASE.verify(Path("ck-cingulate"))
        self.assertEqual(code, 0)
        run.assert_called_once_with([
            "codesign", "--test-requirement==notarized", "--verify", "--check-notarization", "ck-cingulate",
        ])

    def test_online_notarization_failure_refused(self):
        completed = CompletedProcess([], 1, "", "notarization ticket not found")
        with patch.object(MACOS_RELEASE, "check_signature", return_value=0), \
                patch.object(MACOS_RELEASE, "run_tool", return_value=completed), \
                redirect_stderr(StringIO()) as stderr:
            code = MACOS_RELEASE.verify(Path("ck-cingulate"))
        self.assertEqual(code, 1)
        self.assertIn("online notarization verification failed", stderr.getvalue())
        self.assertIn("notarization ticket not found", stderr.getvalue())

    def test_invalid_signature_skips_online_check(self):
        with patch.object(MACOS_RELEASE, "check_signature", return_value=1), \
                patch.object(MACOS_RELEASE, "run_tool") as run:
            code = MACOS_RELEASE.verify(Path("ck-cingulate"))
        self.assertEqual(code, 1)
        run.assert_not_called()
