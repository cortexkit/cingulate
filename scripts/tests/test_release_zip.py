from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
import warnings
from zipfile import ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_zip", ROOT / "scripts/check-release-zip.py")
assert SPEC is not None and SPEC.loader is not None
RELEASE_ZIP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RELEASE_ZIP)

NOTICE = "THIRD-PARTY-NOTICES.md"


class ReleaseZipTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.archive = Path(scratch.name) / "release.zip"

    def run_gate(self, binary, entries=None):
        if entries is not None:
            with ZipFile(self.archive, "w") as archive, warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
                for entry in entries:
                    archive.writestr(entry, b"sample")
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = RELEASE_ZIP.check(self.archive, binary)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_exact_root_entries(self):
        for binary in ["ck-cingulate", "ck-cingulate.exe"]:
            with self.subTest(binary=binary):
                code, stdout, stderr = self.run_gate(binary, [binary, NOTICE])
                self.assertEqual(code, 0, stderr)
                self.assertIn(f"verified ZIP entries: {NOTICE}, {binary}", stdout)

    def test_wrong_entry_list_refused(self):
        for entries in [["ck-cingulate"], [NOTICE], ["ck-cingulate.exe", NOTICE],
                        ["ck-cingulate", f"assets/{NOTICE}"], ["ck-cingulate", NOTICE, "assets/"],
                        ["ck-cingulate", NOTICE, NOTICE]]:
            with self.subTest(entries=entries):
                code, _, stderr = self.run_gate("ck-cingulate", entries)
                self.assertEqual(code, 1)
                self.assertIn("expected ZIP entries", stderr)

    def test_symlink_refused_even_with_the_right_name(self):
        binary = ZipInfo("ck-cingulate")
        binary.create_system = 3  # Unix file mode in the high bits of external_attr.
        binary.external_attr = (stat.S_IFLNK | 0o777) << 16
        code, _, stderr = self.run_gate("ck-cingulate", [binary, NOTICE])
        self.assertEqual(code, 1)
        self.assertIn("ZIP entry 'ck-cingulate' is not a regular file", stderr)

    def test_missing_or_malformed_zip_refused(self):
        for contents in [None, b"not a ZIP"]:
            with self.subTest(contents=contents):
                if contents is not None:
                    self.archive.write_bytes(contents)
                code, _, stderr = self.run_gate("ck-cingulate")
                self.assertEqual(code, 1)
                self.assertIn(f"REFUSING: {self.archive}:", stderr)

    def test_macos_archive_name_refused_even_with_root_entries(self):
        self.archive = self.archive.with_name("ck-cingulate-darwin-arm64.zip")
        code, stdout, stderr = self.run_gate("ck-cingulate", ["ck-cingulate", NOTICE])
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("macOS ZIPs are checked by the macos-module-app action", stderr)

    def test_app_layout_refused(self):
        entries = [
            "Approvals.app/Contents/MacOS/ck-cingulate",
            f"Approvals.app/Contents/Resources/{NOTICE}",
        ]
        code, _, stderr = self.run_gate("Approvals.app/Contents/MacOS/ck-cingulate", entries)
        self.assertEqual(code, 1)
        self.assertIn("expected ZIP entries", stderr)
