from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from typing import Union
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_glibc", ROOT / "scripts/check-release-glibc.py")
assert SPEC is not None and SPEC.loader is not None
RELEASE_GLIBC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RELEASE_GLIBC)

X64 = "x86_64-unknown-linux-gnu"
ARM64 = "aarch64-unknown-linux-gnu"
ELF_X64 = """\
ELF Header:
  Class:                             ELF64
  Machine:                           Advanced Micro Devices X86-64
"""
ELF_ARM64 = ELF_X64.replace("Advanced Micro Devices X86-64", "AArch64")
VERSION_SYMBOLS = """\
Version symbols section '.gnu.version' contains 1 entry:
 Addr: 0x0000000000000800  Offset: 0x000800  Link: 6 (.dynsym)
  000:   a (GLIBC_2.28)

"""
NEEDS_2_28 = """\
Version needs section '.gnu.version_r' contains 2 entries:
 Addr: 0x0000000000001000  Offset: 0x001000  Link: 7 (.dynstr)
  000000: Version: 1  File: libpthread.so.0  Cnt: 1
  0x0010:   Name: GLIBC_2.9  Flags: none  Version: 3
  0x0020: Version: 1  File: libc.so.6  Cnt: 2
  0x0030:   Name: GLIBC_2.28  Flags: none  Version: 2
  0x0040:   Name: GLIBC_2.2.5  Flags: none  Version: 4
"""
DEFINES_2_39 = """\
Version definition section '.gnu.version_d' contains 1 entry:
 Addr: 0x0000000000000f00  Offset: 0x000f00  Link: 7 (.dynstr)
  000000: Rev: 1  Flags: none  Index: 4  Cnt: 1  Name: GLIBC_2.39

"""
ReadelfFixture = Union[str, CompletedProcess[str], OSError]


class ReleaseGlibcTests(unittest.TestCase):
    def run_gate(self, version_info: ReadelfFixture = NEEDS_2_28,
                 header: ReadelfFixture = ELF_X64, target=X64):
        fixtures = {"--file-header": header, "--version-info": version_info}

        def fake_readelf(args, *, env, capture_output, text):
            self.assertEqual(args, ["readelf", "--wide", args[2], "--", "ck-cingulate"])
            self.assertEqual(env["LC_ALL"], "C")
            self.assertTrue(capture_output and text)
            output = fixtures[args[2]]
            if isinstance(output, Exception):
                raise output
            if isinstance(output, CompletedProcess):
                return output
            return CompletedProcess(args, 0, output, "")

        stdout, stderr = StringIO(), StringIO()
        with patch.object(RELEASE_GLIBC.subprocess, "run", side_effect=fake_readelf), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = RELEASE_GLIBC.check(Path("ck-cingulate"), target)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_exact_floor_passes_on_both_architectures(self):
        for header, target in [(ELF_X64, X64), (ELF_ARM64, ARM64)]:
            with self.subTest(target=target):
                code, stdout, stderr = self.run_gate(VERSION_SYMBOLS + NEEDS_2_28, header, target)
                self.assertEqual(code, 0, stderr)
                self.assertIn("requires GLIBC_2.28 (limit GLIBC_2.28)", stdout)

    def test_glibc_2_29_refused(self):
        code, stdout, stderr = self.run_gate(NEEDS_2_28.replace("GLIBC_2.28", "GLIBC_2.29"))
        self.assertEqual(code, 1)
        self.assertIn("requires GLIBC_2.29 (limit GLIBC_2.28)", stdout)
        self.assertIn("glibc requirement exceeds GLIBC_2.28", stderr)

    def test_weak_requirement_above_floor_refused(self):
        code, stdout, stderr = self.run_gate(NEEDS_2_28.replace(
            "GLIBC_2.28  Flags: none", "GLIBC_2.38  Flags: WEAK",
        ))
        self.assertEqual(code, 1)
        self.assertIn("requires GLIBC_2.38 (limit GLIBC_2.28)", stdout)
        self.assertIn("glibc requirement exceeds GLIBC_2.28", stderr)

    def test_no_glibc_requirement_passes(self):
        for output in ["\nNo version information found in this file.\n",
                       DEFINES_2_39 + NEEDS_2_28.replace("GLIBC_", "OTHER_")]:
            with self.subTest(output=output):
                code, stdout, stderr = self.run_gate(output)
                self.assertEqual(code, 0, stderr)
                self.assertIn("no GLIBC version requirements", stdout)

    def test_unparseable_version_info_refused(self):
        for output in ["", "not readelf output", NEEDS_2_28.rstrip().rsplit("\n", 1)[0],
                       DEFINES_2_39.rstrip() + "\n" + NEEDS_2_28,
                       NEEDS_2_28.replace("GLIBC_2.28", "GLIBC_PRIVATE")]:
            with self.subTest(output=output):
                code, stdout, stderr = self.run_gate(output)
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn("REFUSING: ck-cingulate:", stderr)

    def test_missing_readelf_refused(self):
        code, _, stderr = self.run_gate(header=FileNotFoundError("readelf not found"))
        self.assertEqual(code, 1)
        self.assertIn("readelf not found", stderr)

    def test_non_elf_refused(self):
        code, _, stderr = self.run_gate(header=CompletedProcess([], 1, "", "Not an ELF file"))
        self.assertEqual(code, 1)
        self.assertIn("Not an ELF file", stderr)

    def test_readelf_warning_refused_even_on_success(self):
        output = CompletedProcess([], 0, NEEDS_2_28, "readelf: Warning: corrupt version needs")
        code, _, stderr = self.run_gate(output)
        self.assertEqual(code, 1)
        self.assertIn("corrupt version needs", stderr)

    def test_wrong_architecture_refused(self):
        code, _, stderr = self.run_gate(header=ELF_ARM64)
        self.assertEqual(code, 1)
        self.assertIn(f"expected ELF64 for {X64}, found ELF64 AArch64", stderr)
