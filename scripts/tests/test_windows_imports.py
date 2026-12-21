from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("windows_imports", ROOT / "scripts/check-windows-imports.py")
assert SPEC is not None and SPEC.loader is not None
IMPORTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTS)


def dumpbin_output(regular, delay=None):
    output = "Dump of file example.exe\n\nFile Type: EXECUTABLE IMAGE\n"
    if regular is not None:
        output += "\n  Image has the following dependencies:\n\n"
        output += "".join(f"    {dll}\n" for dll in regular)
    if delay is not None:
        output += "\n  Image has the following delay load dependencies:\n\n"
        output += "".join(f"    {dll}\n" for dll in delay)
    return output + "\n  Summary\n\n        1000 .text\n"


class WindowsImportsTests(unittest.TestCase):
    def run_gate(self, output=None, *, failure=None):
        stdout, stderr = StringIO(), StringIO()
        with (patch.object(IMPORTS, "find_dumpbin", return_value=Path("dumpbin.exe")),
              patch.object(IMPORTS.subprocess, "check_output", return_value=output, side_effect=failure),
              redirect_stdout(stdout), redirect_stderr(stderr)):
            code = IMPORTS.check(Path("example.exe"))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_allowed_windows_dependencies(self):
        ucrt = "api-ms-win-crt-runtime-l1-1-0.dll"
        code, stdout, stderr = self.run_gate(dumpbin_output(["KERNEL32.dll", ucrt], ["WS2_32.dll"]))
        self.assertEqual(code, 0, stderr)
        self.assertIn(f"regular imports: KERNEL32.dll, {ucrt}", stdout)
        self.assertIn("delay-load imports: WS2_32.dll", stdout)

        code, stdout, stderr = self.run_gate(dumpbin_output(["KERNEL32.dll"]))
        self.assertEqual(code, 0, stderr)
        self.assertIn("delay-load imports: (none)", stdout)

    def test_vc_runtime_rejected_in_either_table(self):
        for dll in ["VCRUNTIME140.dll", "mSvCp140D.DLL", "Vcomp140d.dll", "ConCRT140.dll", "UCRTBASED.dll"]:
            for kind, output in [
                ("regular", dumpbin_output(["KERNEL32.dll", dll])),
                ("delay-load", dumpbin_output(["KERNEL32.dll"], [dll])),
            ]:
                with self.subTest(dll=dll, kind=kind):
                    code, _, stderr = self.run_gate(output)
                    self.assertEqual(code, 1)
                    self.assertIn(f"example.exe: {kind} import {dll}", stderr)

    def test_incomplete_or_unrecognized_output_refuses(self):
        regular = dumpbin_output(["KERNEL32.dll"])
        unexpected_delay_heading = dumpbin_output(["KERNEL32.dll"], ["VCRUNTIME140.dll"]).replace(
            "delay load dependencies", "unexpected heading"
        )
        for output in ["", dumpbin_output(None), dumpbin_output([]),
                       regular.split("Summary")[0], unexpected_delay_heading]:
            with self.subTest(output=output):
                code, _, stderr = self.run_gate(output)
                self.assertEqual(code, 1)
                self.assertIn("REFUSING: example.exe:", stderr)

    def test_missing_or_failed_dumpbin_refuses(self):
        for failure, message in [
            (FileNotFoundError("dumpbin.exe not found"), "dumpbin.exe not found"),
            (subprocess.CalledProcessError(1, ["dumpbin.exe"], output="cannot read PE"),
             "dumpbin.exe exited 1: cannot read PE"),
        ]:
            with self.subTest(message=message):
                code, _, stderr = self.run_gate(failure=failure)
                self.assertEqual(code, 1)
                self.assertIn(f"REFUSING: example.exe: {message}", stderr)
