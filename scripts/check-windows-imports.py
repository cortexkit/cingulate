#!/usr/bin/env python3
"""Refuse a Windows release binary that imports the Visual C++ runtime."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


HEADINGS = {
    "Image has the following dependencies:": "regular",
    "Image has the following delay load dependencies:": "delay-load",
}
DLL_NAME = re.compile(r"[A-Za-z0-9_.-]+[.][A-Za-z0-9_-]+")
VC_PREFIXES = ("vcruntime", "msvcp", "vcomp", "concrt", "ucrtbased")


def find_dumpbin() -> Path:
    if path := shutil.which("dumpbin.exe"):
        return Path(path)

    if not (program_files := os.environ.get("ProgramFiles(x86)")):
        raise FileNotFoundError("dumpbin.exe is not on PATH and ProgramFiles(x86) is unset")
    vswhere = Path(program_files) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    installation = subprocess.check_output(
        [vswhere, "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath", "-utf8"],
        encoding="utf-8",
    ).strip()
    if not installation:
        raise FileNotFoundError("vswhere found no Visual Studio installation with MSVC x64 tools")
    vc = Path(installation) / "VC"
    version = (vc / "Auxiliary/Build/Microsoft.VCToolsVersion.default.txt").read_text().strip()
    return vc / "Tools/MSVC" / version / "bin/Hostx64/x64/dumpbin.exe"


def parse_dependencies(output: str) -> dict[str, list[str]]:
    imports = {}
    kind = None
    for line in map(str.strip, output.splitlines()):
        if line == "Summary":
            if imports and all(imports.values()):
                return imports
            break
        if line in HEADINGS:
            kind = HEADINGS[line]
            if kind in imports:
                raise ValueError(f"duplicate {kind} dependency section in dumpbin output")
            imports[kind] = []
        elif kind is not None and line:
            if not DLL_NAME.fullmatch(line):
                raise ValueError(f"unexpected line in dumpbin's {kind} dependency section: {line!r}")
            imports[kind].append(line)
    raise ValueError("dumpbin did not print a complete dependency list")


def check(binary: Path) -> int:
    try:
        output = subprocess.check_output(
            [find_dumpbin(), "/dependents", binary.absolute()],
            env={**os.environ, "VSLANG": "1033"},
            stderr=subprocess.STDOUT,
            text=True,
        )
        imports = parse_dependencies(output)
    except subprocess.CalledProcessError as error:
        print(f"REFUSING: {binary}: {Path(error.cmd[0]).name} exited {error.returncode}: "
              f"{error.output.strip()}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"REFUSING: {binary}: {error}", file=sys.stderr)
        return 1

    failed = False
    for kind in HEADINGS.values():
        dlls = imports.get(kind, [])
        print(f"{binary}: {kind} imports: {', '.join(dlls) or '(none)'}", flush=True)
        for dll in dlls:
            if dll.casefold().startswith(VC_PREFIXES):
                print(f"REFUSING: {binary}: {kind} import {dll} requires the Visual C++ runtime",
                      file=sys.stderr)
                failed = True
    return int(failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    raise SystemExit(check(parser.parse_args().binary))
