#!/usr/bin/env python3
"""Reject Linux release binaries with glibc requirements newer than 2.28."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Optional


GLIBC_LIMIT = (2, 28)
MACHINES = {
    "x86_64-unknown-linux-gnu": "Advanced Micro Devices X86-64",
    "aarch64-unknown-linux-gnu": "AArch64",
}
VERSION_SECTION = re.compile(
    r"Version (symbols|definition|needs) section '[^']+' contains (\d+) entr(?:y|ies):"
)
SECTION_ADDRESS = re.compile(r"Addr: 0x[0-9a-f]+\s+Offset: 0x[0-9a-f]+\s+Link: \d+ \(.+\)")
# GNU readelf omits the 0x prefix when the offset is zero.
NEED_FILE = re.compile(r"(?:0x)?[0-9a-f]+:\s+Version: \d+\s+File: \S+\s+Cnt: (\d+)")
NEED_NAME = re.compile(r"(?:0x)?[0-9a-f]+:\s+Name: (\S+)\s+Flags: .+\s+Version: \d+")
OTHER_ROWS = {
    "symbols": re.compile(r"[0-9a-f]+:\s+[0-9a-f]+h?\s*\("),
    "definition": re.compile(r"(?:0x)?[0-9a-f]+:\s+(?:Rev|Parent \d+): "),
}


def readelf(binary: Path, option: str) -> str:
    result = subprocess.run(
        ["readelf", "--wide", option, "--", str(binary)],
        env=dict(os.environ, LC_ALL="C"), capture_output=True, text=True,
    )
    # GNU readelf can report malformed data on stderr without a nonzero exit.
    if result.returncode or result.stderr:
        raise ValueError(result.stderr.strip() or f"readelf exited with status {result.returncode}")
    return result.stdout


def check_architecture(header: str, target: str) -> None:
    elf_class = re.findall(r"^\s*Class:[ \t]+(\S+)[ \t]*$", header, re.M)
    machine = re.findall(r"^\s*Machine:[ \t]+(.+)$", header, re.M)
    if not header.startswith("ELF Header:\n") or len(elf_class) != 1 or len(machine) != 1:
        raise ValueError("could not parse ELF header from readelf")
    if elf_class != ["ELF64"] or machine != [MACHINES[target]]:
        raise ValueError(f"expected ELF64 for {target}, found {elf_class[0]} {machine[0]}")


def required_glibc(version_info: str) -> Optional[tuple[int, ...]]:
    version_info = version_info.strip()
    if version_info == "No version information found in this file.":
        return None

    highest = None
    for section in re.split(r"\n[ \t]*\n", version_info):
        lines = iter(section.splitlines())
        heading = VERSION_SECTION.fullmatch(next(lines, "").strip())
        if not heading or not SECTION_ADDRESS.fullmatch(next(lines, "").strip()):
            raise ValueError("could not parse readelf version information")

        # Version definitions are exports, not requirements. Parse only the
        # version needs, including every entry regardless of its flags.
        if heading[1] != "needs":
            rows = list(lines)
            if not rows or any(not OTHER_ROWS[heading[1]].match(row.strip()) for row in rows):
                raise ValueError(f"could not parse readelf version {heading[1]} section")
            continue
        for _ in range(int(heading[2])):
            library = NEED_FILE.fullmatch(next(lines, "").strip())
            if not library:
                raise ValueError("could not parse readelf version needs library")
            for _ in range(int(library[1])):
                need = NEED_NAME.fullmatch(next(lines, "").strip())
                if not need:
                    raise ValueError("could not parse readelf version needs entry")
                if not need[1].startswith("GLIBC_"):
                    continue
                version = need[1].removeprefix("GLIBC_")
                if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version):
                    raise ValueError(f"cannot compare unrecognized glibc requirement {need[1]}")
                parsed = tuple(map(int, version.split(".")))
                highest = parsed if highest is None else max(highest, parsed)
        if next(lines, None) is not None:
            raise ValueError("unexpected rows in readelf version needs section")
    return highest


def check(binary: Path, target: str) -> int:
    try:
        check_architecture(readelf(binary, "--file-header"), target)
        highest = required_glibc(readelf(binary, "--version-info"))
        if highest is None:
            print(f"{binary}: no GLIBC version requirements")
            return 0

        version = ".".join(map(str, highest))
        limit = ".".join(map(str, GLIBC_LIMIT))
        print(f"{binary}: requires GLIBC_{version} (limit GLIBC_{limit})")
        if highest > GLIBC_LIMIT:
            raise ValueError(f"glibc requirement exceeds GLIBC_{limit}")
    except (OSError, ValueError) as error:
        print(f"REFUSING: {binary}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("target", choices=MACHINES)
    args = parser.parse_args()
    raise SystemExit(check(args.binary, args.target))
