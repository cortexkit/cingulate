#!/usr/bin/env python3
"""Require exactly the binary and third-party notices at the root of a Linux or Windows release ZIP."""

import argparse
from pathlib import Path
import stat
import sys
from zipfile import BadZipFile, ZipFile


def check(archive: Path, binary: str) -> int:
    # macOS ZIPs hold Approvals.app with the notices inside it instead. The
    # macos-module-app action checks their layout and contents.
    if "-darwin-" in archive.name:
        print(f"REFUSING: {archive}: macOS ZIPs are checked by the macos-module-app action", file=sys.stderr)
        return 1
    expected = sorted([binary, "THIRD-PARTY-NOTICES.md"])
    try:
        with ZipFile(archive) as zipped:
            entries = zipped.infolist()
        names = sorted(entry.orig_filename for entry in entries)
        if names != expected:
            raise ValueError(f"expected ZIP entries {expected!r}; found {names!r}")
        for entry in entries:
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if entry.is_dir() or mode not in {0, stat.S_IFREG}:
                raise ValueError(f"ZIP entry {entry.filename!r} is not a regular file")
    except (OSError, ValueError, BadZipFile) as error:
        print(f"REFUSING: {archive}: {error}", file=sys.stderr)
        return 1

    print(f"{archive}: verified ZIP entries: {', '.join(names)}")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("binary")
    args = parser.parse_args()
    raise SystemExit(check(args.archive, args.binary))
