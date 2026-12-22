#!/usr/bin/env python3
"""Build `release-manifest.json`: the minimum subc-core and the store format.

`ck upgrade` copies a store before it starts a release that names a different
format for it, so that `ck upgrade --undo` can put the old one back. Without the
format in the manifest it copies nothing, and a store that has migrated forward
can't be opened by the previous release.
"""

import json
from pathlib import Path
import re
import sys


VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
MIGRATION = re.compile(r"^([0-9]{3})_[a-z0-9_]+\.sql$")
MIGRATIONS = Path("crates/cingulate-store/migrations")


def read_required_core(path: Path) -> str:
    """Return the minimum required subc-core version, refusing malformed values."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise ValueError(f"cannot read workspace.metadata.release.requires_core from {path}") from error

    in_release_metadata = False
    values = []
    for line in lines:
        statement = line.split("#", 1)[0].strip()
        if statement.startswith("[") and statement.endswith("]"):
            in_release_metadata = statement == "[workspace.metadata.release]"
        elif in_release_metadata:
            key, separator, value = statement.partition("=")
            if separator and key.strip() == "requires_core":
                values.append(value.strip())

    if len(values) != 1:
        raise ValueError(f"expected one workspace.metadata.release.requires_core in {path}")
    match = re.fullmatch(r'"([^"]*)"|\'([^\']*)\'', values[0])
    if match is None:
        raise ValueError("workspace.metadata.release.requires_core must be a quoted X.Y.Z string")
    version = match.group(1) if match.group(1) is not None else match.group(2)

    if not isinstance(version, str) or VERSION.fullmatch(version) is None:
        raise ValueError("workspace.metadata.release.requires_core must be plain X.Y.Z digits")
    return version


def read_store_format(migrations: Path) -> int:
    """Return the store's schema version: the number of its last migration."""
    numbers = []
    for path in sorted(migrations.glob("*.sql")):
        match = MIGRATION.fullmatch(path.name)
        if match is None:
            raise ValueError(f"{path} is not named like a migration")
        numbers.append(int(match.group(1)))
    if not numbers or numbers != list(range(1, len(numbers) + 1)):
        raise ValueError(f"migrations in {migrations} must be numbered 001, 002, … without a gap")
    return numbers[-1]


def manifest(root: Path) -> str:
    """Return the text of `release-manifest.json` for the checkout at `root`."""
    return json.dumps({
        "requires_core": read_required_core(root / "Cargo.toml"),
        "stores": {"store.db": read_store_format(root / MIGRATIONS)},
    })


def main() -> int:
    arguments = sys.argv[1:]
    if arguments not in ([], ["--requires-core"]):
        print(f"usage: {sys.argv[0]} [--requires-core]", file=sys.stderr)
        return 2
    try:
        print(read_required_core(Path("Cargo.toml")) if arguments else manifest(Path()))
    except ValueError as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
