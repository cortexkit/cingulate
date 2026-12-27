#!/usr/bin/env python3
"""Build `release-manifest.json`: the minimum subc-core, store format and restore method.

`ck upgrade` copies a store before it starts a release that names a different
format for it, so that `ck upgrade --undo` can put the old one back. Without the
format in the manifest it copies nothing, and a store that has migrated forward
can't be opened by the previous release.

Putting the old store back loses what happened since the update. So the manifest
names the last migration that a release has to know, not the last one there is: a
release that can go on with the migrated store keeps it.
"""

import json
from pathlib import Path
import re
import sys


VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
MIGRATION = re.compile(r"^([0-9]{3})_[a-z0-9_]+\.sql$")
MIGRATIONS = Path("crates/cingulate-store/migrations")
# The migration that created `store_floor`. From the next one on, each says whether a
# release that doesn't know it can go on.
FIRST_FLOOR = 44
CAN_GO_ON = "-- Programs that don't know this step can go on."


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
    """Return the number of the last migration that a release has to know."""
    numbers = []
    needed = 0
    for path in sorted(migrations.glob("*.sql")):
        match = MIGRATION.fullmatch(path.name)
        if match is None:
            raise ValueError(f"{path} is not named like a migration")
        number = int(match.group(1))
        numbers.append(number)
        if number <= FIRST_FLOOR:
            needed = number
            continue
        lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
        raises = f"UPDATE store_floor SET step={number};" in lines
        if raises == (CAN_GO_ON in lines):
            raise ValueError(f"{path} must say whether a release that doesn't know it can go on")
        if raises:
            needed = number
    if not numbers or numbers != list(range(1, len(numbers) + 1)):
        raise ValueError(f"migrations in {migrations} must be numbered 001, 002, … without a gap")
    return needed


def manifest(root: Path) -> str:
    """Return the text of `release-manifest.json` for the checkout at `root`."""
    return json.dumps({
        "requires_core": read_required_core(root / "Cargo.toml"),
        "stores": {"store.db": read_store_format(root / MIGRATIONS)},
        "restore": {"how": "command"},
    })


def main() -> int:
    try:
        print(manifest(Path()))
    except ValueError as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
