#!/usr/bin/env python3
"""Put the files of a release together, check them, and find the run that made them.

A version is built once. People install and test the files of that one run, and a tag
publishes exactly those files, so a customer never gets a build that nobody has tried.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from zipfile import BadZipFile, ZipFile


ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = {
    "darwin-arm64": "Approvals.app/Contents/MacOS/ck-cingulate",
    "darwin-x64": "Approvals.app/Contents/MacOS/ck-cingulate",
    "linux-arm64": "ck-cingulate",
    "linux-x64": "ck-cingulate",
    "windows-arm64": "ck-cingulate.exe",
    "windows-x64": "ck-cingulate.exe",
}
MANIFEST = "release-manifest.json"
# The docs site publishes this page from the release.
PAGE = "module-cingulate.md"
CAUSES = "causes-cingulate.json"
CAUSES_SAMPLE = Path("test-vectors/causes-cingulate-v1") / CAUSES
ARTIFACT = "release-files"
WORKFLOW = ".github/workflows/release.yml"


def archives() -> list[str]:
    return [f"ck-cingulate-{system}.zip" for system in PROGRAMS]


def with_sums(names: list[str]) -> set[str]:
    return {file for name in names for file in (name, f"{name}.sha256")}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def page() -> bytes:
    return (ROOT / "docs/module/cingulate.md").read_bytes()


def manifest() -> bytes:
    script = ROOT / "scripts/release-manifest.py"
    made = subprocess.run([sys.executable, script], cwd=ROOT, check=True, stdout=subprocess.PIPE)
    return made.stdout


def require_only(folder: Path, expected: set[str]) -> None:
    found = {path.name for path in folder.iterdir()}
    if found != expected:
        raise ValueError(
            f"{folder}: missing {sorted(expected - found)}, unexpected {sorted(found - expected)}"
        )


def check_commit(commit: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"{commit!r} is not a full commit id")


def check_sum(path: Path) -> None:
    sums = path.with_name(f"{path.name}.sha256").read_text(encoding="ascii").split()
    # Git Bash on Windows marks a binary file with a star.
    if len(sums) != 2 or sums[0] != digest(path) or sums[1].removeprefix("*") != path.name:
        raise ValueError(f"{path.name}: the checksum doesn't belong to this file")


def check_archives(folder: Path, commit: str) -> None:
    for system, program in PROGRAMS.items():
        path = folder / f"ck-cingulate-{system}.zip"
        check_sum(path)
        with ZipFile(path) as archive:
            if commit.encode() not in archive.read(program):
                raise ValueError(f"{path.name}: {program} doesn't name commit {commit}")


def assemble(built: Path, output: Path, commit: str) -> None:
    """Copy the packages of all systems and add the manifest, docs page and causes."""
    check_commit(commit)
    require_only(built, with_sums(archives()))
    output.mkdir(parents=True)
    for path in built.iterdir():
        shutil.copyfile(path, output / path.name)
    (output / MANIFEST).write_bytes(manifest())
    for name, contents in ((PAGE, page()), (CAUSES, (ROOT / CAUSES_SAMPLE).read_bytes())):
        (output / name).write_bytes(contents)
        (output / f"{name}.sha256").write_text(f"{digest(output / name)}  {name}\n", encoding="ascii")
    check(output, commit)


def check(folder: Path, commit: str) -> None:
    """The folder holds the release of the checked-out commit and nothing else."""
    check_commit(commit)
    require_only(folder, with_sums([*archives(), PAGE, CAUSES]) | {MANIFEST})
    check_archives(folder, commit)
    check_sum(folder / PAGE)
    if (folder / PAGE).read_bytes() != page():
        raise ValueError(f"{PAGE} differs from docs/module/cingulate.md")
    check_sum(folder / CAUSES)
    if (folder / CAUSES).read_bytes() != (ROOT / CAUSES_SAMPLE).read_bytes():
        raise ValueError(f"{CAUSES} differs from {CAUSES_SAMPLE}")
    if (folder / MANIFEST).read_bytes() != manifest():
        raise ValueError(f"{MANIFEST} differs from what this commit says")
    for path in sorted(folder.iterdir()):
        print(f"{digest(path)}  {path.name}")


def github(path: str) -> dict:
    reply = subprocess.run(["gh", "api", path], check=True, stdout=subprocess.PIPE)
    return json.loads(reply.stdout)


def tested_run(commit: str, repository: str) -> int:
    """The one run that made this commit's files. With two, nobody could say which
    files were tested, so that stops the release."""
    check_commit(commit)
    actions = f"repos/{repository}/actions"
    ids = set()
    page = 1
    while True:
        artifacts = github(f"{actions}/artifacts?name={ARTIFACT}&per_page=100&page={page}")["artifacts"]
        ids.update(
            artifact["workflow_run"]["id"]
            for artifact in artifacts
            if not artifact["expired"] and artifact["workflow_run"]["head_sha"] == commit
        )
        # A match on this page doesn't rule out another build of the same commit.
        if len(artifacts) < 100:
            break
        page += 1
    runs = []
    for run_id in sorted(ids):
        run = github(f"{actions}/runs/{run_id}")
        made = (run["event"], run["conclusion"], run["path"].partition("@")[0])
        if made == ("workflow_dispatch", "success", WORKFLOW):
            runs.append(run_id)
    if not runs:
        raise ValueError(f"no finished run made files from {commit}; build and test them first")
    if len(runs) > 1:
        raise ValueError(
            f"the runs {runs} all made files from {commit}; delete those that weren't tested"
        )
    return runs[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    making = commands.add_parser("assemble")
    making.add_argument("built", type=Path)
    making.add_argument("output", type=Path)
    making.add_argument("commit")
    checking = commands.add_parser("check")
    checking.add_argument("folder", type=Path)
    checking.add_argument("commit")
    commands.add_parser("tested-run").add_argument("commit")
    args = parser.parse_args()
    try:
        if args.command == "assemble":
            assemble(args.built, args.output, args.commit)
        elif args.command == "check":
            check(args.folder, args.commit)
        else:
            print(tested_run(args.commit, os.environ["GITHUB_REPOSITORY"]))
    except (BadZipFile, KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"REFUSING: {error}\n")


if __name__ == "__main__":
    main()
