#!/usr/bin/env python3
"""Sign and notarize ck-cingulate, or verify the binary extracted from its ZIP."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


BINARY = "ck-cingulate"
TEAM_ID = "5R5846NBPW"
# The certificate also names its owner. The team id identifies it well enough.
DEVELOPER_ID_AUTHORITY = re.compile(rf"Developer ID Application: .+ \({TEAM_ID}\)")
NOTARY_KEY_PATH = "APP_STORE_CONNECT_API_KEY_PATH"
NOTARY_KEY_ID = "APP_STORE_CONNECT_API_KEY_ID"
NOTARY_ISSUER_ID = "APP_STORE_CONNECT_API_ISSUER_ID"


class Refused(Exception):
    """A release requirement was not met."""


def run_tool(arguments):
    """Run a release tool without putting its environment or arguments in logs."""
    environment = dict(os.environ, LC_ALL="C")
    try:
        return subprocess.run(arguments, capture_output=True, text=True, env=environment)
    except OSError as error:
        raise Refused(f"could not run {arguments[0]}: {error}") from error


def output_text(completed):
    return "\n".join(part.strip() for part in (completed.stdout, completed.stderr) if part.strip())


def require_success(completed, description):
    if completed.returncode != 0:
        detail = output_text(completed)
        raise Refused(f"{description} failed" + (f": {detail}" if detail else ""))


def signature_details(binary):
    strict = run_tool(["codesign", "--verify", "--strict", str(binary)])
    require_success(strict, f"{binary}: codesign --verify --strict")

    displayed = run_tool(["codesign", "-dv", "--verbose=4", str(binary)])
    require_success(displayed, f"{binary}: reading the code signature")
    # codesign writes these details to stderr even when it succeeds.
    return output_text(displayed)


def require_signature(binary):
    details = signature_details(binary)
    values = {}
    authorities = []
    for line in details.splitlines():
        key, separator, value = line.partition("=")
        if not separator:
            continue
        key, value = key.strip(), value.strip()
        if key == "Authority":
            authorities.append(value)
        else:
            values.setdefault(key, value)

    if not any(DEVELOPER_ID_AUTHORITY.fullmatch(name) for name in authorities):
        found = next((name for name in authorities if name.startswith("Developer ID")), "missing")
        raise Refused(f"{binary}: wrong Developer ID Application authority: {found}")
    if values.get("TeamIdentifier") != TEAM_ID:
        raise Refused(
            f"{binary}: expected TeamIdentifier={TEAM_ID}, found {values.get('TeamIdentifier', 'missing')}"
        )
    if values.get("Identifier") != BINARY:
        raise Refused(f"{binary}: expected Identifier={BINARY}, found {values.get('Identifier', 'missing')}")

    code_directories = re.findall(
        r"^CodeDirectory\b.*\bflags=0x[0-9a-fA-F]+\(([^)]*)\)", details, re.MULTILINE
    )
    runtimes = [[flag.strip() for flag in flags.split(",")] for flags in code_directories]
    if not runtimes or any("runtime" not in flags for flags in runtimes):
        raise Refused(f"{binary}: the hardened runtime flag is missing")

    timestamp = values.get("Timestamp", "")
    if not timestamp or timestamp.lower() in {"none", "not set"}:
        raise Refused(f"{binary}: a secure signing timestamp is missing")


def check_signature(binary):
    try:
        require_signature(binary)
    except Refused as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1

    print(f"{binary}: codesign --verify --strict passed")
    print(f"{binary}: Identifier={BINARY}")
    print(f"{binary}: signed by the Developer ID Application certificate of our team")
    print(f"{binary}: TeamIdentifier={TEAM_ID}")
    print(f"{binary}: hardened runtime and secure timestamp verified")
    return 0


def sign(binary):
    try:
        found = run_tool(["security", "find-identity", "-v", "-p", "codesigning"])
        require_success(found, "finding a Developer ID Application identity")
        identities = re.findall(r'^\s*\d+\)\s+[0-9a-fA-F]+\s+"([^"]+)"', output_text(found), re.MULTILINE)
        developer_identities = [name for name in identities if DEVELOPER_ID_AUTHORITY.fullmatch(name)]
        if len(developer_identities) != 1:
            raise Refused(
                f"release requires exactly one valid Developer ID Application signing identity of team {TEAM_ID}"
            )

        # The fixed identifier keeps macOS privacy grants attached to this program
        # across releases. The hardened runtime blocks same-user debugger attachment.
        signed = run_tool([
            "codesign", "--force", "--sign", developer_identities[0],
            "--options", "runtime", "--timestamp", "--identifier", BINARY, str(binary),
        ])
        require_success(signed, f"{binary}: Developer ID signing")
    except Refused as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return check_signature(binary)


def notary_credentials():
    credentials = {name: os.environ.get(name, "") for name in (NOTARY_KEY_PATH, NOTARY_KEY_ID, NOTARY_ISSUER_ID)}
    missing = [name for name, value in credentials.items() if not value]
    if missing:
        raise Refused(f"missing App Store Connect credentials: {', '.join(missing)}")
    key_path = Path(credentials[NOTARY_KEY_PATH])
    if not key_path.is_file() or not os.access(str(key_path), os.R_OK):
        raise Refused("App Store Connect API key is not a readable file")
    return credentials


def notary_arguments(operation, subject, credentials):
    return [
        "xcrun", "notarytool", operation, str(subject),
        "--key", credentials[NOTARY_KEY_PATH],
        "--key-id", credentials[NOTARY_KEY_ID],
        "--issuer", credentials[NOTARY_ISSUER_ID],
    ]


def print_notary_log(submission_id, credentials):
    """Apple's log explains a rejected submission; notarytool's summary does not."""
    arguments = notary_arguments("log", submission_id, credentials)
    try:
        completed = run_tool(arguments)
    except Refused as error:
        print(f"Could not retrieve Apple notary log: {error}", file=sys.stderr)
        return
    print(f"Apple notary log for submission {submission_id}:", file=sys.stderr)
    detail = output_text(completed)
    if detail:
        print(detail, file=sys.stderr)
    if completed.returncode != 0:
        print("Apple notary log retrieval failed", file=sys.stderr)


def notarize(archive):
    try:
        credentials = notary_credentials()
        arguments = notary_arguments("submit", archive, credentials)
        arguments.extend(["--output-format", "json", "--wait"])
        completed = run_tool(arguments)
        # Keep Apple's submission summary in the workflow log. Credentials are
        # supplied separately and are not part of this response.
        if completed.stdout.strip():
            print(completed.stdout.strip())
        if completed.stderr.strip():
            print(completed.stderr.strip(), file=sys.stderr)

        payload = None
        parse_problem = None
        try:
            payload = json.loads(completed.stdout)
            if not isinstance(payload, dict):
                parse_problem = "the notary response is not a JSON object"
        except (json.JSONDecodeError, ValueError) as error:
            parse_problem = f"could not parse the notary response: {error}"

        submission_id = payload.get("id") if isinstance(payload, dict) else None
        status = payload.get("status") if isinstance(payload, dict) else None
        if not isinstance(submission_id, str) or not submission_id:
            parse_problem = parse_problem or "the notary response has no submission id"
            submission_id = None
        if not isinstance(status, str) or not status:
            parse_problem = parse_problem or "the notary response has no status"
            status = None

        if completed.returncode != 0 or status != "Accepted" or parse_problem:
            if submission_id:
                print_notary_log(submission_id, credentials)
            if parse_problem:
                raise Refused(f"{archive}: {parse_problem}")
            if completed.returncode != 0:
                raise Refused(f"{archive}: notarytool submit failed with status {status!r}")
            raise Refused(f"{archive}: notarization status was {status!r}, not 'Accepted'")
    except Refused as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1

    print(f"{archive}: Apple notarization status=Accepted (submission {submission_id})")
    # A plain executable cannot carry a stapled notary ticket. Do not alter the
    # accepted ZIP: the extracted binary's online check below and Gatekeeper's
    # download check both ask Apple for the ticket associated with its signature.
    return 0


def verify_notarization(binary):
    # --check-notarization asks Apple instead of relying on a locally cached
    # ticket. Without it, a valid notarized program is refused on a new runner.
    completed = run_tool([
        "codesign", "--test-requirement==notarized", "--verify", "--check-notarization", str(binary),
    ])
    require_success(completed, f"{binary}: online notarization verification")
    print(f"{binary}: codesign requirement =notarized passed with --check-notarization")


def verify(binary):
    if check_signature(binary) != 0:
        return 1
    try:
        verify_notarization(binary)
    except Refused as error:
        print(f"REFUSING: {error}", file=sys.stderr)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="operation", required=True)
    for operation in ("sign", "verify"):
        command = subcommands.add_parser(operation)
        command.add_argument("binary", type=Path)
    notary = subcommands.add_parser("notarize")
    notary.add_argument("archive", type=Path)
    args = parser.parse_args()
    if args.operation == "sign":
        return sign(args.binary)
    if args.operation == "notarize":
        return notarize(args.archive)
    return verify(args.binary)


if __name__ == "__main__":
    raise SystemExit(main())
