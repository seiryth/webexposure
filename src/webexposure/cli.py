"""Command-line entry point: `webexposure example.com`."""

import argparse
import io
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from webexposure import __version__
from webexposure.browsers import BROWSERS, user_agent_for
from webexposure.findings import Status, short
from webexposure.network import fetch
from webexposure.report import json_report, print_report, print_text, safe_text
from webexposure.scan import NETWORK_ERRORS, check_page, find_cause
from webexposure.target import parse_target, without_login


def main(argv: list[str] | None = None) -> int:
    try:
        return run(argv)
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130  # what the shell itself uses for a program stopped with Ctrl+C


def run(argv: list[str] | None) -> int:
    parser = argparse.ArgumentParser(
        prog="webexposure",
        description="Check what a website exposes to the internet. "
        "Only scan websites you own or have permission to test.",
    )
    parser.add_argument("target", help="domain or URL to check, e.g. example.com")
    parser.add_argument(
        "--browser",
        choices=sorted(BROWSERS),
        help="ask for the page this browser gets, because some sites answer tools "
        "differently; webexposure still identifies itself",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        help="also save the report as JSON in this file, replacing it if it exists; "
        "use - to print the JSON instead of the normal report",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    # Output saved to a file on Windows often uses an encoding that lacks many
    # characters. Print those as "\\u2713" instead of crashing on them.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        target = parse_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))  # prints the message and exits with code 2

    # Find this out now, not after a scan that can take a minute.
    if args.json not in (None, "-"):
        if os.path.isdir(args.json):
            parser.error(f"cannot save the report as '{args.json}': that is a folder")
        if not os.path.isdir(os.path.dirname(args.json) or "."):
            parser.error(f"cannot save '{args.json}': the folder does not exist")

    time = datetime.now(UTC)
    url = str(without_login(target))
    user_agent = user_agent_for(args.browser)
    final_url = http_status = error = None
    try:
        response = fetch(str(target), user_agent)
    except NETWORK_ERRORS as exc:
        error = short(exc)
        findings = find_cause(target, user_agent)
        problem = "load" if findings else "reach"
        print(safe_text(f"Could not {problem} {url}: {error}"), file=sys.stderr)
    else:
        final_url = str(without_login(response.url))
        http_status = response.status_code
        if http_status >= 400:
            print(
                safe_text(
                    f"Warning: {short(final_url)} answered with HTTP {http_status}. "
                    "The headers below come from an error page and may not match the real site."
                ),
                file=sys.stderr,
            )
        findings = check_page(response, user_agent)

    if findings and args.json != "-":
        print_report(short(final_url or url), findings, args.browser)

    if args.json is not None:
        report = json_report(
            time=time,
            target=url,
            final_url=final_url,
            http_status=http_status,
            browser=args.browser,
            error=error,
            findings=findings,
        )
        if args.json == "-":
            print_text(report)
        else:
            try:
                Path(args.json).write_text(report + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"Could not save the report: {exc}", file=sys.stderr)
                return 2

    if not findings:
        return 2  # we couldn't reach the site and don't know why
    # Exit code 1 when something failed, so the tool can be used in scripts and CI.
    return 1 if any(f.status is Status.FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
