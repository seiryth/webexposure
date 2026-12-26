"""Command-line entry point: `webexposure example.com`."""

import argparse
import io
import sys

from webexposure import __version__
from webexposure.browsers import BROWSERS, user_agent_for
from webexposure.findings import Status, short
from webexposure.network import fetch
from webexposure.report import print_report, safe_text
from webexposure.scan import NETWORK_ERRORS, check_https, check_page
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

    url = str(without_login(target))
    user_agent = user_agent_for(args.browser)
    try:
        response = fetch(str(target), user_agent)
    except NETWORK_ERRORS as exc:
        # A broken certificate or outdated TLS also makes the page request fail.
        # Run the HTTPS checks anyway, so the report can say what is wrong.
        https_findings = check_https(target, user_agent)
        if any(f.status is Status.FAIL for f in https_findings):
            print(safe_text(f"Could not load {url}: {short(exc)}"), file=sys.stderr)
            print_report(url, https_findings, args.browser)
            return 1
        print(safe_text(f"Could not reach {url}: {short(exc)}"), file=sys.stderr)
        return 2

    final_url = short(without_login(response.url))
    if response.status_code >= 400:
        print(
            safe_text(
                f"Warning: {final_url} answered with HTTP {response.status_code}. "
                "The headers below come from an error page and may not match the real site."
            ),
            file=sys.stderr,
        )

    findings = check_page(response, user_agent)
    print_report(final_url, findings, args.browser)

    # Exit code 1 when something failed, so the tool can be used in scripts and CI.
    return 1 if any(f.status is Status.FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
