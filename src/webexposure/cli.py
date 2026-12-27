"""Command-line entry point: `webexposure example.com`."""

import argparse
import io
import os
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

from webexposure import __version__, ownership
from webexposure.browsers import BROWSERS, user_agent_for
from webexposure.findings import Finding, Status, short
from webexposure.network import fetch, fetch_text_records, find_domain
from webexposure.report import json_report, print_report, print_text, safe_text
from webexposure.scan import (
    NETWORK_ERRORS,
    check_files_of,
    check_page,
    check_pages_of,
    check_ports_of,
    find_cause,
    short_reason,
)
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
        "--verify",
        action="store_true",
        help="prove that the domain is yours, by adding a record to its DNS; the "
        "deep check needs this",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="also look for files and services that should not be public; needs proof that the domain "
        "is yours, except for a site on this computer",
    )
    parser.add_argument(
        "--skip-ports",
        action="store_true",
        help="leave the port check out of the deep check, because many hosting "
        "companies don't allow port scans",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    if args.skip_ports and not args.deep:
        parser.error("--skip-ports only works together with --deep")

    # Output saved to a file on Windows often uses an encoding that lacks many
    # characters. Print those as "\\u2713" instead of crashing on them.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        target = parse_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))  # prints the message and exits with code 2

    if args.verify:
        if args.browser or args.deep or args.json is not None:
            parser.error("--verify can't be combined with --browser, --deep or --json")
        return verify(target.raw_host.decode("ascii"))

    # Find this out now, not after a scan that can take a minute.
    if args.json not in (None, "-"):
        if os.path.isdir(args.json):
            parser.error(f"cannot save the report as '{args.json}': that is a folder")
        if not os.path.isdir(os.path.dirname(args.json) or "."):
            parser.error(f"cannot save '{args.json}': the folder does not exist")

    # Without proof, not a single request is sent to the site.
    if args.deep and not may_check(target):
        return 2

    time = datetime.now(UTC)
    url = str(without_login(target))
    user_agent = user_agent_for(args.browser)
    final_url = deep_url = http_status = error = None
    try:
        response = fetch(str(target), user_agent)
    except NETWORK_ERRORS as exc:
        error = short(exc)
        findings = find_cause(target, user_agent)
        problem = "load" if findings else "reach"
        print(safe_text(f"Could not {problem} {url}: {error}"), file=sys.stderr)
        if args.deep:
            print("The deep check was skipped.", file=sys.stderr)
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
        if args.deep:
            site = site_for_deep_check(target, response.url)
            findings += deep_check(site, user_agent, skip_ports=args.skip_ports)
            deep_url = str(without_login(site).join("/")).rstrip("/")

    if findings and args.json != "-":
        print_report(short(final_url or url), findings, args.browser, deep_url)

    if args.json is not None:
        report = json_report(
            time=time,
            target=url,
            final_url=final_url,
            http_status=http_status,
            browser=args.browser,
            deep_url=deep_url,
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


def site_for_deep_check(target: httpx.URL, final_url: httpx.URL) -> httpx.URL:
    """Return the site where the user's address ends up, if the proof counts there.

    The files of example.com are often on www.example.com. A redirect to somebody
    else's site must never be checked, so then it is the address that the user typed.
    """
    if final_url.raw_host == target.raw_host or may_check(final_url):
        return final_url
    return target


def deep_check(site: httpx.URL, user_agent: str, *, skip_ports: bool) -> list[Finding]:
    """Run the deep check. Only call this for a site that belongs to the user."""
    host = site.raw_host.decode("ascii")
    print("Running the deep check. This can take a minute or two.", file=sys.stderr)
    findings = check_files_of(site, user_agent)
    findings += check_pages_of(site, user_agent)
    # On the user's own computer, an open port isn't open to the internet.
    if not skip_ports and not ownership.is_this_computer(host):
        findings += check_ports_of(host)
    return findings


def may_check(url: httpx.URL) -> bool:
    """Say whether the user may run the deep check here. Print the reason if not."""
    host = url.raw_host.decode("ascii")
    if ownership.is_this_computer(host):
        return True
    proof = look_up_proof(host)
    if proof is None:
        return False
    if proof.domain is None:
        host = ownership.suggested_domain(proof.host)
        print(
            f"No deep check of {proof.host}: there is no proof that it is yours. To add "
            f"it, run: webexposure --verify {host}",
            file=sys.stderr,
        )
    return proof.domain is not None


def verify(host: str) -> int:
    """Check the proof that a domain belongs to the user, or explain how to add it."""
    proof = look_up_proof(host)
    if proof is None:
        return 2
    if proof.domain is None:
        print_text(proof.instructions())
        return 1
    print_text(
        f"Verified: {proof.domain} is yours. This also counts for all its subdomains.\n"
        "Keep the record, because it is checked again every time."
    )
    return 0


@dataclass(frozen=True)
class Proof:
    """What DNS says about who controls a host."""

    host: str
    zone: str
    key: bytes = field(repr=False)
    found: dict[str, list[str]]

    @property
    def domain(self) -> str | None:
        """The domain with the right record, or None when there is no proof."""
        return ownership.find_proof(self.host, self.key, self.found)

    def instructions(self) -> str:
        mistake = ownership.find_mistake(self.host, self.zone, self.key, self.found)
        return ownership.instructions(self.host, self.zone, self.key, mistake)


def look_up_proof(host: str) -> Proof | None:
    """Look up the records of a host. Print the reason when that isn't possible."""
    host = host.rstrip(".").lower()
    try:
        zone = find_domain(host)
        if zone is None:
            print(
                f"'{host}' is not a domain on the internet, so there is no way to "
                "prove that it is yours.",
                file=sys.stderr,
            )
            return None
        found = fetch_text_records(ownership.names_to_look_up(host, zone))
    except NETWORK_ERRORS as exc:
        print(f"Could not check {host}: {short_reason(exc)}", file=sys.stderr)
        return None
    try:
        key = ownership.load_key()
    except (OSError, ValueError, RuntimeError) as exc:
        # RuntimeError: Python can't find the user's own folder.
        print(f"Could not use your key: {exc}", file=sys.stderr)
        return None
    return Proof(host, zone, key, found)


if __name__ == "__main__":
    sys.exit(main())
