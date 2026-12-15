"""Command-line entry point: `webexposure example.com`."""

import argparse
import sys

import httpx

from webexposure import USER_AGENT, __version__
from webexposure.checks.headers import check_headers
from webexposure.findings import Finding, Status


def normalise_target(target: str) -> str:
    """Turn 'example.com' into 'https://example.com'. Keep an explicit scheme."""
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    return target


def fetch(url: str) -> httpx.Response:
    """Make a single, normal GET request, the same as a browser visiting the page."""
    return httpx.get(
        url,
        headers={"User-Agent": USER_AGENT},
        follow_redirects=True,
        timeout=10.0,
    )


def print_report(url: str, findings: list[Finding]) -> None:
    print(f"\nwebexposure {__version__}: public check of {url}\n")
    width = max(len(f.check) for f in findings)
    for f in findings:
        print(f"  [{f.status.value}]  {f.check:<{width}}  {f.message}")

    counts = {s: sum(f.status is s for f in findings) for s in Status}
    print(
        f"\n  {counts[Status.PASS]} passed, {counts[Status.WARN]} warnings, "
        f"{counts[Status.FAIL]} failed\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webexposure",
        description="Check what a website exposes to the internet. "
        "Only scan websites you own or have permission to test.",
    )
    parser.add_argument("target", help="domain or URL to check, e.g. example.com")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    url = normalise_target(args.target)
    try:
        response = fetch(url)
    except httpx.HTTPError as exc:
        print(f"Could not reach {url}: {exc}", file=sys.stderr)
        return 2

    if response.status_code >= 400:
        print(
            f"Warning: {response.url} answered with HTTP {response.status_code}. "
            "The headers below come from an error page and may not match the real site.",
            file=sys.stderr,
        )

    findings = check_headers(response.headers)
    print_report(str(response.url), findings)

    # Exit code 1 when something failed, so the tool can be used in scripts and CI.
    return 1 if any(f.status is Status.FAIL for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
