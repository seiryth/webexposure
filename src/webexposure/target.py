"""Understand the address that the user typed."""

import re

import httpx

from webexposure.network import has_valid_port


def normalise_target(target: str) -> str:
    """Turn 'example.com' into 'https://example.com'. Keep an explicit scheme."""
    target = target.strip()
    # Only look at the start: "://" can also appear later, as in example.com/?u=http://x
    if not re.match(r"[a-z][a-z0-9+.-]*://", target, re.IGNORECASE):
        target = "https://" + target
    return target


def parse_target(target: str) -> httpx.URL:
    """Turn what the user typed into a URL, or raise ValueError saying what is wrong."""
    try:
        url = httpx.URL(normalise_target(target))
        # The network code does these two conversions later. Doing them now catches
        # impossible names, such as "a..b", before anything is sent.
        url.host.encode("idna")
        url.raw_host.decode("ascii").encode("idna")
    except (httpx.InvalidURL, UnicodeError) as exc:
        raise ValueError(f"'{target}' is not a valid address: {exc}") from exc

    # DNS allows a dot at the end, but certificates never have one. Browsers remove it.
    if url.host.endswith("."):
        url = url.copy_with(host=url.host.rstrip("."))

    if url.scheme not in ("http", "https"):
        raise ValueError(f"'{target}' must start with http:// or https://")
    if not url.host:
        raise ValueError(f"'{target}' has no domain name")
    if not has_valid_port(url):
        raise ValueError(f"'{target}' has a port outside 1-65535")
    return url


def without_login(url: httpx.URL) -> httpx.URL:
    """Remove "user:password@", so a saved report doesn't contain a password."""
    return url.copy_with(userinfo=b"")
