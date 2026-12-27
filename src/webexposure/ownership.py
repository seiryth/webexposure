"""Let people prove that a domain is theirs, by adding a record to its DNS.

Only someone who controls a domain can change its DNS. The record holds a token,
which is calculated from the domain and a secret key on this computer. Everybody can
read the token in DNS, but without the key it is useless for somebody else.

The name and the value of the record follow the advice in the IETF draft "Domain
Control Validation using DNS" (draft-ietf-dnsop-domain-verification-techniques).
"""

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sys
from pathlib import Path

RECORD_NAME = "_webexposure-challenge"
KEY_VARIABLE = "WEBEXPOSURE_KEY"


def key_file() -> Path:
    """Return where the key is saved: in the folder for the user's own settings."""
    if sys.platform == "win32":
        folder = os.environ.get("APPDATA")
    else:
        folder = os.environ.get("XDG_CONFIG_HOME")
    base = Path(folder) if folder else Path.home() / ".config"
    return base / "webexposure" / "key"


def load_key() -> bytes:
    """Return the secret key. The first time, make one and save it.

    Raises ValueError when the key isn't usable, and OSError when the file can't be
    read or written.
    """
    text = os.environ.get(KEY_VARIABLE)
    if text:
        return _parse_key(text, f"The environment variable {KEY_VARIABLE}")

    file = key_file()
    try:
        return _parse_key(file.read_text(encoding="utf-8"), str(file))
    except FileNotFoundError:
        pass
    key = secrets.token_bytes(32)
    file.parent.mkdir(parents=True, exist_ok=True)
    # Only this user may read it. On Windows the folder already takes care of that.
    descriptor = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with open(descriptor, "w", encoding="utf-8") as opened:
        opened.write(key.hex() + "\n")
    return key


def _parse_key(text: str, source: str) -> bytes:
    # Insist on a key that was made here. A short password could be guessed from the
    # token, which is public.
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text.strip()):
        raise ValueError(f"{source} doesn't contain a key of 64 hexadecimal digits")
    return bytes.fromhex(text.strip())


def token_for(key: bytes, domain: str) -> str:
    """Return the token that proves that the owner of this key controls a domain."""
    message = f"webexposure domain verification: {domain}".encode()
    digest = hmac.new(key, message, hashlib.sha256).digest()
    return base64.b32encode(digest[:20]).decode().lower()  # 32 characters


def record_name(domain: str) -> str:
    return f"{RECORD_NAME}.{domain}"


def is_this_computer(host: str) -> bool:
    """Say whether a host is the user's own computer, which needs no proof."""
    host = host.rstrip(".").lower()
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def covering_domains(host: str) -> list[str]:
    """Return the domains whose record counts for a host: itself and its parents.

    Who controls example.com also controls shop.example.com. An ending such as
    "co.uk" can be in the list, but nobody can add a record there.
    """
    labels = host.split(".")
    return [".".join(labels[start:]) for start in range(len(labels) - 1)]


def suggested_domain(host: str) -> str:
    """Return the domain to add the record to. For www.example.com, use example.com."""
    return host.removeprefix("www.") if host.count(".") > 1 else host


def names_to_look_up(host: str, zone: str) -> list[str]:
    """Return every name where the record can be, also after a common mistake."""
    names = [record_name(domain) for domain in covering_domains(host)]
    return [*names, *_wrong_names(suggested_domain(host), zone)]


def _wrong_names(domain: str, zone: str) -> dict[str, str]:
    """Return the names where the record often ends up, and what went wrong."""
    return {
        f"{record_name(domain)}.{zone}": f"'{zone}' is in the name of the record twice",
        domain: f"the record is on {domain} itself, but it needs its own name",
    }


def find_proof(host: str, key: bytes, found: dict[str, list[str]]) -> str | None:
    """Return the domain whose record proves that the user controls the host."""
    for domain in covering_domains(host):
        if _has_token(found.get(record_name(domain), []), token_for(key, domain)):
            return domain
    return None


def find_mistake(
    host: str, zone: str, key: bytes, found: dict[str, list[str]]
) -> str | None:
    """Say what is wrong with the record, if it looks like the user did add one."""
    domain = suggested_domain(host)
    for name, mistake in _wrong_names(domain, zone).items():
        if _has_token(found.get(name, []), token_for(key, domain)):
            return mistake
    if any("token=" in text.lower() for text in found.get(record_name(domain), [])):
        return (
            "the record has another token. Maybe a part of it is missing, or it was "
            "made with the key of another computer"
        )
    return None


def _has_token(texts: list[str], token: str) -> bool:
    return any(_token_in(text) == token for text in texts)


def _token_in(text: str) -> str:
    # Some DNS providers keep quotes that were typed around the value. The draft
    # allows more parts after the token, and a token without "token=".
    parts = text.strip(' "').lower().split()
    return parts[0].removeprefix("token=") if parts else ""


def instructions(host: str, zone: str, key: bytes, mistake: str | None) -> str:
    """Explain which record to add, or how to correct it."""
    domain = suggested_domain(host)
    full_name = record_name(domain)
    # Providers ask for the name without the domain that they manage.
    short_name = full_name.removesuffix(f".{zone}")
    start = (
        f"Almost there: {mistake}.\nCorrect the record for {domain}, so that it looks "
        "like this:"
        if mistake
        else f"No record found for {domain}. To prove that the domain is yours, add "
        "this\nrecord where you manage its DNS:"
    )
    return f"""{start}

  Type   TXT
  Name   {short_name}
  Value  token={token_for(key, domain)}

Most DNS providers add ".{zone}" to the name by themselves. If yours doesn't,
use this name: {full_name}

Then run this command again. It can take from a few minutes to a few hours before a
new record can be seen everywhere."""
