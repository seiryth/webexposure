import pytest

from webexposure.target import normalise_target, parse_target


def test_normalise_target() -> None:
    assert normalise_target("example.com") == "https://example.com"
    assert normalise_target("  example.com ") == "https://example.com"
    assert normalise_target("http://example.com") == "http://example.com"


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("[::1]:8443", "https://[::1]:8443"),
        ("münchen.de", "https://xn--mnchen-3ya.de"),
        ("example.com/?next=http://x", "https://example.com/?next=http://x"),
        ("HTTP://example.com", "http://example.com"),
        ("example.com.", "https://example.com"),
        ("http://münchen.de.:81/a.", "http://xn--mnchen-3ya.de:81/a."),
    ],
)
def test_valid_address_is_accepted(target: str, expected: str) -> None:
    assert str(parse_target(target)) == expected
