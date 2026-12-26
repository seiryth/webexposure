import pytest

from webexposure.report import safe_text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("nginx/1.25 (Ubuntu) æøå ✓", "nginx/1.25 (Ubuntu) æøå ✓"),
        ("\x1b[2J", "\\x1b[2J"),  # clears the screen
        ("a\r\nb", "a\\r\\nb"),
        ("\x9b2J", "\\x9b2J"),  # the one-character form of \x1b[
        ("\u202eabc", "\\u202eabc"),  # shows the text after it in reverse
    ],
)
def test_safe_text(text: str, expected: str) -> None:
    assert safe_text(text) == expected
