import json
from datetime import UTC, datetime

import pytest

from webexposure import __version__
from webexposure.findings import Finding, Status
from webexposure.report import json_report, safe_text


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


def test_json_report() -> None:
    text = json_report(
        time=datetime(2027, 1, 15, 9, 30, tzinfo=UTC),
        target="https://example.com",
        final_url="https://www.example.com/",
        http_status=200,
        browser=None,
        deep_url="https://www.example.com",
        error=None,
        findings=[
            Finding("SPF", Status.PASS, "Fine."),
            Finding("Server", Status.WARN, "Shows '\x1b[2Jæ\u202e'."),
        ],
    )

    # A change here can break somebody's script: see json_report.
    assert json.loads(text) == {
        "format_version": 1,
        "webexposure_version": __version__,
        "time": "2027-01-15T09:30:00Z",
        "target": "https://example.com",
        "final_url": "https://www.example.com/",
        "http_status": 200,
        "browser": None,
        "deep_check_url": "https://www.example.com",
        "error": None,
        "summary": {"PASS": 1, "WARN": 1, "FAIL": 0},
        "findings": [
            {"check": "SPF", "status": "PASS", "message": "Fine."},
            {
                "check": "Server",
                "status": "WARN",
                "message": "Shows '\\x1b[2Jæ\\u202e'.",
            },
        ],
    }
    assert text.isascii()  # works in every terminal and with every encoding
