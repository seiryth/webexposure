import pytest

from webexposure.checks.files import (
    FILES,
    FileAnswer,
    check_files,
    looks_like_file,
    made_up_name,
)
from webexposure.findings import Status

MISSING = FileAnswer(404, "text/html", 100)
FOUND = FileAnswer(200, "text/plain", 512)
NOTHING = dict.fromkeys(FILES, MISSING)


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (FOUND, True),
        (FileAnswer(200), True),  # no type and no size
        (FileAnswer(200, "text/html; charset=utf-8", 512), False),
        (FileAnswer(200, "TEXT/HTML"), False),
        (FileAnswer(200, "text/plain", 0), False),
        (FileAnswer(301, "text/plain", 512), False),
        (FileAnswer(403, "text/plain", 512), False),
        (None, False),
    ],
)
def test_looks_like_file(answer: FileAnswer | None, expected: bool) -> None:
    assert looks_like_file(answer) is expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/.env", "/.word"),
        ("/.env.local", "/.word.local"),
        ("/.git/HEAD", "/.git/word"),
        ("/backup.zip", "/word.zip"),
        ("/wp-config.php~", "/word.php~"),
        ("/wp-content/debug.log", "/wp-content/word.log"),
        ("/id_rsa", "/word"),
    ],
)
def test_made_up_name(path: str, expected: str) -> None:
    assert made_up_name(path, "word") == expected


def test_no_exposed_files() -> None:
    [finding] = check_files(NOTHING, {})

    assert finding.status is Status.PASS


def test_every_exposed_file_is_reported() -> None:
    answers = NOTHING | {"/.env": FOUND, "/backup.zip": FileAnswer(200)}
    made_up = {"/.env": MISSING, "/backup.zip": MISSING}

    findings = check_files(answers, made_up)

    assert [f.status for f in findings] == [Status.FAIL, Status.FAIL]
    assert "/.env (512 bytes)" in findings[0].message
    assert "/backup.zip (size unknown)" in findings[1].message


def test_site_that_says_yes_to_every_name() -> None:
    [finding] = check_files(dict.fromkeys(FILES, FOUND), dict.fromkeys(FILES, FOUND))

    assert finding.status is Status.WARN
    assert f"{len(FILES)} of {len(FILES)}" in finding.message
    assert "/.env, /.env.local, /.env.production and" in finding.message


@pytest.mark.parametrize("answer", [FileAnswer(429), FileAnswer(503), None])
def test_file_without_a_clear_answer(answer: FileAnswer | None) -> None:
    answers = {path: a for path, a in NOTHING.items() if path != "/.env"}
    if answer:
        answers["/.env"] = answer

    [finding] = check_files(answers, {})

    assert finding.status is Status.WARN
    assert "names: /.env." in finding.message


def test_made_up_name_without_an_answer_is_not_a_failure() -> None:
    [finding] = check_files(NOTHING | {"/.env": FOUND}, {})

    assert finding.status is Status.WARN
