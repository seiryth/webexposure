import pytest

from webexposure.checks.pages import FOLDERS, PAGES, PageAnswer, check_pages, is_listing
from webexposure.findings import Status

MISSING = dict.fromkeys([*FOLDERS, *PAGES], PageAnswer(404, "Not Found"))


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Index of /files/", True),
        ("Index of /files", True),
        ("Directory listing for /files/", True),
        ("Directory Listing For [/files/]", True),
        ("Directory: /files/", True),
        ("example.com - /files/", True),
        ("Index of our products", False),
        ("Our files", False),
        ("", False),
    ],
)
def test_title_of_a_listing(title: str, expected: bool) -> None:
    assert is_listing("/files/", title) is expected


def test_nothing_found() -> None:
    listings, admin = check_pages(MISSING)

    assert listings.status is admin.status is Status.PASS


def test_listings() -> None:
    found = {path: PageAnswer(200, f"Index of {path}") for path in ("/", "/uploads/")}

    root, uploads, admin = check_pages(MISSING | found)

    assert root.status is Status.FAIL
    assert "files in /. " in root.message
    assert uploads.status is Status.WARN
    assert admin.status is Status.PASS


@pytest.mark.parametrize(
    ("path", "title", "status"),
    [
        ("/phpmyadmin/", "phpMyAdmin", Status.WARN),
        ("/pma/", "db.example.com | phpMyAdmin 5.2.1", Status.WARN),
        ("/adminer.php", "Login - Adminer", Status.WARN),
        ("/info.php", "PHP 8.4.1 - phpinfo()", Status.FAIL),
        ("/server-status", "Apache Status", Status.FAIL),
        ("/server-status", "Our shop", Status.PASS),  # a page for every address
    ],
)
def test_admin_pages(path: str, title: str, status: Status) -> None:
    _, admin = check_pages(MISSING | {path: PageAnswer(200, title)})

    assert admin.status is status
    assert (path in admin.message) is (status is not Status.PASS)


def test_protected_page_is_fine() -> None:
    _, admin = check_pages(MISSING | {"/phpmyadmin/": PageAnswer(401, "phpMyAdmin")})

    assert admin.status is Status.PASS


@pytest.mark.parametrize("status", [429, 500])
def test_pages_without_a_clear_answer(status: int) -> None:
    answers = MISSING | {"/logs/": PageAnswer(status)}
    del answers["/pma/"]

    listings, admin = check_pages(answers)

    assert listings.status is admin.status is Status.WARN
    assert "check /logs/." in listings.message
    assert "check /pma/." in admin.message
