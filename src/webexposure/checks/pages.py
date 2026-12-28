"""Judge whether folder listings and admin pages can be opened by everybody.

They are recognised by their title. The rest of the page is not used.
"""

import re
from dataclasses import dataclass

from webexposure.findings import Finding, Status

LISTINGS = "Directory Listings"
ADMIN_PAGES = "Admin Pages"

# Everything in the first group of folders is probably private.
FOLDERS = {
    "/": Status.FAIL,
    "/backup/": Status.FAIL,
    "/backups/": Status.FAIL,
    "/logs/": Status.FAIL,
    "/files/": Status.WARN,
    "/images/": Status.WARN,
    "/old/": Status.WARN,
    "/tmp/": Status.WARN,  # noqa: S108 (a folder on the site, not on this computer)
    "/uploads/": Status.WARN,
    "/wp-content/uploads/": Status.WARN,
}

# Apache, nginx and lighttpd say "Index of /files/", Tomcat and Python "Directory
# listing for ...", and Jetty "Directory: /files/".
LISTING_TITLE = re.compile(r"(index of /|directory listing for |directory: /)", re.I)


@dataclass(frozen=True)
class AdminPage:
    name: str
    title: str  # a part of the title that belongs to this page, in lower case
    status: Status
    advice: str


PHPMYADMIN = AdminPage(
    "phpMyAdmin",
    "phpmyadmin",
    Status.WARN,
    "Everybody can try to log in to your database. Allow only your own addresses, or "
    "remove it if you don't use it.",
)
ADMINER = AdminPage(
    "Adminer",
    "adminer",
    Status.WARN,
    "Everybody can try to log in to your database. Allow only your own addresses, or "
    "remove it if you don't use it.",
)
PHPINFO = AdminPage(
    "phpinfo",
    "phpinfo()",
    Status.FAIL,
    "It shows the settings of the server, which can include passwords. Remove it.",
)
APACHE_STATUS = AdminPage(
    "Apache's status page",
    "apache status",
    Status.FAIL,
    "It can show which pages your visitors open, and their addresses. Allow only your "
    "own addresses.",
)

PAGES = {
    "/phpmyadmin/": PHPMYADMIN,
    "/pma/": PHPMYADMIN,
    "/adminer.php": ADMINER,
    "/adminer/": ADMINER,
    "/phpinfo.php": PHPINFO,
    "/info.php": PHPINFO,
    "/server-status": APACHE_STATUS,
}


@dataclass(frozen=True)
class PageAnswer:
    status: int
    title: str = ""


def is_listing(path: str, title: str) -> bool:
    # Microsoft's IIS uses "example.com - /files/".
    return bool(LISTING_TITLE.match(title)) or title.endswith(f" - {path}")


def check_pages(answers: dict[str, PageAnswer]) -> list[Finding]:
    """Judge the answers for FOLDERS and PAGES.

    A path without an answer couldn't be checked.
    """
    return [*_check_listings(answers), *_check_admin_pages(answers)]


def _check_listings(answers: dict[str, PageAnswer]) -> list[Finding]:
    findings = [
        Finding(
            LISTINGS,
            status,
            f"Anyone can see a list of all files in {path}. Turn off directory "
            "listings in the settings of the web server.",
        )
        for path, status in FOLDERS.items()
        if path in answers
        and answers[path].status == 200
        and is_listing(path, answers[path].title)
    ]
    findings += _unclear(LISTINGS, list(FOLDERS), answers)
    return findings or [
        Finding(
            LISTINGS,
            Status.PASS,
            f"None of {len(FOLDERS)} common folders shows a list of its files.",
        )
    ]


def _check_admin_pages(answers: dict[str, PageAnswer]) -> list[Finding]:
    findings = [
        Finding(
            ADMIN_PAGES,
            page.status,
            f"Anyone can open {page.name} at {path}. {page.advice}",
        )
        for path, page in PAGES.items()
        if path in answers
        and answers[path].status == 200
        and page.title in answers[path].title.lower()
    ]
    findings += _unclear(ADMIN_PAGES, list(PAGES), answers)
    return findings or [
        Finding(
            ADMIN_PAGES,
            Status.PASS,
            f"None of {len(PAGES)} common admin and status pages can be opened.",
        )
    ]


def _unclear(
    check: str, paths: list[str], answers: dict[str, PageAnswer]
) -> list[Finding]:
    unclear = [
        path
        for path in paths
        if path not in answers
        or answers[path].status == 429
        or answers[path].status >= 500
    ]
    if not unclear:
        return []
    message = (
        f"Could not check {', '.join(unclear)}. The site gave no answer, or an error."
    )
    return [Finding(check, Status.WARN, message)]
