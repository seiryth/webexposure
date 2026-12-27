"""Judge whether files that should stay private can be downloaded.

Only the status, type and size that a server announces are used, never the contents.
"""

import posixpath
from dataclasses import dataclass

from webexposure.findings import Finding, Status

CHECK = "Exposed Files"

SETTINGS = (
    "Settings like these often contain passwords and keys. Remove the file from the "
    "website, and change every password and key in it."
)
CODE = (
    "With this folder, others can often rebuild the source code and its history. Block "
    "the folder, and change every password and key that was ever saved in it."
)
BACKUP = (
    "A backup can contain the whole website or database. Remove it, and keep backups "
    "outside the website's folder. If it holds personal data, treat it as a data leak."
)
LOG = (
    "Logs can contain errors, personal data and secrets. Move the file out of the "
    "website's folder."
)
LOGIN = (
    "It is made to hold login details or a key. Remove it from the website's folder, "
    "and change what is in it."
)

# Fixed names, because webexposure looks for forgotten files and doesn't guess. HTML
# and PHP pages can't be in here: see looks_like_file().
FILES = {
    "/.env": SETTINGS,
    "/.env.local": SETTINGS,
    "/.env.production": SETTINGS,
    "/.env.bak": SETTINGS,
    "/wp-config.php.bak": SETTINGS,
    "/wp-config.php.old": SETTINGS,
    "/wp-config.php~": SETTINGS,
    "/.wp-config.php.swp": SETTINGS,
    "/config.php.bak": SETTINGS,
    "/docker-compose.yml": SETTINGS,
    "/.git/HEAD": CODE,
    "/.svn/wc.db": CODE,
    "/.hg/requires": CODE,
    "/backup.zip": BACKUP,
    "/backup.tar.gz": BACKUP,
    "/backup.sql": BACKUP,
    "/www.zip": BACKUP,
    "/dump.sql": BACKUP,
    "/database.sql": BACKUP,
    "/db.sql": BACKUP,
    "/debug.log": LOG,
    "/error_log": LOG,
    "/wp-content/debug.log": LOG,
    "/storage/logs/laravel.log": LOG,
    "/.htpasswd": LOGIN,
    "/.aws/credentials": LOGIN,
    "/id_rsa": LOGIN,
}


@dataclass(frozen=True)
class FileAnswer:
    """What a server says about a file, without the file itself."""

    status: int
    content_type: str = ""
    size: int | None = None  # None when the server doesn't say


def looks_like_file(answer: FileAnswer | None) -> bool:
    """Say whether this answer offers a file, and not a page or an error."""
    return (
        answer is not None
        and answer.status == 200
        # Many sites send a normal page instead of "404 Not Found". None of the
        # files that we look for is a page.
        and not answer.content_type.lower().startswith(
            ("text/html", "application/xhtml")
        )
        and answer.size != 0
    )


def made_up_name(path: str, word: str) -> str:
    """Return a name that doesn't exist, but that a server treats like this one.

    Servers often have rules for a folder, for names that start with a dot, or for an
    ending, so those stay the same: "/.git/HEAD" becomes "/.git/word".
    """
    folder, name = posixpath.split(path)
    dot = "." if name.startswith(".") else ""
    return posixpath.join(folder, dot + word + posixpath.splitext(name)[1])


def check_files(
    answers: dict[str, FileAnswer], made_up_answers: dict[str, FileAnswer]
) -> list[Finding]:
    """Judge the answers for FILES. A name without an answer couldn't be checked.

    made_up_answers has the answer for the made_up_name() of each path that looks like
    a file. A site that also "has" that name says yes to everything.
    """
    findings = []
    unclear = []
    for path, advice in FILES.items():
        answer = answers.get(path)
        if answer is None or answer.status == 429 or answer.status >= 500:
            unclear.append(path)
        elif looks_like_file(answer):
            made_up = made_up_answers.get(path)
            if made_up is None or looks_like_file(made_up):
                unclear.append(path)
            else:
                size = "size unknown" if answer.size is None else f"{answer.size} bytes"
                message = f"Anyone can download {path} ({size}). {advice}"
                findings.append(Finding(CHECK, Status.FAIL, message))
    if unclear:
        names = ", ".join(unclear[:3])
        if len(unclear) > 3:
            names += f" and {len(unclear) - 3} more"
        findings.append(
            Finding(
                CHECK,
                Status.WARN,
                f"Could not check {len(unclear)} of {len(FILES)} names: {names}. The "
                "site gave no clear answer, or answers the same for a name that "
                "doesn't exist.",
            )
        )
    if not findings:
        findings.append(
            Finding(
                CHECK,
                Status.PASS,
                f"None of {len(FILES)} names of files that are often left behind can "
                "be downloaded.",
            )
        )
    return findings
