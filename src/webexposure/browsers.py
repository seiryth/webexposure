"""Ask a site for the version of a page that it sends to a browser.

Some sites answer a tool they don't know differently than a browser, for example
without security headers. They usually decide this from the User-Agent.
"""

from webexposure import USER_AGENT

# The User-Agent each browser sends on Windows. Sites can treat old versions
# differently, so update the version numbers before a release (see RELEASING.md).
BROWSERS = {
    "chrome": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ),
    "firefox": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) "
        "Gecko/20100101 Firefox/162.0"
    ),
}


def user_agent_for(browser: str | None) -> str:
    """Return the User-Agent to send, with or without posing as a browser.

    webexposure's own name is always part of it, so that site owners can
    see in their logs who scanned them.
    """
    if browser is None:
        return USER_AGENT
    return f"{BROWSERS[browser]} {USER_AGENT}"
