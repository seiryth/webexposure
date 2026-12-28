import sys
from pathlib import Path

import dns.resolver
import pytest

from webexposure import cli, ownership

KEY = bytes(range(32))
TOKEN = ownership.token_for(KEY, "example.com")
NAME = "_webexposure-challenge.example.com"


@pytest.fixture(autouse=True)
def settings_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Never touch the real key of the person who runs the tests."""
    monkeypatch.delenv("WEBEXPOSURE_KEY", raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    return tmp_path


def test_token_stays_the_same() -> None:
    # If this changes, everybody has to update the record in their DNS.
    assert TOKEN == "lis2ika3bbzzix6cqrgfnprk5y73us7g"
    assert ownership.token_for(KEY, "example.net") != TOKEN
    assert ownership.token_for(bytes(32), "example.com") != TOKEN


def test_key_is_made_once_and_then_used_again(settings_folder: Path) -> None:
    key = ownership.load_key()

    assert ownership.load_key() == key
    assert len(key) == 32
    file = settings_folder / "webexposure" / "key"
    assert file.read_text().strip() == key.hex()
    if sys.platform != "win32":
        assert file.stat().st_mode & 0o777 == 0o600


def test_key_is_saved_in_the_home_folder_without_other_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("APPDATA")
    monkeypatch.delenv("XDG_CONFIG_HOME")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "me")

    key = ownership.load_key()

    file = tmp_path / "me" / ".config" / "webexposure" / "key"
    assert file.read_text().strip() == key.hex()


def test_key_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, settings_folder: Path
) -> None:
    monkeypatch.setenv("WEBEXPOSURE_KEY", KEY.hex())

    assert ownership.load_key() == KEY
    assert not list(settings_folder.iterdir())


@pytest.mark.parametrize("text", ["", "password", "ab" * 31, "xy" * 32])
def test_damaged_key_is_refused_and_kept(settings_folder: Path, text: str) -> None:
    file = settings_folder / "webexposure" / "key"
    file.parent.mkdir()
    file.write_text(text)

    with pytest.raises(ValueError, match="64 hexadecimal digits") as error:
        ownership.load_key()

    assert text == "" or text not in str(error.value)  # never show a key
    assert file.read_text() == text


@pytest.mark.parametrize(
    "text",
    [
        f"token={TOKEN}",
        f"TOKEN={TOKEN.upper()}",
        f"token={TOKEN} expiry=never",
        f' "token={TOKEN}" ',
        TOKEN,
    ],
)
def test_accepted_records(text: str) -> None:
    found = {NAME: ["v=spf1 -all", "", text]}

    assert ownership.find_proof("example.com", KEY, found) == "example.com"


@pytest.mark.parametrize(
    "text", [f"token={TOKEN[:-1]}", f"token={TOKEN}a", f"other={TOKEN}", "token="]
)
def test_refused_records(text: str) -> None:
    assert ownership.find_proof("example.com", KEY, {NAME: [text]}) is None


def test_record_counts_for_subdomains_only() -> None:
    found = {NAME: [f"token={TOKEN}"]}

    assert ownership.find_proof("a.shop.example.com", KEY, found) == "example.com"
    assert ownership.find_proof("example.net", KEY, found) is None
    assert ownership.find_proof("notexample.com", KEY, found) is None
    # A record on a subdomain says nothing about the domain above it.
    below = "_webexposure-challenge.shop.example.com"
    token = ownership.token_for(KEY, "shop.example.com")
    assert ownership.find_proof("example.com", KEY, {below: [token]}) is None


def test_copied_record_does_not_work_with_another_key() -> None:
    found = {NAME: [f"token={TOKEN}"]}

    assert ownership.find_proof("example.com", bytes(32), found) is None


def test_names_to_look_up() -> None:
    assert ownership.names_to_look_up("www.example.com", "example.com") == [
        "_webexposure-challenge.www.example.com",
        "_webexposure-challenge.example.com",
        "_webexposure-challenge.example.com.example.com",
        "example.com",
    ]


@pytest.mark.parametrize(
    ("found", "expected"),
    [
        ({f"{NAME}.example.com": [f"token={TOKEN}"]}, "twice"),
        ({"example.com": ["v=spf1 -all", f"token={TOKEN}"]}, "its own name"),
        ({NAME: [f"token={TOKEN[:-3]}"]}, "another token"),
    ],
)
def test_common_mistakes(found: dict[str, list[str]], expected: str) -> None:
    mistake = ownership.find_mistake("www.example.com", "example.com", KEY, found)

    assert mistake is not None
    assert expected in mistake


@pytest.mark.parametrize("found", [{}, {NAME: ["v=spf1 -all"]}])
def test_no_mistake(found: dict[str, list[str]]) -> None:
    assert ownership.find_mistake("example.com", "example.com", KEY, found) is None


def test_instructions_use_the_short_name() -> None:
    text = ownership.instructions("shop.example.com", "example.com", KEY, None)

    assert "Name   _webexposure-challenge.shop\n" in text
    assert "use this name: _webexposure-challenge.shop.example.com" in text


@pytest.fixture
def records(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """The TXT records that the command finds. A test can add some."""
    found: dict[str, list[str]] = {}
    monkeypatch.setenv("WEBEXPOSURE_KEY", KEY.hex())
    monkeypatch.setattr(cli, "find_domain", lambda host: "example.com")
    monkeypatch.setattr(cli, "fetch_text_records", lambda names: found)
    return found


def test_verify_explains_and_then_finds_the_record(
    records: dict[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["--verify", "https://WWW.example.com./page"]) == 1
    out = capsys.readouterr().out
    assert "No record found for example.com" in out
    assert f"token={TOKEN}" in out

    records["example.com"] = [f"token={TOKEN}"]
    assert cli.main(["--verify", "www.example.com"]) == 1
    assert "Almost there" in capsys.readouterr().out

    records[NAME] = [f"token={TOKEN}"]
    assert cli.main(["--verify", "www.example.com"]) == 0
    assert "Verified: example.com" in capsys.readouterr().out


@pytest.mark.usefixtures("records")
def test_verify_with_a_damaged_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("WEBEXPOSURE_KEY", "secret")

    assert cli.main(["--verify", "example.com"]) == 2

    err = capsys.readouterr().err
    assert "Could not use your key" in err
    assert "secret" not in err


@pytest.mark.usefixtures("records")
def test_verify_without_dns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(names: list[str]) -> None:
        raise dns.resolver.LifetimeTimeout

    monkeypatch.setattr(cli, "fetch_text_records", fail)

    assert cli.main(["--verify", "example.com"]) == 2
    assert "Could not check example.com: no answer" in capsys.readouterr().err


@pytest.mark.parametrize("target", ["localhost", "192.0.2.1", "[2001:db8::1]"])
def test_verify_needs_a_domain(
    capsys: pytest.CaptureFixture[str], settings_folder: Path, target: str
) -> None:
    assert cli.main(["--verify", target]) == 2
    assert "not a domain" in capsys.readouterr().err
    assert not list(settings_folder.iterdir())


@pytest.mark.parametrize(
    "option", [["--json", "-"], ["--browser", "chrome"], ["--deep"]]
)
def test_verify_is_not_combined_with_scan_options(option: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        cli.main(["--verify", *option, "example.com"])

    assert error.value.code == 2


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost", True),
        ("LOCALHOST.", True),
        ("127.0.0.2", True),
        ("::1", True),
        ("localhost.example.com", False),
        ("notlocalhost", False),
        ("192.168.1.1", False),
        ("0.0.0.0", False),
        ("127.0.0.1.example.com", False),
    ],
)
def test_only_the_own_computer_needs_no_proof(host: str, expected: bool) -> None:
    assert ownership.is_this_computer(host) is expected
