# Contributing

Contributions are welcome! Please keep changes focused, tested, and within the project's read-only scope.

## Development Setup

Clone the repository and install the development dependencies:

```bash
git clone https://github.com/seiryth/webexposure.git
cd webexposure

python -m venv .venv
```

Activate the virtual environment:

- **Windows:** `.venv\Scripts\activate`
- **Linux/macOS:** `source .venv/bin/activate`

Install the project in editable mode:

```bash
pip install -e ".[dev]"
```

## Before Opening a Pull Request

Run all four checks used by CI:

```bash
ruff check .
ruff format --check .
mypy src
pytest
```

All checks should pass before opening a pull request.

## Contribution Workflow

- Create a descriptive branch with a prefix that says the kind of change: `feat/`, `fix/`, `docs/`, `test/` or `chore/`.
- Keep each pull request focused on one change.
- Add or update tests when introducing new behaviour.
- Keep changes consistent with the existing code style.

## Project Scope

**webexposure is a read-only security assessment tool.**

Every check must follow these rules:

- **Read-only:** never exploit vulnerabilities, brute-force credentials, log in, or change anything on the target.
- **Public check:** uses only information the site already sends to every visitor.
- **Deep check:** runs only after the user has proven they own the domain (see [Domain verification](README.md#domain-verification)), and only records *that* a file or service is reachable, never its contents.
- **Polite:** keeps a low request rate and identifies itself with the webexposure User-Agent.

Contributions that break these rules will not be accepted.

## Reporting Security Issues

Please do not report vulnerabilities in webexposure in a public issue. Follow [SECURITY.md](SECURITY.md) to report them privately.

Thank you for helping improve webexposure!
