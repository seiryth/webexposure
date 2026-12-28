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
mypy .
pytest
```

All checks should pass before opening a pull request.

CI fails when the tests cover less than 90% of the code. To see which lines no test
runs, use `pytest --cov`. CI also builds the package and installs it, as a user would.

If you change something in `.github/`, also run `zizmor --offline .github`. It looks for
security mistakes in the workflows, and CI runs it too.

`tests/test_random_input.py` uses [Hypothesis](https://hypothesis.readthedocs.io/)
to feed random headers, cookies and addresses to the code. If it fails, it prints
the smallest input it found that breaks something. Fix the bug, and add that input
as a normal test, so it is checked every time.

## Updating Dependencies

CI installs dependencies from lock files in `requirements/`, where every
package is pinned to an exact version and checked against its SHA-256 hash.
This protects the project if a package on PyPI is ever tampered with.

You don't need the lock files for local development. `pip install -e ".[dev]"`
still works. But if you change the dependencies in `pyproject.toml`, or the
build tool in `requirements/release.in`, regenerate the lock files and commit them:

    uv pip compile pyproject.toml --extra dev --generate-hashes --universal -o requirements/dev.txt
    uv pip compile requirements/release.in --generate-hashes --universal -o requirements/release.txt

Don't edit the `.txt` files by hand.

Every Monday, the "Dependencies" workflow runs the tests with the newest and the oldest
versions that `pyproject.toml` allows, because users don't get the versions from the
lock files.

## Contribution Workflow

- Create a descriptive branch with a prefix that says the kind of change: `feat/`, `fix/`, `docs/`, `test/`, `ci/` or `chore/`.
- Keep each pull request focused on one change.
- Add or update tests when introducing new behaviour.
- Keep changes consistent with the existing code style.

## Project Scope

**webexposure is a read-only security assessment tool.**

Every check must follow these rules:

- **Read-only:** never exploit vulnerabilities, brute-force credentials, log in, or change anything on the target.
- **Public check:** uses only information the site already sends to every visitor.
- **Deep check:** runs only after the user has proven they own the domain (see [Domain verification](README.md#domain-verification)), and only records *that* a file or service is reachable, never its contents. The title of a page may be read to recognise it.
- **Polite:** keeps a low request rate and identifies itself with the webexposure User-Agent.

Contributions that break these rules will not be accepted.

## Reporting Security Issues

Please do not report vulnerabilities in webexposure in a public issue. Follow [SECURITY.md](SECURITY.md) to report them privately.

Thank you for helping improve webexposure!
