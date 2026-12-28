# Releasing webexposure

Releases are published to PyPI automatically by `.github/workflows/release.yml`
when a GitHub release is published. A version number can never be reused on
PyPI, so go through this list every time.

## 1. Decide the version

Follow [Semantic Versioning](https://semver.org/) (`MAJOR.MINOR.PATCH`):

- **PATCH** (`0.1.0` -> `0.1.1`): bug fixes only.
- **MINOR** (`0.1.0` -> `0.2.0`): new features. Before 1.0.0, also for breaking changes.
- **MAJOR** (`1.0.0` -> `2.0.0`): breaking changes, once past 1.0.0.

Breaking changes include anything a user or script could depend on:
command-line options, exit codes, output format and the User-Agent.

## 2. Check that `main` is ready

- [ ] All PRs meant for this release are merged.
- [ ] CI is green on the latest commit on `main`.
- [ ] No open Dependabot or security PRs that should go in first.
- [ ] The browser versions in `src/webexposure/browsers.py` are up to date.
- [ ] README matches what the code does: features that are now available no
      longer say "(planned)".

## 3. Release-prep PR (branch `release/vX.Y.Z`)

- [ ] `pyproject.toml`: bump `version` to `X.Y.Z`.
- [ ] `CHANGELOG.md`:
  - [ ] Rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` (today's date).
  - [ ] Add a new, empty `## [Unreleased]` above it.
  - [ ] Entries are written for users, grouped under Added / Changed /
        Deprecated / Removed / Fixed / Security.
  - [ ] Security fixes credit the reporter, unless they asked to stay anonymous.
  - [ ] Update the links at the bottom:
        `[Unreleased]` compares `vX.Y.Z...HEAD`, and add a `[X.Y.Z]` line
        pointing to `releases/tag/vX.Y.Z`.
- [ ] Test the build locally:
  ```
  pip install build twine
  python -m build
  twine check dist/*
  ```
  Check that the files in `dist/` have the new version, then delete `dist/`.
- [ ] Open the PR, wait for CI, merge.

## 4. Publish the GitHub release

Only after the release-prep PR is merged, so the tag includes it.

- [ ] Releases -> **Draft a new release**.
- [ ] Tag: `vX.Y.Z` (with the `v`), "Create new tag on publish", target `main`.
- [ ] Title: `vX.Y.Z`.
- [ ] Notes: paste this version's section from `CHANGELOG.md`.
- [ ] No binaries attached; the workflow builds them.
- [ ] Label: **Latest** (or **Pre-release** for versions like `X.Y.Zrc1`).
- [ ] **Publish release**.

## 5. Approve the upload

- [ ] Actions tab -> **Release** run -> `Build distribution` passes.
- [ ] Check the `dist` artifact contains a `.whl` and a `.tar.gz` with the new version.
- [ ] **Review deployments** -> tick `pypi` -> **Approve and deploy**.

## 6. Verify

- [ ] https://pypi.org/project/webexposure/ shows the new version and the
      README looks right.
- [ ] In a fresh virtual environment:
  ```
  pip install --upgrade webexposure
  webexposure --version
  ```
  prints the new version.
- [ ] The GitHub release lists the `.whl` and `.tar.gz`, each with a
      `.sigstore.json` file next to it.

## If something goes wrong

The ruleset "Protect version tags" stops everybody from moving or deleting a `v*` tag.
To delete one, first set the ruleset to **Disabled** (Settings -> Rules -> Rulesets),
and set it back to **Active** right after. Never do this for a version that is on PyPI.

- **Build or publish job failed:** nothing reached PyPI. Fix the problem in a
  PR, then delete the GitHub release *and* its tag and publish again.
- **"The tag is ..., but pyproject.toml says ...":** the release was published
  before the release-prep PR was merged, or the tag has a typo. Merge the PR if
  needed, then delete the GitHub release *and* its tag and publish again. Running
  the job again doesn't help, because it uses the same tag.
- **A broken version reached PyPI:** don't delete it. **Yank** it on PyPI
  (Manage -> Releases -> Options -> Yank), which hides it from new installs,
  then release a fixed PATCH version.
