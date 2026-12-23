# Changelog

All notable changes to webexposure are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/).
Before version 1.0.0, minor releases may include breaking changes.

## [Unreleased]

## [0.2.0] - 2026-12-23

### Added

- HTTPS and certificate checks in the public check:
  - the certificate is trusted by browsers (not expired, self-signed or issued
    for another domain)
  - a warning when the certificate expires in fewer than 14 days
  - visitors who type `http://` are redirected to `https://`
  - a warning when the server still accepts the retired TLS 1.0 or 1.1
- A check that can't connect is reported as "Could not check" instead of
  stopping the whole report.

### Changed

- The public check now also connects to the site over plain HTTP (port 80)
  and makes a few extra TLS handshakes, in addition to the normal page request.

## [0.1.0] - 2026-12-17

First public release.

### Added

- `webexposure <target>` command that runs a public check against a website.
  A bare domain such as `example.com` is checked over HTTPS.
- Security header check, which reports on:
  - `Strict-Transport-Security`
  - `Content-Security-Policy`
  - `X-Frame-Options`
  - `X-Content-Type-Options`
  - `Referrer-Policy`
  - software versions revealed by the `Server` and `X-Powered-By` headers
- A warning when the site answers with an HTTP error (4xx or 5xx), because the
  headers then come from an error page and may not match the real site.
- Exit codes for use in scripts and CI:
  - `0`: no checks failed (warnings are allowed)
  - `1`: at least one check failed
  - `2`: the site could not be reached, or the command-line arguments were invalid
- `--version` option.
- Every request identifies itself with the User-Agent
  `webexposure/<version> (+https://github.com/seiryth/webexposure)`.

[Unreleased]: https://github.com/seiryth/webexposure/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/seiryth/webexposure/releases/tag/v0.2.0
[0.1.0]: https://github.com/seiryth/webexposure/releases/tag/v0.1.0
