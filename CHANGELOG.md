# Changelog

All notable changes to webexposure are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/).
Before version 1.0.0, minor releases may include breaking changes.

## [Unreleased]

## [0.6.0] - 2026-12-27

### Added

- `--skip-ports` option, which runs the deep check without the open ports. Many hosting
  companies don't allow port scans.

## [0.5.0] - 2026-12-27

### Added

- `--json FILE` option, which also saves the report as JSON. `--json -` prints the
  JSON instead of the normal report. The README describes the format.
- `--verify` option, which lets you prove that a domain is yours by adding a record to
  its DNS. The deep check needs this.
- `--deep` option, which also runs the deep check. It looks for files that should not
  be public, such as `.env`, `.git` and backups, without downloading them, and for open
  ports of services such as databases and remote desktop. It also reports folders that
  show a list of their files, and admin pages such as phpMyAdmin. It only runs on
  domains with proof, and on your own computer.

### Changed

- The certificate check is now always called `TLS Certificate`. Before, it was called
  `TLS Certificate Expiry` when the certificate was trusted.

### Fixed

- An address with a dot at the end, such as `example.com.`, no longer gets a failure for
  its certificate.

## [0.4.0] - 2026-12-27

### Added

- Email check, which looks up two DNS records that stop others from sending email
  that seems to come from a domain:
  - SPF: fails when every server may send email, also when a record that it includes
    allows that, or when receivers can't use the record, for example because it
    needs more than 10 DNS lookups. Warns when it is missing or has no rule for
    other servers
  - DMARC: fails when it is missing or when there are several, and warns when it
    only monitors, is in test mode or leaves out subdomains

  For `www.example.com` it checks `example.com`. A site without DMARC now gets exit
  code `1`.
- DNSSEC check, which tells whether forged DNS answers for a domain can be recognised.
  It warns when DNSSEC is not used, only half set up or uses an outdated method. It
  fails when it is broken, because many visitors then can't reach the site. The report
  also says so when webexposure itself can't reach the site.
- The package `dnspython` is now installed together with webexposure.

## [0.3.0] - 2026-12-25

### Added

- `--browser chrome` and `--browser firefox` options, which ask for the page that
  browser gets. Some sites answer tools differently, for example without HSTS or
  the redirect to `https://`. webexposure still adds its own name to the User-Agent.
- Cookie check, which reports on:
  - `Secure`: fails when it is missing on a cookie that looks like a login, and
    warns for other cookies
  - `HttpOnly`: fails when it is missing on a cookie that looks like a login
  - `SameSite`: warns when a cookie that looks like a login can be used by other
    sites, or when `None` is used without `Secure`

  Cookies set during redirects are included. Cookie values are never shown.

### Changed

- `Content-Security-Policy`: the report now says when a site only sends
  `Content-Security-Policy-Report-Only`, which blocks nothing. Before, it said that
  the policy was missing.
- `Content-Security-Policy`: these policies no longer pass, because an injected
  script can still run:
  - scripts allowed from any site written as `https://*` or `*:443`
  - scripts allowed in `data:` URLs
  - a strict `script-src` that is replaced by a weak `script-src-elem` or
    `script-src-attr`
- `X-Frame-Options`: `frame-ancestors https://*` in the CSP no longer passes, because
  it lets every site embed the page.
- A username and password in the address, as in `https://user:password@example.com`,
  are still used but no longer printed.

### Fixed

- A port that doesn't exist, such as `example.com:99999`, is now refused. Before,
  another port could be scanned instead.
- A site that sends its answer very slowly can no longer stall the scan. Each step
  now takes at most 30 seconds.
- A very long address or error message from a site no longer floods the report.
- A proxy setting that can't be used now gives a short error message instead of a
  crash. So does stopping webexposure with Ctrl+C, which gives exit code `130`.
- Piping the report to a program that stops reading early no longer shows an error.
- The redirect check no longer says that plain HTTP is not served when `http://`
  redirects to another `http://` address that doesn't answer.

## [0.2.1] - 2026-12-23

### Fixed

- A custom port, as in `example.com:8443`, is now used by the certificate and
  TLS version checks. They always checked port 443 before, which can be a
  different service. The redirect check on port 80 is skipped for a custom port.
- An address that is not valid, such as `example.com:abc`, now gives a short error
  message and exit code `2` instead of a crash. IPv6 addresses such as `[::1]` work.
- Internationalised domain names such as `faß.de` are now looked up the same way
  by every check.
- A redirect without a `Location` header no longer crashes the scan.
- A server that only supports TLS 1.0 or 1.1 now gets a report with a failed check.
  Before, webexposure only said that it could not reach the site.
- TLS 1.0 and 1.1 are now also detected on very old servers without support for
  secure renegotiation.
- Only the response headers are read. The page itself is no longer downloaded, so
  a very large or slow page can't use up memory or stall the scan.
- `Strict-Transport-Security`: `max-age=0` now fails, because it turns HSTS off. The
  header also fails on an `http://` page, where browsers ignore it. A `max-age` with
  thousands of digits no longer crashes the scan.
- `Content-Security-Policy`: a policy that is empty, doesn't limit scripts or allows
  scripts from any site now gives a warning. `'unsafe-inline'` no longer does when
  browsers ignore it (next to a nonce, a hash or `'strict-dynamic'`) or when it only
  applies to styles.
- `X-Frame-Options`: a CSP with `frame-ancestors *` now gives a warning.
- `X-Frame-Options` and `X-Content-Type-Options`: sending the same value twice is no
  longer reported as a problem.
- `Referrer-Policy`: values that browsers don't know now give a warning. In a list,
  the last known value is the one that is checked.
- `Server`: names that contain a digit, such as `h2o` and `AmazonS3`, are no longer
  reported as software versions.
- Characters that the output encoding doesn't support no longer crash the report.
  This could happen on Windows when saving the output to a file.

### Security

- Control characters sent by the scanned site, for example in its `Server` header,
  are no longer printed as they are. A malicious site could use them to clear the
  terminal or fake results in the report. They are now shown as text, such as `\x1b`.
- Header values are shortened to 100 characters in the report, so a very long value
  can't hide or imitate other results.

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

[Unreleased]: https://github.com/seiryth/webexposure/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/seiryth/webexposure/releases/tag/v0.6.0
[0.5.0]: https://github.com/seiryth/webexposure/releases/tag/v0.5.0
[0.4.0]: https://github.com/seiryth/webexposure/releases/tag/v0.4.0
[0.3.0]: https://github.com/seiryth/webexposure/releases/tag/v0.3.0
[0.2.1]: https://github.com/seiryth/webexposure/releases/tag/v0.2.1
[0.2.0]: https://github.com/seiryth/webexposure/releases/tag/v0.2.0
[0.1.0]: https://github.com/seiryth/webexposure/releases/tag/v0.1.0
