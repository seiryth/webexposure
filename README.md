# webexposure

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/seiryth/webexposure/badge)](https://scorecard.dev/viewer/?uri=github.com/seiryth/webexposure)

A read-only scanner that finds what your website exposes to the internet: leaked files, weak HTTPS, missing security headers and outdated software.

**Status:** Early development. Security header, cookie, HTTPS, email and DNSSEC checks are implemented, with more checks planned.

Follow the project’s progress, share feedback, or open an issue to suggest features and improvements.

## Why

Many data breaches don't start with advanced hacking. They start with something left out in the open: a forgotten backup file, a `.env` file with passwords, an old plugin with a known vulnerability, or a server that still accepts outdated encryption.

webexposure checks your website from the outside, the same way an attacker would look at it first, and gives you a plain-language report of what to fix.

## What it checks

### Public check

Uses only information your website already sends to every visitor. It can be run on any domain.

- **Security headers** (available): Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- **Visible software versions** (partly available): versions shown in the `Server` and `X-Powered-By` headers are reported. Comparing them against known vulnerabilities (CVEs) is planned.
- **HTTPS and certificates** (available): HTTPS is enforced, the certificate is valid and not about to expire, and outdated TLS versions are turned off
- **Cookies** (available): cookies use the `Secure` flag, and login cookies also use `HttpOnly` and `SameSite`. Cookie values are never shown.
- **Email protection** (available): SPF and DMARC, the DNS records that stop others from sending email that seems to come from your domain
- **DNSSEC** (available): signatures that let others recognise forged DNS answers for your domain. A setup that is broken or only half finished is reported too.
- **DKIM** (planned)

### Deep check (planned)

Looks for files and services that should not be reachable from the internet. **Requires proof that you own the domain** (see [Domain verification](#domain-verification-planned)).

- **Exposed files**: `.env`, `.git/`, database backups, config files, log files
- **Directory listings** and forgotten admin panels
- **Open ports** for services that should not be public, such as databases or remote desktop

The deep check only records *that* a file or service is reachable (status code and size). It never downloads, stores or shows the contents.

## Domain verification (planned)

Before running a deep check, you prove that you control the domain by adding a DNS TXT record:

```
_webexposure.example.com  TXT  "webexposure-verify=<token>"
```

webexposure generates the token and checks the record before scanning.

## Usage

```
pip install webexposure

webexposure example.com                    # public check
webexposure --browser chrome example.com   # public check, as Chrome sees the site
webexposure --deep example.com             # deep check (planned)
```

Some sites answer tools differently than browsers, for example without some of their security headers. If a result looks wrong, try `--browser chrome` or `--browser firefox` to ask for the page that browser gets.

Saving reports to the `reports/` folder is planned. Today the result is printed in the terminal.

## Responsible use

**Only scan websites you own or have written permission to test.**

Scanning systems without permission can be illegal, including under Danish and other EU law, even if no damage is done. webexposure is designed for website owners checking their own setup. You are responsible for how you use it.

To be a good citizen on the internet, webexposure:

- is read-only and never tries to log in, exploit or change anything
- keeps a low request rate so it doesn't put load on the site
- identifies itself with a clear User-Agent (`webexposure/<version> (+https://github.com/seiryth/webexposure)`), which is also included when you use `--browser`

If you think webexposure has been used against your site, or you've found a problem in the tool itself, see [SECURITY.md](https://github.com/seiryth/webexposure/blob/main/SECURITY.md).

## Limitations

webexposure only sees what is visible from the outside. It cannot find weak passwords, missing backups, phishing risks, or bugs behind a login. A clean report does not mean a website is secure. It means none of the common external problems were found.

The cookie check only sees cookies that the site sets on the first visit. It doesn't see cookies that are set after logging in or by scripts on the page, and it guesses from the name whether a cookie is used for logging in.

The email check looks at the domain that the website belongs to, so for `www.example.com` it checks `example.com`. It also reads the SPF records of the domains that a record includes, and counts the DNS lookups they need together, because receivers stop after 10. It can't see DKIM, because those records have names that only the domain owner knows.

The DNSSEC check looks at the same domain as the email check. It checks that the keys fit together and that the signatures haven't expired, but it doesn't verify the signatures themselves. It uses the DNS server of your computer, so if that server doesn't support DNSSEC, a signed domain can look unsigned.

`--browser` only changes the User-Agent. webexposure doesn't run the page like a real browser, so a site can still answer it differently.

## Contributing

Contributions are welcome! Please read our [Contributing Guidelines](https://github.com/seiryth/webexposure/blob/main/CONTRIBUTING.md) before submitting a pull request.

By participating in this project, you agree to follow our [Code of Conduct](https://github.com/seiryth/webexposure/blob/main/CODE_OF_CONDUCT.md).

For bug reports, suggestions, or questions, feel free to [open an issue](https://github.com/seiryth/webexposure/issues).

## License

[Apache License 2.0](https://github.com/seiryth/webexposure/blob/main/LICENSE)
