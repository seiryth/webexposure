# webexposure

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/seiryth/webexposure/badge)](https://scorecard.dev/viewer/?uri=github.com/seiryth/webexposure)

A read-only scanner that finds what your website exposes to the internet: leaked files, weak HTTPS, missing security headers and outdated software.

**Status:** Early development. Security header, cookie, HTTPS, email, DNSSEC and deep checks are implemented, with more checks planned.

Follow the project’s progress, share feedback, or open an issue to suggest features and improvements.

## Why

Many data breaches don't start with advanced hacking. They start with something left out in the open: a forgotten backup file, a `.env` file with passwords, an old plugin with a known vulnerability, or a server that still accepts outdated encryption.

webexposure checks your website from the outside, the same way an attacker would look at it first, and gives you a plain-language report of what to fix.

## What it checks

### Public check

Uses only information your website already sends to every visitor. It needs no proof that the domain is yours.

- **Security headers** (available): Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- **Visible software versions** (partly available): versions shown in the `Server` and `X-Powered-By` headers are reported. Comparing them against known vulnerabilities (CVEs) is planned.
- **HTTPS and certificates** (available): HTTPS is enforced, the certificate is valid and not about to expire, and outdated TLS versions are turned off
- **Cookies** (available): cookies use the `Secure` flag, and login cookies also use `HttpOnly` and `SameSite`. Cookie values are never shown.
- **Email protection** (available): SPF and DMARC, the DNS records that stop others from sending email that seems to come from your domain
- **DNSSEC** (available): signatures that let others recognise forged DNS answers for your domain. A setup that is broken or only half finished is reported too.
- **DKIM** (planned)

### Deep check

Looks for files and services that should not be reachable from the internet. **Requires proof that you own the domain** (see [Domain verification](#domain-verification)).

- **Exposed files** (available): `.env`, `.git/`, database backups, config files, log files
- **Directory listings** (available): folders that show a list of all their files
- **Admin pages** (available): phpMyAdmin, Adminer, `phpinfo` and Apache's status page
- **Open ports** (available) for services that should not be public, such as databases or remote desktop

The deep check only records *that* a file or service is reachable. For a file, that is the status code and size. It never downloads, stores or shows the contents. To recognise a directory listing or an admin page, it reads the start of the page, up to its title, and nothing is stored. For a port, it only opens a connection and closes it again, without sending anything.

A site on your own computer needs no proof, so you can check it before you publish it: `webexposure --deep http://localhost:8000`. Open ports are left out there, because a port on your own computer isn't automatically open to the internet.

Your proof shows that you control the domain, not the server behind it. With shared hosting or a service such as Cloudflare, the server belongs to another company. Check their rules on security testing before you run the deep check. Many of them don't allow port scans. With `--skip-ports`, the deep check leaves out the open ports and only sends normal web requests.

## Domain verification

Before the deep check may run, you prove that you control the domain by adding a record to its DNS:

```
webexposure --verify example.com
```

This shows the record to add, for example:

```
_webexposure-challenge.example.com  TXT  "token=<token>"
```

Run the same command again to check it. If the record isn't right yet, webexposure recognises common mistakes and tells you how to correct them.

- The record also counts for all subdomains, such as `shop.example.com`.
- It is looked up again every time. Remove the record to take the permission away.
- The token is calculated from a secret key that webexposure makes the first time. The key is saved as `webexposure\key` in `%APPDATA%` on Windows, and as `~/.config/webexposure/key` on Linux and macOS. Keep it private: with the key, somebody else can use your record too.
- To use the same record on another computer or in CI, put the content of that file in the environment variable `WEBEXPOSURE_KEY`.
- The exit code is `0` when the domain is verified, `1` when the record isn't there or isn't right, and `2` when it couldn't be checked.

This is a guard against misuse and typing mistakes. It can't stop somebody who changes the code.

## Usage

```
pip install webexposure

webexposure example.com                      # public check
webexposure --browser chrome example.com     # public check, as Chrome sees the site
webexposure --json report.json example.com   # also save the report as JSON
webexposure --verify example.com             # prove that the domain is yours
webexposure --deep example.com               # public check and deep check
webexposure --deep --skip-ports example.com  # deep check without the open ports
```

Some sites answer tools differently than browsers, for example without some of their security headers. If a result looks wrong, try `--browser chrome` or `--browser firefox` to ask for the page that browser gets.

### JSON report

`--json FILE` also saves the report in a file, so that you can compare scans or use the result in a script. An existing file is replaced. `--json -` prints the JSON instead of the normal report.

```json
{
  "format_version": 1,
  "webexposure_version": "0.5.0",
  "time": "2027-01-15T09:30:00Z",
  "target": "https://example.com",
  "final_url": "https://www.example.com/",
  "http_status": 200,
  "browser": null,
  "deep_check_url": null,
  "error": null,
  "summary": {"PASS": 1, "WARN": 0, "FAIL": 1},
  "findings": [
    {"check": "DNSSEC", "status": "PASS", "message": "..."},
    {"check": "DMARC", "status": "FAIL", "message": "..."}
  ]
}
```

- When the site can't be loaded, `error` says why, and `final_url` and `http_status` are `null`. `findings` then holds only what explains the problem, or nothing.
- `deep_check_url` is the site that the deep check looked at. It is `null` without `--deep`, and when the site couldn't be loaded.
- The same `check` can be in `findings` more than once, for example for each exposed file.
- A check that doesn't apply to a site is left out of `findings`.
- Use `check` and `status` in scripts. The text in `message` can change in any release.
- New fields and checks can be added at any time. `format_version` goes up when something that is already there changes.

The exit code is `0` when nothing failed, `1` when a check failed, and `2` when the site couldn't be reached, the report couldn't be saved, the proof for the deep check is missing or the command was wrong.

A report can show weak spots of a website, so think about where you save it. In this repository, git ignores the `reports/` folder.

## Responsible use

**Only scan websites you own or have written permission to test.**

Scanning systems without permission can be illegal, including under Danish and other EU law, even if no damage is done. webexposure is designed for website owners checking their own setup. You are responsible for how you use it.

To be a good citizen on the internet, webexposure:

- is read-only and never tries to log in, exploit or change anything
- keeps a low request rate so it doesn't put load on the site
- identifies itself in every web request with a clear User-Agent (`webexposure/<version> (+https://github.com/seiryth/webexposure)`), which is also included when you use `--browser`

If you think webexposure has been used against your site, or you've found a problem in the tool itself, see [SECURITY.md](https://github.com/seiryth/webexposure/blob/main/SECURITY.md).

## Limitations

webexposure only sees what is visible from the outside. It cannot find weak passwords, missing backups, phishing risks, or bugs behind a login. A clean report does not mean a website is secure. It means none of the common external problems were found.

The cookie check only sees cookies that the site sets on the first visit. It doesn't see cookies that are set after logging in or by scripts on the page, and it guesses from the name whether a cookie is used for logging in.

The email check looks at the domain that the website belongs to, so for `www.example.com` it checks `example.com`. It also reads the SPF records of the domains that a record includes, and counts the DNS lookups they need together, because receivers stop after 10. It can't see DKIM, because those records have names that only the domain owner knows.

The DNSSEC check looks at the same domain as the email check. It checks that the keys fit together and that the signatures haven't expired, but it doesn't verify the signatures themselves. It uses the DNS server of your computer, so if that server doesn't support DNSSEC, a signed domain can look unsigned.

The deep check looks for a fixed list of common files, folders and admin pages at the root of the site, so it can't find one with an unusual name or in another place. If the address redirects, for example from `example.com` to `www.example.com`, it checks the site where it ends up, as long as your proof counts for that site too. Otherwise it checks the address you typed, and the report says so. A server that calls every file a web page (`text/html`) hides exposed files from this check, and a firewall can block webexposure but still let others in.

The port check tries 13 common ports, on one IPv4 and one IPv6 address of the site. It can't see a service that uses another port, and it reports what is reachable from your computer: some internet providers and company networks block a few of these ports themselves, so an open one can look closed. An open port is named after the service that normally uses it, because webexposure doesn't ask what is really there.

`--browser` only changes the User-Agent. webexposure doesn't run the page like a real browser, so a site can still answer it differently.

## Contributing

Contributions are welcome! Please read our [Contributing Guidelines](https://github.com/seiryth/webexposure/blob/main/CONTRIBUTING.md) before submitting a pull request.

By participating in this project, you agree to follow our [Code of Conduct](https://github.com/seiryth/webexposure/blob/main/CODE_OF_CONDUCT.md).

For bug reports, suggestions, or questions, feel free to [open an issue](https://github.com/seiryth/webexposure/issues).

## License

[Apache License 2.0](https://github.com/seiryth/webexposure/blob/main/LICENSE)
