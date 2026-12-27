# Security Policy

webexposure is a security tool, so problems in the tool itself and reports of misuse are both taken seriously.

## Reporting a vulnerability in webexposure

If you find a security problem in webexposure itself, for example a way to make it access or leak data it shouldn't, or to bypass domain verification in the official releases, **please do not open a public issue.**

Instead, report it privately:

1. Open the [private vulnerability report form](https://github.com/seiryth/webexposure/security/advisories/new)
   (or go to the Security tab and click **Report a vulnerability**)
2. Describe the problem and, if possible, how to reproduce it

You will get a reply as soon as possible. This is a hobby project, so please allow a few days. Once the problem is fixed, you will be credited in the release notes unless you prefer to stay anonymous.

## Reporting misuse

webexposure identifies itself with this User-Agent:

```
webexposure/<version> (+https://github.com/seiryth/webexposure)
```

With the `--browser` option, the same text comes after the User-Agent of a browser such as Chrome.

If you see this in your server logs and did not run a scan yourself, someone has scanned your site with webexposure. The public check only reads information your site sends to every visitor. The deep check is meant to run only after the scanner proves ownership of the domain. You recognise it by many requests in a short time for names such as `/.env` and `/backup.zip`.

Because webexposure is open source, anyone can download and modify it, and the project cannot control how individual copies are used. Unauthorized scanning is the responsibility of the person who ran it. If you believe your site has been scanned without permission:

- contact your hosting provider, who can block the source IP address
- report it to the police if you believe a crime has been committed

You are also welcome to open an issue or a private report here, especially if the scan suggests that someone has removed the tool's safety features. That helps improve the project.

## Supported versions

webexposure is in early development. Only the latest release is supported. Security fixes are made on the `main` branch and published in a new release.
