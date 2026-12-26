# Security

pkgdelta reads hostile packages, so these count as vulnerabilities:

- a malicious package or lockfile that makes pkgdelta run code, write outside its cache, or connect to a host the package chose
- a tarball that npm installs differently from how pkgdelta reads it, so the rules never see the payload
- a way to make the GitHub Action pass without having checked the lockfile

A malicious release that the rules see but don't flag is a missed detection. Open a normal issue for it.

Report a vulnerability with **Report a vulnerability** on the repository's [Security tab](https://github.com/thejusdutt/pkgdelta/security). If the button isn't there, open an issue that only asks for a private contact, without details.

Only the latest release gets fixes.
