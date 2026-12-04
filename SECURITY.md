# Security policy

karst-core reads hostile input by design: archives, container images, package databases and
advisory feeds. A way to make it write outside its extraction root, run code, reach a host it was
not allowed to reach, exhaust memory or disk past its limits, or report a vulnerable package as
safe is a security issue.

## Reporting a vulnerability

Please report it privately through GitHub: on this repository's **Security** tab, choose
**Report a vulnerability**. Do not open a public issue.

Include what you can of:
- the crate and the commit or tag;
- the input that triggers it, or how to build that input;
- what happens, and what you expected.

We will acknowledge the report, keep you informed while we work on a fix, and credit you in the
advisory unless you ask us not to.

## Supported versions

Fixes are made on `main` and released in a new tag. Older tags are not patched.
