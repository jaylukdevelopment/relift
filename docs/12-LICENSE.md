# Relift — licence, reuse, and what the AGPL means here

Relift is open source under the **GNU Affero General Public License, version 3 or
later** (`AGPL-3.0-or-later`). The binding text is the [`LICENSE`](../LICENSE) at
the repository root; this page is the plain-English version a reviewer actually
reads.

## Why the AGPL

Two candidates were on the table: Apache-2.0 and AGPL-3.0. The previous licence
was source-available and, among other limits, forbade offering Relift as a hosted
service. The AGPL is the open-source licence that keeps that intent: anyone may
run, modify and redistribute the tool, and anyone who serves a modified version to
other people over a network must offer them its source.

That matters for a security tool. A scanner whose hosted fork hides its scope gate
is a scanner nobody can audit. The AGPL keeps the gate visible.

## What you may do

- Run Relift against infrastructure you own or are contracted to test.
- Read, fork and modify the source.
- Use it commercially and internally, at any size of company.
- Redistribute it, modified or not, for a fee or for free.
- Build a product or service on top, including a hosted one.

## What the licence requires

- Keep the copyright and licence notices.
- Mark modified files and the date of the change.
- Licence any work you distribute that is based on Relift under the AGPL.
- If you run a modified Relift as a network service, offer that service's users
  the Corresponding Source, including your modifications.
- Do not add restrictions that forbid what the AGPL grants.

## What it does not change

A licence grants permission to use software; it does not grant permission to scan
someone else's systems. That boundary lives in
[`03-RULES-OF-ENGAGEMENT.md`](03-RULES-OF-ENGAGEMENT.md) and in the scope gate,
and it survives any licence:

- no scope file, no traffic;
- no destructive capability, ever;
- no credential guessing, no payload delivery, no data extraction;
- no liability for what you point it at.

The AGPL also does not grant trademark rights. "Relift" and "Pixelcity" identify
this project and its author; forks are welcome, but should not present themselves
as the official build.

## Contributions

Contributions are accepted under AGPL-3.0-or-later, with no CLA and no copyright
assignment — the same terms everyone else gets. See
[`CONTRIBUTING.md`](../CONTRIBUTING.md).

## Releases before the change

Everything up to and including the tagged `v0.4.0` release was published under the
former proprietary source-available terms. The licence change covers the current
tree and every release built from it; the next tag is the first AGPL release. If
you need clarity for an older tarball, open an issue rather than guessing.
