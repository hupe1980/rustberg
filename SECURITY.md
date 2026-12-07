# Security policy

## Reporting a vulnerability

Report privately through
[GitHub security advisories](https://github.com/hupe1980/rustberg/security/advisories/new),
not a public issue. Include the version (`rustberg --version`), the configuration
that matters, and the steps that reproduce it.

A confirmed issue is fixed in a patch release with a published advisory that
credits you, unless you ask not to be named.

## Supported versions

Rustberg is pre-1.0: only the **latest release** receives security fixes. A
minor release may carry breaking changes; `CHANGELOG.md` names each one.

## What counts

A vulnerability is anything that lets a caller do or learn more than Cedar
policy grants them, for example:

- reading, writing or listing a table, view or namespace that policy denies;
- reading a masked column or a filtered row through any catalog response
  (a plan, statistics, a pre-signed URL, a vended credential, an error message);
- a credential or signature scoped wider than the files policy selected;
- a pre-signed scan plan that returns rows a delete has removed;
- forging, dropping or altering an audit record;
- crossing a tenant boundary.

What enforcement guarantees, where it stops, and what a deployment must
guarantee itself is the [threat model](https://hupe1980.github.io/rustberg/docs/security/#threat-model).
Behaviour that page names as out of scope (for example, an engine that ignores
`read-restrictions` it was sent) is a limitation, not a vulnerability.

## Supply chain

Releases are built in GitHub Actions. Every action in a job that holds a
publishing credential is pinned by commit. `cargo deny` checks advisories,
licences and sources on every change.
