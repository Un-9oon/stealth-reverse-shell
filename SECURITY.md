# Security policy

## Authorized use only

This repository contains offensive-security tooling. Use it only on systems
you own or have explicit written permission to test, inside an isolated lab
or an authorized engagement. Unauthorized access to computer systems is a
criminal offence in most jurisdictions.

The MIT license in [`LICENSE`](./LICENSE) grants copyright permissions; it
does not grant permission to access any system. The operator is responsible
for scope, authorization and applicable law.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem in this
repository.

- Use GitHub's private vulnerability reporting:
  **Security → Report a vulnerability** on the repository page.
- Include affected file/commit, reproduction steps and impact.
- Allow reasonable time for a fix before public disclosure.

## Secrets and lab data

This repository must not contain live credentials, tokens, TLS private keys,
session recordings or endpoint identifiers.

- Listener and relay tokens are read from environment variables, never from
  committed source.
- Telemetry recordings are written to the git-ignored `telemetry/` directory.
- If a secret is committed by mistake, rotate it first, then remove it from
  the working tree. Rotation is mandatory because Git history keeps the old
  value.

## Scope of this project

The research layer in `analysis/` is read-only. It has no execution,
routing, reconnect, listener-control or evasion authority. Reports must keep
measured evidence separate from proposed or synthetic results.
