# ADR-001: Go binary with the standard library only

## Status

Accepted

## Context

The tool was a Python 3.11+ package. CI agents needed a matching interpreter (often via pyenv), and the repository carried vendored `python-deps` and a large generated API client, of which 16 operations were used.

## Decision

Rewrite in Go as one static binary. Use only the standard library: `flag` for options, `net/http` with a small hand-written client for the API.

## Consequences

- CI needs one file and no runtime.
- No third-party modules to update or audit.
- API changes are applied by hand from `docs/openapi.yaml`.
- Certificates come from the system store (or `SSL_CERT_FILE`), not from a bundled one.

## Alternatives Considered

- Keep Python and ship a PyInstaller bundle: large, one build per platform and libc.
- `oapi-codegen` client: mostly unused code and extra dependencies for 16 calls.
- `cobra`/`pflag`: one command with flat options does not need them.
