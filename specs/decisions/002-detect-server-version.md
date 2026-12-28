# ADR-002: Detect the server version from its answers

## Status

Accepted

## Context

Installations of 2.8 are still in use, and the API changed in 3.0 and 3.1. The API has no method that returns the version.

## Decision

Support 2.8, 3.0 and 3.1+ in one binary. `internal/api` recognizes the protocol by the shape of the answers and hides the differences; other packages see one model.

## Consequences

- One tool and one set of options for all servers.
- Each new difference must be recognizable from an answer to a read-only call.
- Every protocol needs a fake server in tests.

## Alternatives Considered

- An option with the version: easy to forget, and wrong values fail in the middle of a scan.
- A separate release of the tool for old servers: two code bases, and pipelines with several servers need both.
