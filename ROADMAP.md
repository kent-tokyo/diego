# diego roadmap

diego prioritises evidence, clear operator boundaries, and safe defaults. It
does not promise stealth, exploitation, lateral movement, a complete identity
graph, or a BloodHound export.

## Current release: v0.25.0

v0.25.0 documents [supported environments](docs/SUPPORT.md) and adds
deterministic [Web and WordPress outcomes and counters](docs/POSTURE_EVIDENCE.md).
Loopback fixtures cover successful, unavailable, malformed, partial, and
inconclusive responses. Reports from v0.24.0 remain readable.

Benchmarks remain methodology only until authorised lab measurements are
reproducible.

## After v0.25

- Improve TLS result fidelity only after fixture-backed chain and hostname
  validation.
- Improve report ergonomics without weakening audit-default redaction.
- Consider Windows ACL posture only if it remains unprivileged, read-only,
  explicitly scoped, and fixture-tested.

Cloud identity enumeration is not committed work; it needs a separate threat
model and API/consent review.

## v1.0 — independent verification

v1.0 requires independent review of protocol handling, credential lifecycle,
redaction, read-only guarantees, report compatibility, support coverage, and
benchmark methodology. The detailed scope and permanent non-goals are in the
[threat model](docs/THREAT_MODEL.md).
