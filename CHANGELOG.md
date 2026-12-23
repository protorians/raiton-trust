# Changelog

All notable changes to `@raiton/trust` are documented here.

## 0.1.0-beta.2 — 2026-12-23

### Added

- Decorated mountable artifacts (controllers, CQRS handlers, GraphQL resolvers, MCP servers, schedulers and queue processors) with `@Hookable()` so host applications can observe them with `@HookFor` hooks, plus `tests/hookable.test.ts`.

### Changed

- Raised the Raiton target framework range to `6.23.2-beta.51` across the manifest, configuration and documentation.
- Aligned bilingual documentation with English as the default version.

## 0.1.0-beta.1

### Added

- Foundation: capability registry (codes, aliases, dependencies), validated configuration
  (`raiton-trust.config.json`), secret validation, fail-closed adapter validation, kernel,
  runtime, plugin, health report, artifacts bridge barrel, decorators and bilingual docs.
- KYC: consent-gated requests, encrypted/masked/signed documents, liveness, decisions,
  manual review threshold, evidence dossier and audit trail.
- KYB: registry check, beneficial owners, representation, linked KYC and decision.
- AML: configurable lists and deterministic scoring, risk levels, provider hook and auditable
  false-positive/confirmed review.
- Identity proofing: document, liveness and biometric checks with low/substantial/high assurance.
- Verifiable credentials: W3C VC, SD-JWT and mDL issuance, selective disclosure presentations,
  verification, expiry/revocation/schema refusals and revocations.
- E-signature: ordered signers, eIDAS levels, deadlines, certificates policy, document hashes,
  optional timestamp tokens, envelopes, verification and evidence dossier.
- Timestamping: RFC 3161-style tokens, tamper detection, verification and proof of existence.
- Proof of personhood: anti-bot challenge, opaque subject hashes, uniqueness registry and proofs.
- Wallet: key references only, credential storage, presentation, verification and revocation.
- Surfaces: schema-first CQRS contracts/handlers, REST controller, GraphQL resolver, MCP server
  (`trust.verify`, `trust.issue`, `trust.present`, `trust.revoke`), agent tools, Studio resources,
  job descriptors/planning, persistence model and multi-dialect ORM generator.
- CLI: `raiton trust init|verify|issue|wallet|doctor|capabilities|generate`, JSON output,
  stable exit codes, dry-run and destructive confirmation.
- Tests: deterministic suite with fixed clock and in-memory adapter.

## 0.0.1

### Added

- Initialisation of the `@raiton/trust` package and repository.
