# AGENTS.md — @raiton/trust

## Purpose

Digital trust for Raiton: KYC/KYB, AML screening, identity proofing, W3C VC / SD-JWT / mDL
credentials, e-signature, RFC 3161-style timestamping, proof of personhood and wallets.
The module orchestrates the host Raiton runtime and optional hooks; it never reimplements
auth, queues, events, cache, ORM or schema-first contracts.

## Commands

```bash
bun install
bun run typecheck
bun test tests
bun run source/bin/index.ts trust doctor --json
```

## Invariants

- ORM-agnostic core: never import Prisma, Drizzle, TypeORM, MikroORM, Kysely or a concrete SQL
  client from `source/`. Persistence goes through `TrustAdapter` + `Repository<T>` + `transaction`.
- Never statically import `@raiton/vault`, `@raiton/compliance`, `@raiton/notify`,
  `@raiton/workflow`, `@raiton/agents`, `@raiton/ai`, `@raiton/storage`, `@raiton/auth` or
  `@raiton/studio`. Integrations are optional hooks (vault sign/verify/encrypt/decrypt/revoke,
  compliance evidence, notify send, workflow startReview, AML/timestamp providers).
- Fail-closed: missing secrets, unknown capabilities, missing dependencies and incomplete
  adapters throw a `TrustError` with an actionable hint.
- Never store or log raw private keys, secrets, biometric payloads or unmasked document numbers.
  Wallet key material is references only.
- Every capability is independently toggleable; disabled capabilities fail with
  `TRUST_CAPABILITY_DISABLED` and mount no route, command, MCP tool or consumer.
- All surfaces (REST, GraphQL, MCP, agents, CLI, Studio, CQRS handlers) delegate to the same
  kernel services; never duplicate business rules.
- Tenant isolation: in multi-tenant mode the tenant is resolved server-side, a missing tenant is
  refused, and absent/foreign resources return the same not-found refusal.
- Public errors carry stable `TRUST_*` codes and a French default message.
- `specs/` and `.specify/` are local only and never committed.
- Documentation is bilingual: `README.md` / `docs/*.md` in English, `README.fr.md` /
  `docs/*.fr.md` in French. Never create `README.en.md`.

## Layout

- `source/types.ts` — capabilities, domain entities, configuration and adapter contract.
- `source/errors.ts` — stable `TRUST_*` catalogue.
- `source/config.ts` — defaults, capability normalization, dependency resolution, validation.
- `source/kernel.ts` — `TrustKernel`, runtime, audit, signing/HMAC fallback, health, events.
- `source/services/` — kyc, kyb, aml, identity-proofing, credentials, e-signature, timestamping,
  personhood, wallet.
- `source/adapters/memory.ts` — `MemoryRepository`, `MemoryTrustAdapter`, validation.
- `source/cqrs/` — command/query contracts and one handler per action.
- `source/http/`, `source/controllers/` — TypeBox contracts and guarded REST controller.
- `source/mcp/`, `source/agents/`, `source/graphql/`, `source/studio/` — other surfaces.
- `source/jobs.ts` — job descriptors, `planTrustJobs`, scheduler/processor classes.
- `source/persistence/` — canonical model and ORM-agnostic generator (SQL dialects + skeletons).
- `source/cli/`, `source/commands/`, `source/bin/`, `main.console.ts` — CLI.
- `tests/` — deterministic suite (fixed clock, memory adapter, no network, no real secrets).
