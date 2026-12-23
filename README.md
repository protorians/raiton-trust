# @raiton/trust — Digital trust

**English** | [Français](./README.fr.md)

> KYC/KYB, AML, identity proofing, verifiable credentials, e-signature, RFC 3161 timestamping, proof of personhood and wallet for the Raiton framework.

**Family**: Trust, Crypto & Compliance  
**Target framework**: Raiton `6.23.2-beta.51`  
**Package version**: `0.1.0-beta.2`

## Role

`@raiton/trust` provides the business building blocks of digital trust: identity and business verification, AML screening, identity proofing with assurance levels, W3C VC / SD-JWT / mDL verifiable credentials, e-signature workflows with eIDAS levels, RFC 3161-style timestamping, anti-bot proof of personhood and server-side wallets.

The package is **ORM-agnostic**: persistence goes exclusively through the `TrustAdapter` contract (with a dependency-free `MemoryTrustAdapter` for tests, demos and agent evaluations). It orchestrates optional ecosystem hooks (`@raiton/vault`, `@raiton/compliance`, `@raiton/notify`, `@raiton/workflow`, AML/timestamp providers) without ever importing them statically. It is not a KYC provider, not a cryptographic vault and not a legal certification authority.

## Capabilities

| Capability | What it provides | Requires | Surfaces |
|---|---|---|---|
| `foundation` | Kernel, validated configuration, adapter, plugin, health check and CLI. | — | REST, CLI |
| `kyc` | Natural person verification: consent, documents, liveness, decision, manual review and evidence. | foundation | REST, MCP |
| `kyb` | Company registry verification, beneficial owners, representation and decision linked to KYC. | kyc | REST, MCP |
| `aml` | Sanctions, PEP and watchlist screening, deterministic scoring, false-positive review. | kyc | REST, MCP |
| `identity-proofing` | Document, biometric and liveness evidence with `low`/`substantial`/`high` assurance levels. | kyc | REST, MCP |
| `verifiable-credentials` | Issue, sign, present selectively, verify and revoke W3C VC, SD-JWT and mDL credentials. | foundation | REST, MCP |
| `e-signature` | Ordered signers, eIDAS levels, deadlines, certificates, hashes, timestamps and evidence dossier. | foundation | REST, MCP |
| `timestamping` | RFC 3161-style timestamp token over a document hash, verification and proof of existence. | foundation | REST, MCP |
| `proof-of-personhood` | Uniqueness registry keyed by opaque subject hash, anti-bot challenge, identity-free proof. | identity-proofing | REST, MCP |
| `wallet` | Wallets with key references only (never raw keys), credential storage, presentation, verification and revocation. | verifiable-credentials | REST, MCP |

`foundation` is implicitly included. Missing dependencies, unknown capability names/aliases and incomplete adapters are refused fail-closed with a `TRUST_*` error.

## Requirements

- Bun `>=1.4.0`
- `raiton` `^6.23.2-beta.51`
- Optional hooks (declared as optional peers, never imported statically): `@raiton/vault`, `@raiton/auth`, `@raiton/storage`, `@raiton/notify`, `@raiton/compliance`, `@raiton/workflow`, `@raiton/studio`, `@raiton/agents`, `@raiton/ai`.

## Quick start

```bash
bun add @raiton/trust
bun raiton trust init --capabilities kyc,aml,verifiable-credentials,e-signature,timestamping --with-persistence
bun raiton trust doctor --json
```

```ts
import {createTrustKernel, MemoryTrustAdapter, TrustRuntime} from "@raiton/trust"

const kernel = createTrustKernel({
  capabilities: ["foundation", "kyc", "aml", "verifiable-credentials", "e-signature", "timestamping"],
  multiTenant: false,
}, {
  adapter: new MemoryTrustAdapter(),
  validateSecrets: false, // set TRUST_SIGNING_KEY / TRUST_ENCRYPTION_KEY in production
})

TrustRuntime.use(kernel)

const verification = await kernel.kyc.createRequest({
  subjectId: "user-1",
  subject: {fullName: "Ada Lovelace"},
  consent: {granted: true, version: "1.0"},
  documents: [{type: "passport", number: "X1234567", fileRef: "storage://doc/1"}],
  liveness: {performed: true, score: 0.98},
}, {actorId: "operator-1", correlationId: "corr-1"})

const decided = await kernel.kyc.decide(verification.id, {
  decision: "approve",
  reason: "Documents conformes",
  score: 92,
}, {actorId: "operator-1", correlationId: "corr-1"})

const credential = await kernel.verifiableCredentials.issue({
  subjectId: "user-1",
  schema: "KycCredential",
  format: "sd-jwt",
  claims: {name: "Ada Lovelace", level: "substantial"},
}, {actorId: "issuer-1"})

const presentation = await kernel.verifiableCredentials.present({
  credentialId: credential.id,
  verifier: "did:web:relying-party.example",
  disclosedClaims: ["level"],
})

const result = await kernel.verifiableCredentials.verifyPresentation(presentation.id)
```

The plugin exposes the same runtime through the Artifact Bridge:

```ts
import {TrustPlugin, trustHealth} from "@raiton/trust/plugin"

// raiton.config.ts
export default {
  trust: {
    enabled: true,
    module: {
      capabilities: ["foundation", "kyc", "verifiable-credentials"],
      multiTenant: true,
    },
  },
}
```

## Configuration

`raiton-trust.config.json` (or the `trust.module` section of `raiton.config.*`) supports:

- `capabilities`: canonical names, numeric codes (`001`…`010`) or aliases.
- `multiTenant`: when enabled, every operation requires a server-resolved tenant; absent/foreign resources return the same not-found refusal.
- `kyc`, `kyb`, `aml`, `identityProofing`, `verifiableCredentials`, `eSignature`, `timestamping`, `proofOfPersonhood`, `wallet`: validated policy blocks with safe defaults.
- `persistence`: `orm`, `dialect` (`postgres`/`mysql`/`sqlite`), `directory`, `tablePrefix`, `strategy`, `manifest`.
- `secrets`: `signingKeyEnv` (default `TRUST_SIGNING_KEY`) and `encryptionKeyEnv` (default `TRUST_ENCRYPTION_KEY`). Secrets are validated when the plugin runs with `enabled: true` or when `validateSecrets` is not set to `false` on kernel creation. HMAC signing is a deterministic test fallback; production should bind a vault hook.
- `observability`, `quotas`.

Configuration is validated at startup: unknown capabilities, missing dependencies, circular dependencies, out-of-range values and missing secrets are refused explicitly.

## Surfaces

All surfaces delegate to the same kernel services and guards; no business rule is duplicated.

- **CQRS**: the contracts in `@raiton/trust/contracts` (`defineCommand`/`defineQuery`) cover every action and have one `@CommandHandler`/`@QueryHandler` per action.
- **REST**: `TrustController` (`@Controllable("/trust")`) exposes `/trust/health` (public health check) and guarded routes with `@Authenticate("jwt")`, `@Scopes("trust:...")`, TypeBox `@Input`/`@Output` contracts and a stable error serializer.
- **GraphQL**: optional `TrustGraphQLResolver` resolves fields through the same services and tenant middleware.
- **MCP**: `TrustMcpServer` exposes `trust.verify` (`trust:verify`), `trust.issue` (`trust:issue`), `trust.present` (`trust:present`) and `trust.revoke` (`trust:revoke`).
- **Agents**: `TRUST_AGENT_TOOLS` exposes the same operations via `defineTool` for `@raiton/agents`/`@raiton/ai`.
- **Studio**: `TRUST_STUDIO_RESOURCES` is generated from the CQRS contracts (list, detail, inspect, actions).
- **Jobs**: `planTrustJobs(config)` filters job descriptors by active capability with deduplication keys, retry, DLQ and outbox semantics.

## CLI

```text
raiton trust init         Configure capabilities, adapter and persistence plan
raiton trust verify       Create/get/decide a KYC request or verify a credential/presentation
raiton trust issue        Issue a verifiable credential or a signature request
raiton trust wallet       Create/get/list/add/present/verify/revoke wallets and credentials
raiton trust doctor       Diagnose configuration, secrets, adapter and pending migrations
raiton trust capabilities List capability state
raiton trust generate     Generate ORM-agnostic schema, model, repository, migration and adapter skeletons
```

All commands support `--json`, stable exit codes (`0` success, `1` domain/check failure, `2` config/service error), `--dry-run` where relevant, `--force` for replacing configuration and explicit confirmation (`--confirm`/`--yes`) before destructive wallet operations. No secret is printed in readable or JSON output.

## Hooks

- **Vault** (optional): `sign`, `verify`, `encrypt`, `decrypt`, `revoke`. When present, document PII is encrypted, biometric/liveness payloads stay masked, credentials and evidence are signed through the vault, and key revocation is delegated. No raw private key is ever stored by the wallet.
- **Compliance** (optional): `evidence(entry)` receives every audit decision (actor, tenant, resource, action, decision, correlation, sanitized metadata).
- **Notify** (optional): signature invitations and reminders.
- **Workflow** (optional): manual review start hook for ambiguous KYC/AML decisions.
- **AML provider** (optional): `aml.screen` hook; when it fails, the module returns `TRUST_SCREENING_PROVIDER_UNAVAILABLE` and never simulates success.
- **Timestamping authority** (optional): `timestamping.issue`/`verify`; when unavailable, e-signature keeps the signature pending and the dossier is not complete.

## Persistence and migrations

The core never imports an ORM or SQL client. `TrustAdapter` declares one `Repository<T>` per collection (`identityVerifications`, `businessVerifications`, `screeningResults`, `identityProofings`, `credentials`, `presentations`, `signatureRequests`, `signatureEnvelopes`, `timestamps`, `personhoodChallenges`, `personhoodProofs`, `wallets`, `revocations`, `audits`) plus a `transaction` runner. `validateTrustAdapter` names every missing operation before the first request. `raiton trust generate` writes multi-dialect SQL migration fragments and ORM skeletons (`prisma`, `drizzle`, `typeorm`, `kysely`, `sequelize`, `generic`) for `postgres`, `mysql` and `sqlite`, preserving generator extension zones in patch mode. Pending migrations are reported by `doctor` and never applied automatically in production.

## Events and errors

Lifecycle events are schema-first (`defineEvent`) and timestamped in UTC: installation completed, started, verification created/decided, business created/decided, screening completed/reviewed, identity proofing completed, credential issued/presented/verified/revoked, signature requested/signed/completed/declined/cancelled, timestamp issued, personhood issued, wallet created, audit recorded. Events never contain secrets or raw identity data; `sanitizeSecrets` and `maskPii` are exported helpers.

Errors carry stable `TRUST_*` codes, a French default message, an HTTP status, actionable hints in `details` and a `docsUrl`. See [docs/errors.md](./docs/errors.md).

## Security and multi-tenant behavior

- Disabled capabilities fail with `TRUST_CAPABILITY_DISABLED` and mount no route, command, MCP tool or consumer.
- In multi-tenant mode a missing tenant fails with `TRUST_TENANT_REQUIRED`; cross-tenant reads/writes return the same not-found error as an absent resource.
- PII is masked in events/audits, document numbers are masked (`****1234`), biometric data is never logged, and evidence dossiers expose only masked identifiers, hashes and audit trails.
- Credentials refuse malformed, unknown-schema, expired and revoked inputs with stable codes; selective disclosure only reveals requested attributes.
- Signatures are refused out of order and after deadlines; expired/revoked certificates are refused or downgraded according to `eSignature.certificatePolicy`.
- A wallet refuses raw private key material and stores only references.

## Documentation

- [docs/errors.md](./docs/errors.md) — bilingual error catalogue (English)
- [docs/errors.fr.md](./docs/errors.fr.md) — catalogue d'erreurs (français)
- [llms.txt](./llms.txt) — compact agent-oriented summary
- [AGENTS.md](./AGENTS.md) — invariants and commands

## Development

```bash
bun install
bun run typecheck
bun test tests
```

Tests are deterministic: injected fixed clock, in-memory adapter, no network, no real secrets.

## Principles

- ORM-agnostic, fail-closed and capability-gated.
- One CQRS handler per action, reused by every surface.
- Vault and compliance are optional hooks, never hard imports.
- Stable errors, bilingual documentation and no secret or PII leakage.

## License

MIT
