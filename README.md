# @raiton/trust — Digital trust

**English** | [Français](./README.fr.md)

> KYC/KYB, AML, identity proofing, verifiable credentials, e-signature, timestamping and wallet.

**Family** : Trust, Crypto & Compliance  
**Target framework** : Raiton `6.22.0-beta.48`

## Role

`@raiton/trust` provides digital trust business building blocks: identity and business verification, AML, identity proofing, W3C/SD-JWT/mDL verifiable credentials, e-signature, RFC 3161 timestamping, proof of personhood and wallet. It assembles `@raiton/vault`, `@raiton/auth`, `@raiton/storage` and `@raiton/notify` for regulated journeys.

## Capabilities

| Capability | Description | Depends on |
|---|---|---|
| `kyc` | Natural person identity verification, documents, biometrics and liveness. | — |
| `kyb` | Business verification, registry, beneficial owners and representation. | kyc |
| `aml` | Sanctions, PEP and list screening, scoring and false-positive handling. | kyc |
| `identity-proofing` | Documents, biometrics, liveness and assurance levels. | kyc |
| `verifiable-credentials` | Issuance, presentation and verification of W3C VC, SD-JWT and mDL. | vault |
| `e-signature` | Signature workflows, eIDAS, qualified signatures and evidence. | vault |
| `timestamping` | RFC 3161 timestamping and proof of existence. | vault |
| `proof-of-personhood` | Uniqueness, anti-bot and proof of person without revealing identity. | identity-proofing |
| `wallet` | Credential issuance, storage, presentation, verification and revocation. | verifiable-credentials |

## Surfaces

- **REST**: routes generated from schema-first contracts.
- **GraphQL**: optional surface delegated to the same handlers and guards.
- **MCP**: `trust.verify`, `trust.issue`, `trust.present`, `trust.revoke`.
- **CLI**: `raiton trust init`, `raiton trust verify`, `raiton trust issue`, `raiton trust wallet`, `raiton trust doctor`.
- **Studio**: admin resources generated from contracts.

## Dependencies

- **`@raiton/vault`**: keys, signatures, encryption and revocation.
- **`@raiton/auth`**: identity, principal, organizations and consent.
- **`@raiton/storage`**: documents, media and evidence folders.
- **`@raiton/notify`**: invitations, reminders and signature notifications.
- **`@raiton/compliance`**: classification, retention, DSR and evidence.
- **`@raiton/workflow`**: manual reviews and long-running journeys.

## "Raiton Bolt 2026" standard

- [x] Toggleable capabilities and validated configuration.
- [x] Adapter contract + in-memory + ORM generation.
- [x] Schema-first contracts → REST, OpenAPI, client, MCP, structured outputs.
- [x] CQRS, events, queues, outbox and idempotency.
- [x] CLI, diagnostics, migrations and Studio resources.
- [x] Vault, compliance and AI hooks.
- [x] FR/EN documentation, tests and contract snapshots.

## Getting started with SpecKit

> The `.specify/` scaffold and `.agents/skills/` skills are shared from `raiton-auth`. Copy these folders into the module (or run SpecKit from the module repository) before running the commands.

```bash
# From the module directory
$speckit-clarify specs/001-trust-foundation/spec.md
$speckit-plan specs/001-trust-foundation/spec.md
$speckit-tasks specs/001-trust-foundation/spec.md
```
