# Error catalogue — @raiton/trust

**English** | [Français](./errors.fr.md)

Every public error is a `TrustError` with a stable `code`, an HTTP `status`, a French default
`message`, optional actionable `details` (including `hint`) and a `docsUrl` pointing to this
catalogue.

```ts
import {isTrustError, TrustError} from "@raiton/trust/errors"

try {
  await kernel.kyc.get("missing", ctx)
} catch (error) {
  if (isTrustError(error)) console.log(error.code, error.status, error.toJSON())
}
```

## Configuration and foundation

| Code | HTTP | Meaning |
|---|---|---|
| `TRUST_CONFIG_INVALID` | 500 | Invalid configuration (bounds, dialect, configVersion, manifest mismatch). |
| `TRUST_CAPABILITY_UNKNOWN` | 500 | Unknown capability name, code or alias. |
| `TRUST_CAPABILITY_DEPENDENCY` | 500 | Missing or circular capability dependency. |
| `TRUST_CAPABILITY_DISABLED` | 403 | The capability required by the action is disabled. |
| `TRUST_SECRET_MISSING` | 500 | `TRUST_SIGNING_KEY` or `TRUST_ENCRYPTION_KEY` (or configured env names) missing. |
| `TRUST_ADAPTER_MISSING` | 500 | No persistence adapter or no configured runtime. |
| `TRUST_ADAPTER_INCOMPLETE` | 500 | Adapter missing operations or active capabilities; `details.missing` names them. |
| `TRUST_TENANT_REQUIRED` | 403 | Multi-tenant mode requires a server-resolved tenant. |
| `TRUST_TENANT_FORBIDDEN` | 403 | Tenant access refused. |
| `TRUST_PERMISSION_DENIED` | 403 | Permission or authentication refused. |
| `TRUST_RATE_LIMITED` | 429 | Rate limit exceeded. |
| `TRUST_VALIDATION_FAILED` | 422 | Request payload or filter invalid. |
| `TRUST_CONFIRMATION_REQUIRED` | 409 | Destructive CLI/config operation needs `--force`/`--confirm`/`--yes`. |
| `TRUST_NOT_IMPLEMENTED` | 501 | Operation not implemented. |
| `TRUST_INTERNAL_ERROR` | 500 | Unexpected internal failure. |

## KYC / KYB / AML

| Code | HTTP | Meaning |
|---|---|---|
| `TRUST_IDENTITY_NOT_FOUND` | 404 | Absent or foreign identity verification. |
| `TRUST_IDENTITY_INVALID` | 422 | Invalid KYC request (subject, assurance level, liveness score). |
| `TRUST_CONSENT_REQUIRED` | 422 | Explicit subject consent is required. |
| `TRUST_IDENTITY_ALREADY_DECIDED` | 409 | Verification already approved or rejected. |
| `TRUST_DOCUMENT_MISSING` | 422 | Identity document required. |
| `TRUST_LIVENESS_REQUIRED` | 422 | Liveness evidence required. |
| `TRUST_BUSINESS_NOT_FOUND` | 404 | Absent or foreign business verification. |
| `TRUST_BUSINESS_INVALID` | 422 | Invalid KYB request (owners, percentages, links). |
| `TRUST_BUSINESS_ALREADY_DECIDED` | 409 | Business verification already approved or rejected. |
| `TRUST_REGISTRY_NOT_VERIFIED` | 422 | Company registry check is not verified. |
| `TRUST_BENEFICIAL_OWNERS_REQUIRED` | 422 | Beneficial owners are required. |
| `TRUST_REPRESENTATION_REQUIRED` | 422 | Company representation is required. |
| `TRUST_SCREENING_NOT_FOUND` | 404 | Absent or foreign screening. |
| `TRUST_SCREENING_INVALID` | 422 | Invalid screening subject or empty list set. |
| `TRUST_SCREENING_ALREADY_REVIEWED` | 409 | Screening already resolved. |
| `TRUST_SCREENING_PROVIDER_UNAVAILABLE` | 503 | Optional AML provider failed; no simulated success. |
| `TRUST_IDENTITY_PROOFING_NOT_FOUND` | 404 | Absent or foreign proofing result. |
| `TRUST_IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE` | 422 | Document/liveness/biometric evidence missing. |
| `TRUST_IDENTITY_PROOFING_ASSURANCE_UNMET` | 422 | Requested assurance level not reached. |

## Verifiable credentials and wallet

| Code | HTTP | Meaning |
|---|---|---|
| `TRUST_CREDENTIAL_NOT_FOUND` | 404 | Absent or foreign credential. |
| `TRUST_CREDENTIAL_INVALID` | 422 | Invalid credential structure or expiration input. |
| `TRUST_CREDENTIAL_EXPIRED` | 410 | Credential expired. |
| `TRUST_CREDENTIAL_REVOKED` | 410 | Credential revoked. |
| `TRUST_CREDENTIAL_ALREADY_REVOKED` | 409 | Credential already revoked. |
| `TRUST_CREDENTIAL_SCHEMA_UNKNOWN` | 422 | Schema not declared in configuration. |
| `TRUST_CREDENTIAL_FORMAT_UNSUPPORTED` | 422 | Format not in `w3c-vc`/`sd-jwt`/`mdl` or disabled. |
| `TRUST_PRESENTATION_NOT_FOUND` | 404 | Absent or foreign presentation. |
| `TRUST_PRESENTATION_INVALID` | 422 | Malformed presentation, verifier mismatch or invalid disclosure. |
| `TRUST_PROOF_INVALID` | 422 | Credential, presentation, timestamp or signature proof invalid. |
| `TRUST_WALLET_NOT_FOUND` | 404 | Absent or foreign wallet. |
| `TRUST_WALLET_INVALID` | 422 | Invalid wallet state or payload. |
| `TRUST_WALLET_REVOKED` | 410 | Wallet revoked. |
| `TRUST_WALLET_KEY_MATERIAL_FORBIDDEN` | 422 | Raw private key or forbidden key material supplied. |
| `TRUST_WALLET_LIMIT` | 409 | Wallet credential limit reached. |
| `TRUST_WALLET_CREDENTIAL_NOT_FOUND` | 404 | Credential absent from wallet. |
| `TRUST_WALLET_CREDENTIAL_ALREADY_ADDED` | 409 | Credential already in wallet. |

## E-signature, timestamping and personhood

| Code | HTTP | Meaning |
|---|---|---|
| `TRUST_SIGNATURE_NOT_FOUND` | 404 | Absent or foreign signature request. |
| `TRUST_SIGNATURE_REQUEST_FINALIZED` | 409 | Request already completed, declined, cancelled or expired. |
| `TRUST_SIGNATURE_SIGNER_NOT_FOUND` | 404 | Signer not found. |
| `TRUST_SIGNATURE_ALREADY_SIGNED` | 409 | Signer already signed or declined. |
| `TRUST_SIGNATURE_ORDER_VIOLATION` | 409 | Out-of-order signature refused. |
| `TRUST_SIGNATURE_DEADLINE_EXPIRED` | 410 | Signature deadline passed. |
| `TRUST_SIGNATURE_CERTIFICATE_INVALID` | 422 | Certificate expired, revoked or incomplete according to policy. |
| `TRUST_SIGNATURE_INCOMPLETE` | 409 | Envelope or evidence dossier incomplete (for example missing timestamp). |
| `TRUST_TIMESTAMP_NOT_FOUND` | 404 | Timestamp token not found. |
| `TRUST_TIMESTAMP_INVALID` | 422 | Malformed or invalid timestamp token/signature. |
| `TRUST_TIMESTAMP_TAMPERED` | 422 | Provided hash differs from timestamped hash. |
| `TRUST_TIMESTAMP_AUTHORITY_UNAVAILABLE` | 503 | Optional timestamp authority hook failed. |
| `TRUST_PERSONHOOD_CHALLENGE_NOT_FOUND` | 404 | Anti-bot challenge not found. |
| `TRUST_PERSONHOOD_CHALLENGE_INVALID` | 422 | Challenge nonce invalid. |
| `TRUST_PERSONHOOD_CHALLENGE_EXPIRED` | 410 | Challenge expired. |
| `TRUST_PERSONHOOD_CHALLENGE_USED` | 409 | Challenge already used. |
| `TRUST_PERSONHOOD_DUPLICATE` | 409 | Active personhood proof already exists for this subject hash. |
| `TRUST_PERSONHOOD_NOT_FOUND` | 404 | Personhood proof not found. |
| `TRUST_PERSONHOOD_INVALID` | 422 | Personhood proof revoked, expired or invalid. |
