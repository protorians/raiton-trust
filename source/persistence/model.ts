import type {CapabilityId} from "../types.ts"

export const MODEL_VERSION = 1
export const GENERATOR_VERSION = "0.1.0-beta.2"

export type EntityArtifact = "schema" | "model" | "repository" | "migration" | "adapter"
export const DEFAULT_ARTIFACTS: EntityArtifact[] = ["schema", "model", "repository", "migration", "adapter"]

export type FieldType = "uuid" | "string" | "text" | "number" | "boolean" | "timestamp" | "json" | "enum"

export interface CanonicalField {
  name: string
  type: FieldType
  nullable?: boolean
  unique?: boolean
  index?: boolean
  reference?: string
  sensitivity?: "public" | "personal" | "encrypted"
}

export interface CanonicalEntity {
  name: string
  table: string
  capability: CapabilityId
  fields: CanonicalField[]
  constraints: string[]
  indexes: string[]
  dependencies: string[]
}

export interface GenerationOptions {
  workdir: string
  orm: "prisma" | "drizzle" | "typeorm" | "kysely" | "sequelize" | "generic"
  dialect: "postgres" | "mysql" | "sqlite"
  capabilities?: string[]
  entities?: string[]
  artifacts?: EntityArtifact[]
  tablePrefix?: string
  tenantStrategy?: "row" | "schema" | "database"
  mode?: "create" | "patch"
}

export interface GeneratedFilePlan {
  path: string
  artifact: EntityArtifact
  capability: CapabilityId
  entity: string
  content: string
  hash: string
  status?: "create" | "update" | "conflict"
}

export interface GenerationPlan {
  orm: GenerationOptions["orm"]
  dialect: GenerationOptions["dialect"]
  tablePrefix: string
  capabilities: string[]
  entities: string[]
  files: GeneratedFilePlan[]
}

const base: CanonicalField[] = [
  {name: "id", type: "uuid", unique: true},
  {name: "created_at", type: "timestamp"},
  {name: "updated_at", type: "timestamp"},
  {name: "tenant_id", type: "uuid", nullable: true, index: true},
]

function entity(
  name: string,
  table: string,
  capability: CapabilityId,
  fields: CanonicalField[],
  options: Partial<Pick<CanonicalEntity, "constraints" | "indexes" | "dependencies">> = {},
): CanonicalEntity {
  return {
    name,
    table,
    capability,
    fields: [...base, ...fields],
    constraints: options.constraints ?? [],
    indexes: options.indexes ?? [],
    dependencies: options.dependencies ?? [],
  }
}

export const CANONICAL_ENTITIES: CanonicalEntity[] = [
  entity("IdentityVerification", "trust_identity_verification", "kyc", [
    {name: "subject_id", type: "string", index: true},
    {name: "subject", type: "json", sensitivity: "encrypted"},
    {name: "assurance_level", type: "enum"},
    {name: "expected_documents", type: "json"},
    {name: "documents", type: "json", sensitivity: "encrypted"},
    {name: "liveness", type: "json", nullable: true, sensitivity: "encrypted"},
    {name: "consent", type: "json"},
    {name: "status", type: "enum", index: true},
    {name: "decision", type: "json", nullable: true},
    {name: "provider", type: "string", nullable: true},
    {name: "score", type: "number", nullable: true},
    {name: "risk_level", type: "enum", nullable: true},
    {name: "verified_at", type: "timestamp", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ]),
  entity("BusinessVerification", "trust_business_verification", "kyb", [
    {name: "company_name", type: "string", index: true},
    {name: "registration_number", type: "string", index: true},
    {name: "country", type: "string"},
    {name: "assurance_level", type: "enum"},
    {name: "registry", type: "json"},
    {name: "beneficial_owners", type: "json", sensitivity: "personal"},
    {name: "representation", type: "json", sensitivity: "personal"},
    {name: "linked_verification_id", type: "uuid", nullable: true, reference: "IdentityVerification"},
    {name: "status", type: "enum", index: true},
    {name: "decision", type: "json", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ], {dependencies: ["IdentityVerification"]}),
  entity("ScreeningResult", "trust_screening_result", "aml", [
    {name: "subject_id", type: "uuid", nullable: true, index: true},
    {name: "verification_id", type: "uuid", nullable: true, reference: "IdentityVerification"},
    {name: "subject", type: "json", sensitivity: "encrypted"},
    {name: "lists", type: "json"},
    {name: "matches", type: "json"},
    {name: "score", type: "number"},
    {name: "risk_level", type: "enum"},
    {name: "status", type: "enum", index: true},
    {name: "decision", type: "enum"},
    {name: "review", type: "json", nullable: true},
    {name: "provider", type: "string", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ], {dependencies: ["IdentityVerification"]}),
  entity("IdentityProofingResult", "trust_identity_proofing", "identity-proofing", [
    {name: "subject_id", type: "string", index: true},
    {name: "verification_id", type: "uuid", nullable: true, reference: "IdentityVerification"},
    {name: "requested_level", type: "enum"},
    {name: "achieved_level", type: "enum"},
    {name: "status", type: "enum"},
    {name: "evidence", type: "json", sensitivity: "encrypted"},
    {name: "checks", type: "json"},
    {name: "reasons", type: "json"},
    {name: "actor_id", type: "string", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ], {dependencies: ["IdentityVerification"]}),
  entity("VerifiableCredential", "trust_credential", "verifiable-credentials", [
    {name: "format", type: "enum"},
    {name: "schema", type: "string", index: true},
    {name: "issuer", type: "string"},
    {name: "type", type: "json"},
    {name: "subject_id", type: "string", index: true},
    {name: "claims", type: "json", sensitivity: "encrypted"},
    {name: "claim_commitments", type: "json"},
    {name: "disclosure_root", type: "string"},
    {name: "issued_at", type: "timestamp"},
    {name: "expires_at", type: "timestamp", nullable: true, index: true},
    {name: "status", type: "enum", index: true},
    {name: "revoked_at", type: "timestamp", nullable: true},
    {name: "revocation_reason", type: "text", nullable: true},
    {name: "proof", type: "json"},
    {name: "serialized", type: "text", sensitivity: "encrypted"},
    {name: "metadata", type: "json", nullable: true},
  ]),
  entity("Presentation", "trust_presentation", "verifiable-credentials", [
    {name: "credential_id", type: "uuid", reference: "VerifiableCredential", index: true},
    {name: "format", type: "enum"},
    {name: "holder", type: "string"},
    {name: "verifier", type: "string", index: true},
    {name: "disclosed_claims", type: "json"},
    {name: "disclosed_paths", type: "json"},
    {name: "hidden_count", type: "number"},
    {name: "disclosures", type: "json", sensitivity: "encrypted"},
    {name: "presentation", type: "text", sensitivity: "encrypted"},
    {name: "challenge", type: "string", nullable: true},
    {name: "proof", type: "json"},
    {name: "verified", type: "boolean"},
    {name: "result", type: "json", nullable: true},
  ], {dependencies: ["VerifiableCredential"]}),
  entity("SignatureRequest", "trust_signature_request", "e-signature", [
    {name: "document", type: "json", sensitivity: "encrypted"},
    {name: "signers", type: "json", sensitivity: "personal"},
    {name: "ordered", type: "boolean"},
    {name: "level", type: "enum"},
    {name: "deadline_at", type: "timestamp", nullable: true, index: true},
    {name: "notifications", type: "json"},
    {name: "status", type: "enum", index: true},
    {name: "envelope_id", type: "uuid", nullable: true},
    {name: "completed_at", type: "timestamp", nullable: true},
    {name: "cancelled_at", type: "timestamp", nullable: true},
    {name: "decline_reason", type: "text", nullable: true},
    {name: "evidence_id", type: "uuid", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ]),
  entity("SignatureEnvelope", "trust_signature_envelope", "e-signature", [
    {name: "request_id", type: "uuid", reference: "SignatureRequest", unique: true},
    {name: "document_hash", type: "string"},
    {name: "signatures", type: "json", sensitivity: "personal"},
    {name: "certificates", type: "json"},
    {name: "timestamps", type: "json"},
    {name: "hashes", type: "json"},
    {name: "evidence", type: "json", sensitivity: "encrypted"},
    {name: "sealed", type: "boolean"},
    {name: "seal", type: "text", nullable: true},
    {name: "complete", type: "boolean"},
    {name: "completed_at", type: "timestamp", nullable: true},
  ], {dependencies: ["SignatureRequest"]}),
  entity("TimestampToken", "trust_timestamp", "timestamping", [
    {name: "hash", type: "string", index: true},
    {name: "hash_algorithm", type: "string"},
    {name: "authority", type: "string"},
    {name: "issued_at", type: "timestamp"},
    {name: "serial_number", type: "string", unique: true},
    {name: "policy_oid", type: "string"},
    {name: "nonce", type: "string", nullable: true},
    {name: "token", type: "text"},
    {name: "signature", type: "text"},
    {name: "proof", type: "json"},
    {name: "verification", type: "json", nullable: true},
    {name: "document_ref", type: "string", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ]),
  entity("PersonhoodChallenge", "trust_personhood_challenge", "proof-of-personhood", [
    {name: "challenge", type: "string", unique: true},
    {name: "difficulty", type: "number"},
    {name: "expires_at", type: "timestamp", index: true},
    {name: "used", type: "boolean"},
    {name: "purpose", type: "string", nullable: true},
  ]),
  entity("PersonhoodProof", "trust_personhood_proof", "proof-of-personhood", [
    {name: "subject_hash", type: "string", index: true},
    {name: "challenge_id", type: "uuid", reference: "PersonhoodChallenge"},
    {name: "status", type: "enum", index: true},
    {name: "issued_at", type: "timestamp"},
    {name: "expires_at", type: "timestamp", nullable: true},
    {name: "proof", type: "json"},
    {name: "evidence_hash", type: "string", nullable: true},
    {name: "revoked_at", type: "timestamp", nullable: true},
    {name: "revocation_reason", type: "text", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ], {constraints: ["uq(tenant_id, subject_hash, status)"], dependencies: ["PersonhoodChallenge"]}),
  entity("Wallet", "trust_wallet", "wallet", [
    {name: "owner_id", type: "string", index: true},
    {name: "label", type: "string", nullable: true},
    {name: "status", type: "enum", index: true},
    {name: "key_references", type: "json"},
    {name: "credentials", type: "json"},
    {name: "security_policy", type: "json"},
    {name: "revoked_at", type: "timestamp", nullable: true},
    {name: "revocation_reason", type: "text", nullable: true},
    {name: "metadata", type: "json", nullable: true},
  ]),
  entity("Revocation", "trust_revocation", "verifiable-credentials", [
    {name: "target_type", type: "enum"},
    {name: "target_id", type: "string", index: true},
    {name: "credential_id", type: "uuid", nullable: true, reference: "VerifiableCredential"},
    {name: "reason", type: "text"},
    {name: "revoked_at", type: "timestamp"},
    {name: "revoked_by", type: "string", nullable: true},
    {name: "proof", type: "json"},
    {name: "evidence", type: "json", nullable: true},
  ], {dependencies: ["VerifiableCredential"]}),
  entity("TrustAudit", "trust_audit", "foundation", [
    {name: "actor_id", type: "string", nullable: true},
    {name: "resource_type", type: "string"},
    {name: "resource_id", type: "string", index: true},
    {name: "action", type: "string"},
    {name: "decision", type: "string"},
    {name: "correlation_id", type: "string", nullable: true},
    {name: "at", type: "timestamp"},
    {name: "metadata", type: "json", nullable: true},
  ]),
]

export function entityForCapabilities(capabilities: string[]): CanonicalEntity[] {
  const set = new Set(capabilities)
  return CANONICAL_ENTITIES.filter(entity => set.has(entity.capability))
}

export function entityByName(name: string): CanonicalEntity | undefined {
  return CANONICAL_ENTITIES.find(entity => entity.name === name)
}
