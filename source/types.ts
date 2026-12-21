/**
 * Public contracts of @raiton/trust.
 *
 * The package is ORM agnostic: these types are the canonical model consumed by
 * the kernel, the memory adapter and every generated adapter.
 */

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

export const CAPABILITIES = [
  "foundation",
  "kyc",
  "kyb",
  "aml",
  "identity-proofing",
  "verifiable-credentials",
  "e-signature",
  "timestamping",
  "proof-of-personhood",
  "wallet",
] as const

export type CapabilityId = (typeof CAPABILITIES)[number]

export const CAPABILITY_CODES = {
  foundation: "001",
  kyc: "002",
  kyb: "003",
  aml: "004",
  "identity-proofing": "005",
  "verifiable-credentials": "006",
  "e-signature": "007",
  timestamping: "008",
  "proof-of-personhood": "009",
  wallet: "010",
} as const

export type CapabilityCode = (typeof CAPABILITY_CODES)[CapabilityId]
export type CapabilityInput = CapabilityId | CapabilityCode | string

export interface CapabilityDefinition {
  id: CapabilityId
  code: CapabilityCode
  label: string
  summary: string
  requires: readonly CapabilityId[]
  aliases: readonly string[]
  routes: readonly string[]
  commands: readonly string[]
  mcpTools: readonly string[]
  events: readonly string[]
}

export const CAPABILITY_DEFINITIONS: readonly CapabilityDefinition[] = [
  {
    id: "foundation",
    code: "001",
    label: "Socle et configuration",
    summary: "Noyau, configuration validée, adaptateur de persistance, plugin Raiton, diagnostic et CLI.",
    requires: [],
    aliases: ["core", "socle", "base"],
    routes: ["/trust/health"],
    commands: ["raiton trust init", "raiton trust doctor", "raiton trust capabilities"],
    mcpTools: [],
    events: ["trust.installation.completed", "trust.started", "trust.audit.recorded"],
  },
  {
    id: "kyc",
    code: "002",
    label: "Vérification d'identité (KYC)",
    summary: "Demandes KYC, consentement, documents, liveness, décision, revue manuelle et preuves.",
    requires: ["foundation"],
    aliases: ["know-your-customer", "customer-verification", "identity-verification"],
    routes: ["/trust/identity-verifications", "/trust/identity-verifications/:id"],
    commands: ["raiton trust verify"],
    mcpTools: ["trust.verify"],
    events: ["trust.identity.verification.created", "trust.identity.verification.decided"],
  },
  {
    id: "kyb",
    code: "003",
    label: "Vérification d'entreprise (KYB)",
    summary: "Registre d'entreprise, bénéficiaires effectifs, représentation et décision.",
    requires: ["foundation", "kyc"],
    aliases: ["business", "business-verification", "company-verification"],
    routes: ["/trust/business-verifications", "/trust/business-verifications/:id"],
    commands: ["raiton trust verify"],
    mcpTools: ["trust.verify"],
    events: ["trust.business.verification.created", "trust.business.verification.decided"],
  },
  {
    id: "aml",
    code: "004",
    label: "Screening AML",
    summary: "Sanctions, PEP, listes de surveillance, scoring déterministe et gestion des faux positifs.",
    requires: ["foundation", "kyc"],
    aliases: ["screening", "sanctions", "pep"],
    routes: ["/trust/screenings", "/trust/screenings/:id"],
    commands: ["raiton trust verify"],
    mcpTools: ["trust.verify"],
    events: ["trust.screening.completed", "trust.screening.reviewed"],
  },
  {
    id: "identity-proofing",
    code: "005",
    label: "Preuve d'identité",
    summary: "Documents, biométrie, liveness et niveaux de garantie.",
    requires: ["foundation", "kyc"],
    aliases: ["idv", "proofing", "identity"],
    routes: ["/trust/identity-proofings"],
    commands: ["raiton trust verify"],
    mcpTools: ["trust.verify"],
    events: ["trust.identity.proofing.completed"],
  },
  {
    id: "verifiable-credentials",
    code: "006",
    label: "Verifiable credentials",
    summary: "Émission, présentation sélective, vérification et révocation W3C VC, SD-JWT et mDL.",
    requires: ["foundation"],
    aliases: ["vc", "credentials", "verifiable"],
    routes: ["/trust/credentials", "/trust/credentials/:id", "/trust/presentations"],
    commands: ["raiton trust issue"],
    mcpTools: ["trust.issue", "trust.present", "trust.revoke"],
    events: [
      "trust.credential.issued",
      "trust.credential.presented",
      "trust.credential.verified",
      "trust.credential.revoked",
    ],
  },
  {
    id: "e-signature",
    code: "007",
    label: "Signature électronique",
    summary: "Demandes de signature, ordre des signataires, niveaux eIDAS, certificats et dossier de preuve.",
    requires: ["foundation"],
    aliases: ["esignature", "esign", "signature"],
    routes: ["/trust/signature-requests", "/trust/signature-requests/:id"],
    commands: ["raiton trust issue"],
    mcpTools: ["trust.issue"],
    events: [
      "trust.signature.requested",
      "trust.signature.signed",
      "trust.signature.completed",
      "trust.signature.cancelled",
    ],
  },
  {
    id: "timestamping",
    code: "008",
    label: "Horodatage RFC 3161",
    summary: "Jeton d'horodatage, autorité, vérification et preuve d'existence.",
    requires: ["foundation"],
    aliases: ["timestamp", "rfc3161", "proof-of-existence"],
    routes: ["/trust/timestamps", "/trust/timestamps/verify"],
    commands: ["raiton trust verify"],
    mcpTools: ["trust.verify", "trust.issue"],
    events: ["trust.timestamp.issued"],
  },
  {
    id: "proof-of-personhood",
    code: "009",
    label: "Preuve de personhood",
    summary: "Unicité, anti-bot et preuve de personne sans révéler l'identité brute.",
    requires: ["foundation", "identity-proofing"],
    aliases: ["personhood", "pop", "poh"],
    routes: ["/trust/personhood", "/trust/personhood/proofs"],
    commands: ["raiton trust verify"],
    mcpTools: ["trust.verify", "trust.issue"],
    events: ["trust.personhood.issued"],
  },
  {
    id: "wallet",
    code: "010",
    label: "Wallet",
    summary: "Wallets serveur, références de clés, stockage, présentation, vérification et révocation.",
    requires: ["foundation", "verifiable-credentials"],
    aliases: ["wallets", "holder-wallet"],
    routes: ["/trust/wallets", "/trust/wallets/:id"],
    commands: ["raiton trust wallet"],
    mcpTools: ["trust.present", "trust.revoke"],
    events: ["trust.wallet.created"],
  },
] as const

export const CAPABILITY_BY_ID: Readonly<Record<CapabilityId, CapabilityDefinition>> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.id, definition]),
) as Record<CapabilityId, CapabilityDefinition>

export const CAPABILITY_BY_CODE: Readonly<Record<string, CapabilityDefinition>> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.code, definition]),
) as Record<string, CapabilityDefinition>

/** Capabilities with a working implementation in this revision. */
export const IMPLEMENTED_CAPABILITIES: readonly CapabilityId[] = [...CAPABILITIES]

export type ErrorCode = string

// ---------------------------------------------------------------------------
// Common value objects
// ---------------------------------------------------------------------------

export interface BaseRecord {
  id: string
  createdAt: string
  updatedAt: string
  tenantId?: string | null
}

export interface TrustOperationContext {
  actorId?: string | null
  tenantId?: string | null
  correlationId?: string | null
  requestId?: string | null
  ip?: string | null
  metadata?: Record<string, unknown>
}

export interface TrustAudit extends BaseRecord {
  actorId?: string | null
  resourceType: string
  resourceId: string
  action: string
  decision: string
  correlationId?: string | null
  at: string
  metadata?: Record<string, unknown>
}

export interface TrustEvidenceEntry {
  resourceType: string
  resourceId: string
  action: string
  decision: string
  actorId?: string | null
  tenantId?: string | null
  correlationId?: string | null
  metadata?: Record<string, unknown>
}

export type AssuranceLevel = "low" | "substantial" | "high"
export type VerificationOutcome = "approved" | "rejected" | "review"
export type EidasLevel = "simple" | "advanced" | "qualified"
export type CredentialFormat = "w3c-vc" | "sd-jwt" | "mdl"

export interface IdentitySubject {
  fullName: string
  email?: string
  phone?: string
  dateOfBirth?: string
  nationality?: string
  country?: string
  address?: string
}

export type IdentityDocumentType =
  | "passport"
  | "national-id"
  | "driver-license"
  | "residence-permit"
  | "proof-of-address"
  | "other"

export interface IdentityDocumentInput {
  type: IdentityDocumentType | string
  label?: string
  number?: string
  country?: string
  issuedAt?: string
  expiresAt?: string
  fileRef?: string
  content?: string
  metadata?: Record<string, unknown>
}

export interface IdentityDocument {
  id: string
  type: string
  label?: string | null
  numberMasked: string
  country?: string | null
  issuedAt?: string | null
  expiresAt?: string | null
  fileRef?: string | null
  hash: string
  status: "submitted" | "verified" | "rejected"
  encrypted?: boolean
  encryptedPayload?: unknown
  signature?: string
  metadata?: Record<string, unknown>
}

export interface LivenessEvidence {
  performed: boolean
  score?: number
  method?: string
  at?: string
  evidenceHash?: string
}

export interface ConsentRecord {
  granted: boolean
  grantedAt?: string
  version: string
  scope?: string
  withdrawnAt?: string | null
}

export interface VerificationDecision {
  outcome: VerificationOutcome
  reason?: string
  reasons: string[]
  score?: number
  decidedBy?: string | null
  decidedAt: string
  documentsReviewed: string[]
  evidenceId?: string | null
}

export interface IdentityVerification extends BaseRecord {
  subjectId: string
  subject: IdentitySubject
  assuranceLevel: AssuranceLevel
  expectedDocuments: string[]
  documents: IdentityDocument[]
  liveness?: LivenessEvidence | null
  consent: ConsentRecord
  status: "pending" | "documents-submitted" | "in-review" | "approved" | "rejected"
  decision?: VerificationDecision | null
  provider?: string | null
  score?: number | null
  riskLevel?: "low" | "medium" | "high" | null
  verifiedAt?: string | null
  metadata?: Record<string, unknown>
}

// --- KYB -------------------------------------------------------------------

export interface RegistryCheck {
  checked: boolean
  source?: string | null
  status: "pending" | "verified" | "not-found" | "mismatch" | "unavailable"
  checkedAt?: string | null
  registrationNumber?: string | null
  companyName?: string | null
  country?: string | null
  raw?: Record<string, unknown>
}

export interface BeneficialOwner {
  id: string
  name: string
  ownershipPercent: number
  country?: string
  dateOfBirth?: string
  verified: boolean
  metadata?: Record<string, unknown>
}

export interface Representative {
  id: string
  name: string
  role?: string
  email?: string
  authority?: string
}

export interface Representation {
  representatives: Representative[]
  verified: boolean
  evidenceHash?: string
}

export interface BusinessVerification extends BaseRecord {
  companyName: string
  registrationNumber: string
  country: string
  assuranceLevel: AssuranceLevel
  registry: RegistryCheck
  beneficialOwners: BeneficialOwner[]
  representation: Representation
  linkedVerificationId?: string | null
  status: "pending" | "in-review" | "approved" | "rejected"
  decision?: VerificationDecision | null
  metadata?: Record<string, unknown>
}

// --- AML -------------------------------------------------------------------

export interface ScreeningSubject {
  name: string
  aliases?: string[]
  dateOfBirth?: string
  country?: string
  type?: "person" | "organization"
  subjectId?: string
}

export interface ScreeningListEntry {
  id: string
  list: string
  name: string
  aliases?: string[]
  country?: string
  dateOfBirth?: string
  type?: "person" | "organization"
}

export interface ScreeningMatch {
  list: string
  entryId: string
  name: string
  score: number
  matchedFields: string[]
  aliases?: string[]
}

export interface ScreeningReview {
  resolution: "false-positive" | "confirmed"
  reason: string
  reviewedBy?: string | null
  reviewedAt: string
}

export interface ScreeningResult extends BaseRecord {
  subjectId?: string | null
  verificationId?: string | null
  subject: ScreeningSubject
  lists: string[]
  matches: ScreeningMatch[]
  score: number
  riskLevel: "low" | "medium" | "high"
  status: "clear" | "potential-match" | "confirmed-match" | "false-positive"
  decision: "clear" | "escalate" | "block"
  review?: ScreeningReview | null
  provider?: string | null
  metadata?: Record<string, unknown>
}

// --- Identity proofing -----------------------------------------------------

export interface ProofingEvidenceInput {
  documents: Array<{type: string; hash?: string; fileRef?: string; verified?: boolean}>
  biometric?: {matchScore: number; provider?: string; evidenceHash?: string}
  liveness?: LivenessEvidence
  verificationId?: string
}

export interface IdentityProofingResult extends BaseRecord {
  subjectId: string
  verificationId?: string | null
  requestedLevel: AssuranceLevel
  achievedLevel: AssuranceLevel
  status: "passed" | "failed"
  evidence: {
    documentCount: number
    documentVerified: boolean
    biometric: boolean
    biometricScore?: number
    liveness: boolean
    livenessScore?: number
  }
  checks: Array<{name: string; passed: boolean; message?: string}>
  reasons: string[]
  actorId?: string | null
  metadata?: Record<string, unknown>
}

// --- Verifiable credentials ------------------------------------------------

export interface CredentialProof {
  type: string
  created: string
  verificationMethod: string
  signature: string
  algorithm: string
}

export interface VerifiableCredential extends BaseRecord {
  format: CredentialFormat
  schema: string
  issuer: string
  type: string[]
  subjectId: string
  claims: Record<string, unknown>
  claimCommitments: Record<string, string>
  disclosureRoot: string
  issuedAt: string
  expiresAt?: string | null
  status: "active" | "revoked"
  revokedAt?: string | null
  revocationReason?: string | null
  proof: CredentialProof
  serialized: string
  metadata?: Record<string, unknown>
}

export interface ClaimDisclosure {
  name: string
  salt: string
  value: unknown
  hash: string
}

export interface PresentationCheckResult {
  signature: boolean
  issuer: boolean
  expiry: boolean
  revocation: boolean
  schema: boolean
  attributes: boolean
  status?: boolean
}

export interface PresentationResult {
  valid: boolean
  checkedAt: string
  credentialId: string
  verifier: string
  checks: PresentationCheckResult
  disclosedClaims: Record<string, unknown>
  errors: Array<{code: string; message: string}>
}

export interface Presentation extends BaseRecord {
  credentialId: string
  format: CredentialFormat
  holder: string
  verifier: string
  disclosedClaims: Record<string, unknown>
  disclosedPaths: string[]
  hiddenCount: number
  disclosures: ClaimDisclosure[]
  presentation: string
  challenge?: string | null
  proof: {signature: string; algorithm: string; verificationMethod: string; created: string}
  verified: boolean
  result?: PresentationResult | null
}

export interface Revocation extends BaseRecord {
  targetType: "credential" | "certificate"
  targetId: string
  credentialId?: string | null
  reason: string
  revokedAt: string
  revokedBy?: string | null
  proof: {signature: string; algorithm: string; issuedAt: string}
  evidence?: Record<string, unknown>
}

// --- E-signature -----------------------------------------------------------

export interface SignatureDocument {
  name: string
  hash: string
  mimeType?: string
  size?: number
  contentRef?: string
  encrypted?: boolean
  encryptedContent?: unknown
}

export interface SignatureSigner {
  id: string
  name: string
  email?: string
  role?: string
  order: number
  status: "pending" | "signed" | "declined"
  signedAt?: string | null
  declinedAt?: string | null
  declineReason?: string | null
  certificate?: SignatureCertificate | null
  signatureId?: string | null
}

export interface SignatureCertificate {
  serialNumber: string
  subject: string
  issuer: string
  validFrom: string
  validTo: string
  status: "valid" | "expired" | "revoked"
  fingerprint?: string
}

export interface SignatureRecord {
  id: string
  signerId: string
  signerName: string
  signedAt: string
  level: EidasLevel
  certificate: SignatureCertificate
  documentHash: string
  hash: string
  signature: string
  algorithm: string
  verificationMethod: string
  timestampTokenId?: string | null
  timestampError?: string | null
  degraded?: boolean
  metadata?: Record<string, unknown>
}

export interface EvidenceDossier {
  id: string
  generatedAt: string
  requestId: string
  document: SignatureDocument
  signers: Array<{id: string; name: string; email?: string; order: number; status: string; signedAt?: string | null}>
  signatures: SignatureRecord[]
  certificates: Array<{signerId: string; serialNumber: string; status: string; validTo: string}>
  timestamps: string[]
  auditTrail: string[]
  seal?: string | null
  complete: boolean
  missing: string[]
}

export interface SignatureRequest extends BaseRecord {
  document: SignatureDocument
  signers: SignatureSigner[]
  ordered: boolean
  level: EidasLevel
  deadlineAt?: string | null
  notifications: string[]
  status: "pending" | "in-progress" | "completed" | "declined" | "cancelled" | "expired"
  envelopeId?: string | null
  completedAt?: string | null
  cancelledAt?: string | null
  declineReason?: string | null
  evidenceId?: string | null
  metadata?: Record<string, unknown>
}

export interface SignatureEnvelope extends BaseRecord {
  requestId: string
  documentHash: string
  signatures: SignatureRecord[]
  certificates: Array<{signerId: string; serialNumber: string; status: string; validTo: string}>
  timestamps: string[]
  hashes: {document: string; signatures: string[]}
  evidence: EvidenceDossier
  sealed: boolean
  seal?: string | null
  complete: boolean
  completedAt?: string | null
}

export interface SignatureVerificationResult {
  valid: boolean
  requestId: string
  level: EidasLevel
  degraded: boolean
  checks: Array<{name: string; passed: boolean; message?: string}>
  errors: Array<{code: string; message: string}>
  checkedAt: string
}

export interface SignatureDossier extends EvidenceDossier {
  request: SignatureRequest
  envelope: SignatureEnvelope | null
  document: SignatureDocument
  verifiable: boolean
}

// --- Timestamping ----------------------------------------------------------

export interface TimestampVerification {
  valid: boolean
  checkedAt: string
  errors: string[]
}

export interface TimestampToken extends BaseRecord {
  hash: string
  hashAlgorithm: "sha256"
  authority: string
  issuedAt: string
  serialNumber: string
  policyOid: string
  nonce?: string | null
  token: string
  signature: string
  proof: {algorithm: string; signature: string; verificationMethod: string; issuedAt: string}
  verification?: TimestampVerification | null
  documentRef?: string | null
  metadata?: Record<string, unknown>
}

// --- Proof of personhood ---------------------------------------------------

export interface PersonhoodChallenge extends BaseRecord {
  challenge: string
  difficulty: number
  expiresAt: string
  used: boolean
  purpose?: string | null
}

export interface PersonhoodProof extends BaseRecord {
  subjectHash: string
  challengeId: string
  status: "active" | "revoked"
  issuedAt: string
  expiresAt?: string | null
  proof: {signature: string; algorithm: string; verificationMethod: string}
  evidenceHash?: string | null
  revokedAt?: string | null
  revocationReason?: string | null
  metadata?: Record<string, unknown>
}

// --- Wallet ----------------------------------------------------------------

export interface WalletKeyReference {
  id?: string
  alias: string
  purpose: "signing" | "authentication" | "encryption"
  provider: string
  reference: string
  publicKey?: string
}

export interface WalletCredentialReference {
  credentialId: string
  format: CredentialFormat
  addedAt: string
  status: "active" | "revoked"
}

export interface Wallet extends BaseRecord {
  ownerId: string
  label?: string | null
  status: "active" | "suspended" | "revoked"
  keyReferences: WalletKeyReference[]
  credentials: WalletCredentialReference[]
  securityPolicy: {
    requireUserPresence: boolean
    rotationDays?: number | null
  }
  revokedAt?: string | null
  revocationReason?: string | null
  metadata?: Record<string, unknown>
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export interface TrustPersistenceConfig {
  orm?: "prisma" | "drizzle" | "typeorm" | "kysely" | "sequelize" | "generic"
  dialect: "postgres" | "mysql" | "sqlite"
  directory: string
  tablePrefix: string
  strategy: "row" | "schema" | "database"
  manifest: string
}

export interface TrustSecretsConfig {
  signingKeyEnv: string
  encryptionKeyEnv: string
}

export interface TrustObservabilityConfig {
  logLevel: "debug" | "info" | "warn" | "error" | "silent"
  metrics: boolean
  traces: boolean
}

export interface TrustKycConfig {
  requireConsent: boolean
  requireDocuments: boolean
  requireLiveness: boolean
  approveThreshold: number
  acceptedDocuments: string[]
  biometricRetentionDays: number
}

export interface TrustKybConfig {
  requireLinkedKyc: boolean
  requireBeneficialOwners: boolean
  requireRepresentation: boolean
}

export interface TrustAmlConfig {
  lists: string[]
  reviewThreshold: number
  blockThreshold: number
  entries: ScreeningListEntry[]
}

export interface TrustIdentityProofingConfig {
  livenessThreshold: number
  biometricThreshold: number
  requireDocument: boolean
  requireLiveness: boolean
}

export interface TrustCredentialsConfig {
  defaultFormat: CredentialFormat
  formats: CredentialFormat[]
  schemas: string[]
  defaultValiditySeconds: number
  issuer: string
}

export interface TrustESignatureConfig {
  defaultLevel: EidasLevel
  defaultDeadlineSeconds: number
  requireOrder: boolean
  certificatePolicy: "reject" | "degrade"
}

export interface TrustTimestampingConfig {
  authority: string
  policyOid: string
}

export interface TrustPersonhoodConfig {
  difficulty: number
  challengeTtlSeconds: number
  proofTtlSeconds: number | null
}

export interface TrustWalletConfig {
  maxCredentialsPerWallet: number
}

export interface TrustModuleConfig {
  capabilities: CapabilityId[]
  multiTenant: boolean
  kyc: TrustKycConfig
  kyb: TrustKybConfig
  aml: TrustAmlConfig
  identityProofing: TrustIdentityProofingConfig
  verifiableCredentials: TrustCredentialsConfig
  eSignature: TrustESignatureConfig
  timestamping: TrustTimestampingConfig
  proofOfPersonhood: TrustPersonhoodConfig
  wallet: TrustWalletConfig
  persistence: TrustPersistenceConfig
  secrets: TrustSecretsConfig
  observability: TrustObservabilityConfig
  quotas: {maxRecordsPerTenant: number | null}
}

export interface TrustModuleConfigInput {
  capabilities?: CapabilityInput[] | string
  multiTenant?: boolean
  kyc?: Partial<TrustKycConfig>
  kyb?: Partial<TrustKybConfig>
  aml?: Partial<TrustAmlConfig>
  identityProofing?: Partial<TrustIdentityProofingConfig>
  verifiableCredentials?: Partial<TrustCredentialsConfig>
  eSignature?: Partial<TrustESignatureConfig>
  timestamping?: Partial<TrustTimestampingConfig>
  proofOfPersonhood?: Partial<TrustPersonhoodConfig>
  wallet?: Partial<TrustWalletConfig>
  persistence?: Partial<TrustPersistenceConfig>
  secrets?: Partial<TrustSecretsConfig>
  observability?: Partial<TrustObservabilityConfig>
  quotas?: Partial<TrustModuleConfig["quotas"]>
  adapter?: unknown
  [key: string]: unknown
}

// ---------------------------------------------------------------------------
// Adapter contract (ORM-agnostic)
// ---------------------------------------------------------------------------

export interface RepositoryQuery {
  limit?: number
  offset?: number
  orderBy?: string
  order?: "asc" | "desc"
}

export type RepositoryData<T extends BaseRecord> = Omit<T, "id" | "createdAt" | "updatedAt"> & Partial<Pick<T, "id" | "createdAt" | "updatedAt">>

export interface Repository<T extends BaseRecord> {
  findById(id: string): Promise<T | null>
  findOne(where: Partial<T>): Promise<T | null>
  findMany(where?: Partial<T>, query?: RepositoryQuery): Promise<T[]>
  count(where?: Partial<T>): Promise<number>
  create(data: RepositoryData<T>): Promise<T>
  update(id: string, patch: Partial<T>): Promise<T | null>
  delete(id: string): Promise<boolean>
  clear(): Promise<void>
}

export interface TrustAdapter {
  readonly name: string
  readonly version: string
  readonly capabilities: CapabilityId[]
  identityVerifications: Repository<IdentityVerification>
  businessVerifications: Repository<BusinessVerification>
  screeningResults: Repository<ScreeningResult>
  identityProofings: Repository<IdentityProofingResult>
  credentials: Repository<VerifiableCredential>
  presentations: Repository<Presentation>
  signatureRequests: Repository<SignatureRequest>
  signatureEnvelopes: Repository<SignatureEnvelope>
  timestamps: Repository<TimestampToken>
  personhoodChallenges: Repository<PersonhoodChallenge>
  personhoodProofs: Repository<PersonhoodProof>
  wallets: Repository<Wallet>
  revocations: Repository<Revocation>
  audits: Repository<TrustAudit>
  transaction<T>(fn: (adapter: TrustAdapter) => Promise<T>): Promise<T>
}

// ---------------------------------------------------------------------------
// Hooks, health and module surface
// ---------------------------------------------------------------------------

export interface TrustHooks {
  vault?: {
    sign?(value: unknown, input?: {tenantId?: string | null; purpose?: string}): Promise<string> | string
    verify?(value: unknown, signature: string, input?: {tenantId?: string | null; purpose?: string}): Promise<boolean> | boolean
    encrypt?(value: unknown, input?: {tenantId?: string | null; purpose?: string}): Promise<unknown> | unknown
    decrypt?(value: unknown, input?: {tenantId?: string | null; purpose?: string}): Promise<unknown> | unknown
    revoke?(input: {resourceType: string; resourceId: string; reason: string; tenantId?: string | null}): Promise<void> | void
  }
  compliance?: {
    evidence?(entry: TrustEvidenceEntry): Promise<void> | void
  }
  notify?: {
    send?(input: {
      channel: string
      recipient: string
      template: string
      data?: Record<string, unknown>
      tenantId?: string | null
    }): Promise<void> | void
  }
  workflow?: {
    startReview?(input: {
      resourceType: string
      resourceId: string
      reason?: string
      tenantId?: string | null
      actorId?: string | null
    }): Promise<void> | void
  }
  aml?: {
    screen?(input: {
      subject: ScreeningSubject
      lists: string[]
      tenantId?: string | null
    }): Promise<ScreeningMatch[] | null> | ScreeningMatch[] | null
  }
  timestamping?: {
    issue?(input: {
      hash: string
      authority: string
      issuedAt: string
      policyOid: string
    }): Promise<{token: string; signature?: string; serialNumber?: string}> | {token: string; signature?: string; serialNumber?: string}
    verify?(input: {token: string; hash: string}): Promise<boolean> | boolean
  }
}

export interface TrustHealthCheck {
  name: string
  status: "pass" | "warn" | "fail"
  message?: string
  remediation?: string
}

export interface TrustHealthReport {
  status: "healthy" | "degraded" | "unhealthy"
  adapter: string
  adapterVersion: string
  capabilities: CapabilityId[]
  pendingMigrations: string[]
  checks: TrustHealthCheck[]
}
