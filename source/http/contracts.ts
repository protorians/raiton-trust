import {t} from "raiton/contracts"

const ctx = {
  actorId: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
  requestId: t.optional(t.string()),
}

export const CreateIdentityBody = t.object({
  subjectId: t.string().min(1),
  subject: t.object({
    fullName: t.string().min(1),
    email: t.optional(t.string()),
    phone: t.optional(t.string()),
    dateOfBirth: t.optional(t.string()),
    nationality: t.optional(t.string()),
    country: t.optional(t.string()),
    address: t.optional(t.string()),
  }),
  assuranceLevel: t.optional(t.string()),
  documents: t.optional(t.array(t.any())),
  liveness: t.optional(t.any()),
  consent: t.optional(t.object({
    granted: t.boolean(),
    version: t.optional(t.string()),
    scope: t.optional(t.string()),
  })),
  expectedDocuments: t.optional(t.array(t.string())),
  provider: t.optional(t.string()),
  metadata: t.optional(t.any()),
})

export const SubmitIdentityDocumentsBody = t.object({
  documents: t.optional(t.array(t.any())),
  liveness: t.optional(t.any()),
  metadata: t.optional(t.any()),
})

export const DecideIdentityBody = t.object({
  decision: t.string().min(1),
  reason: t.optional(t.string()),
  reasons: t.optional(t.array(t.string())),
  score: t.optional(t.number()),
  documentsReviewed: t.optional(t.array(t.string())),
})

export const CreateBusinessBody = t.object({
  companyName: t.string().min(1),
  registrationNumber: t.string().min(1),
  country: t.string().min(1),
  assuranceLevel: t.optional(t.string()),
  linkedVerificationId: t.optional(t.string()),
  beneficialOwners: t.optional(t.array(t.any())),
  representatives: t.optional(t.array(t.any())),
  representationVerified: t.optional(t.boolean()),
  metadata: t.optional(t.any()),
})

export const VerifyRegistryBody = t.object({
  status: t.string().min(1),
  source: t.optional(t.string()),
  checkedAt: t.optional(t.string()),
  registrationNumber: t.optional(t.string()),
  companyName: t.optional(t.string()),
  country: t.optional(t.string()),
  raw: t.optional(t.any()),
})

export const UpdateBeneficialOwnersBody = t.object({owners: t.array(t.any())})
export const SetRepresentationBody = t.object({
  representatives: t.array(t.any()),
  verified: t.optional(t.boolean()),
})
export const DecideBusinessBody = t.object({
  decision: t.string().min(1),
  reason: t.optional(t.string()),
  reasons: t.optional(t.array(t.string())),
  score: t.optional(t.number()),
  documentsReviewed: t.optional(t.array(t.string())),
})

export const ScreenSubjectBody = t.object({
  subject: t.object({
    name: t.string().min(1),
    aliases: t.optional(t.array(t.string())),
    dateOfBirth: t.optional(t.string()),
    country: t.optional(t.string()),
    type: t.optional(t.string()),
    subjectId: t.optional(t.string()),
  }),
  lists: t.optional(t.array(t.string())),
  verificationId: t.optional(t.string()),
  provider: t.optional(t.string()),
  metadata: t.optional(t.any()),
})

export const ReviewScreeningBody = t.object({
  resolution: t.string().min(1),
  reason: t.string().min(1),
})

export const VerifyIdentityProofingBody = t.object({
  subjectId: t.string().min(1),
  verificationId: t.optional(t.string()),
  requestedLevel: t.optional(t.string()),
  documents: t.array(t.any()),
  biometric: t.optional(t.any()),
  liveness: t.optional(t.any()),
  metadata: t.optional(t.any()),
})

export const IssueCredentialBody = t.object({
  subjectId: t.string().min(1),
  claims: t.any(),
  schema: t.string().min(1),
  format: t.optional(t.string()),
  issuer: t.optional(t.string()),
  type: t.optional(t.array(t.string())),
  expiresAt: t.optional(t.string()),
  expiresInSeconds: t.optional(t.number()),
  metadata: t.optional(t.any()),
})

export const PresentCredentialBody = t.object({
  credentialId: t.string().min(1),
  verifier: t.string().min(1),
  disclosedClaims: t.optional(t.array(t.string())),
  challenge: t.optional(t.string()),
  holder: t.optional(t.string()),
})

export const VerifyPresentationBody = t.object({
  presentationId: t.optional(t.string()),
  token: t.optional(t.string()),
  verifier: t.optional(t.string()),
})

export const VerifyCredentialBody = t.object({credentialId: t.string().min(1)})
export const RevokeCredentialBody = t.object({reason: t.string().min(1)})

export const RequestSignatureBody = t.object({
  document: t.any(),
  signers: t.array(t.any()),
  ordered: t.optional(t.boolean()),
  level: t.optional(t.string()),
  deadlineAt: t.optional(t.string()),
  deadlineSeconds: t.optional(t.number()),
  notifications: t.optional(t.array(t.string())),
  metadata: t.optional(t.any()),
})

export const SignSignatureBody = t.object({
  signerId: t.optional(t.string()),
  signerEmail: t.optional(t.string()),
  signerName: t.optional(t.string()),
  certificate: t.optional(t.any()),
  method: t.optional(t.string()),
  metadata: t.optional(t.any()),
})

export const DeclineSignatureBody = t.object({
  signerId: t.optional(t.string()),
  signerEmail: t.optional(t.string()),
  signerName: t.optional(t.string()),
  reason: t.string().min(1),
})

export const CancelSignatureBody = t.object({reason: t.string().min(1)})

export const TimestampIssueBody = t.object({
  hash: t.string().min(1),
  hashAlgorithm: t.optional(t.string()),
  documentRef: t.optional(t.string()),
  authority: t.optional(t.string()),
  policyOid: t.optional(t.string()),
  nonce: t.optional(t.string()),
  metadata: t.optional(t.any()),
})

export const TimestampVerifyBody = t.object({
  tokenId: t.optional(t.string()),
  token: t.optional(t.string()),
  hash: t.optional(t.string()),
})

export const PersonhoodChallengeBody = t.object({
  purpose: t.optional(t.string()),
  difficulty: t.optional(t.number()),
})

export const PersonhoodProofBody = t.object({
  subjectId: t.optional(t.string()),
  subjectHash: t.optional(t.string()),
  challengeId: t.string().min(1),
  nonce: t.string().min(1),
  verificationId: t.optional(t.string()),
  evidenceHash: t.optional(t.string()),
  expiresInSeconds: t.optional(t.number()),
  metadata: t.optional(t.any()),
})

export const VerifyPersonhoodBody = t.object({
  proofId: t.optional(t.string()),
  subjectHash: t.optional(t.string()),
})

export const CreateWalletBody = t.object({
  ownerId: t.string().min(1),
  label: t.optional(t.string()),
  keyReferences: t.optional(t.array(t.any())),
  securityPolicy: t.optional(t.any()),
  metadata: t.optional(t.any()),
})

export const AddWalletCredentialBody = t.object({
  credentialId: t.string().min(1),
  format: t.optional(t.string()),
})

export const WalletPresentBody = t.object({
  credentialId: t.string().min(1),
  verifier: t.string().min(1),
  disclosedClaims: t.optional(t.array(t.string())),
  challenge: t.optional(t.string()),
})

export const WalletVerifyBody = t.object({
  presentationId: t.optional(t.string()),
  token: t.optional(t.string()),
  verifier: t.optional(t.string()),
})

export const WalletRevokeBody = t.object({reason: t.string().min(1)})
export const RevokeWalletBody = t.object({
  reason: t.string().min(1),
  revokeCredentials: t.optional(t.boolean()),
})

export const ListQuery = t.object({
  subjectId: t.optional(t.string()),
  status: t.optional(t.string()),
  limit: t.optional(t.number()),
  offset: t.optional(t.number()),
})

export const View = t.any()

export const HealthOutput = t.object({
  status: t.string(),
  adapter: t.string(),
  adapterVersion: t.string(),
  capabilities: t.array(t.string()),
  pendingMigrations: t.array(t.string()),
  checks: t.array(t.any()),
})

export const IdentityVerificationOutput = t.object({
  id: t.string(),
  subjectId: t.string(),
  assuranceLevel: t.string(),
  status: t.string(),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const CredentialOutput = t.object({
  id: t.string(),
  format: t.string(),
  schema: t.string(),
  issuer: t.string(),
  subjectId: t.string(),
  status: t.string(),
  issuedAt: t.string(),
  expiresAt: t.optional(t.string()),
})

export const RequestContextSchema = t.object(ctx)

export interface TrustHttpContract {
  method: "GET" | "POST" | "DELETE"
  path: string
  scopes: readonly string[]
  body?: unknown
  output?: unknown
}

export const TRUST_HTTP_CONTRACTS = {
  health: {method: "GET", path: "/trust/health", scopes: ["trust:read"], output: HealthOutput},
  capabilities: {method: "GET", path: "/trust/capabilities", scopes: ["trust:read"], output: t.array(t.any())},
  createIdentity: {method: "POST", path: "/trust/identity-verifications", scopes: ["trust:write"], body: CreateIdentityBody, output: IdentityVerificationOutput},
  listIdentities: {method: "GET", path: "/trust/identity-verifications", scopes: ["trust:read"], output: t.array(IdentityVerificationOutput)},
  getIdentity: {method: "GET", path: "/trust/identity-verifications/:id", scopes: ["trust:read"], output: View},
  submitIdentityDocuments: {method: "POST", path: "/trust/identity-verifications/:id/documents", scopes: ["trust:write"], body: SubmitIdentityDocumentsBody, output: View},
  decideIdentity: {method: "POST", path: "/trust/identity-verifications/:id/decide", scopes: ["trust:decide"], body: DecideIdentityBody, output: View},
  identityEvidence: {method: "GET", path: "/trust/identity-verifications/:id/evidence", scopes: ["trust:read"], output: View},
  createBusiness: {method: "POST", path: "/trust/business-verifications", scopes: ["trust:write"], body: CreateBusinessBody, output: View},
  listBusinesses: {method: "GET", path: "/trust/business-verifications", scopes: ["trust:read"], output: t.array(View)},
  getBusiness: {method: "GET", path: "/trust/business-verifications/:id", scopes: ["trust:read"], output: View},
  verifyBusinessRegistry: {method: "POST", path: "/trust/business-verifications/:id/registry", scopes: ["trust:verify"], body: VerifyRegistryBody, output: View},
  updateBeneficialOwners: {method: "POST", path: "/trust/business-verifications/:id/owners", scopes: ["trust:write"], body: UpdateBeneficialOwnersBody, output: View},
  setBusinessRepresentation: {method: "POST", path: "/trust/business-verifications/:id/representation", scopes: ["trust:write"], body: SetRepresentationBody, output: View},
  decideBusiness: {method: "POST", path: "/trust/business-verifications/:id/decide", scopes: ["trust:decide"], body: DecideBusinessBody, output: View},
  screenSubject: {method: "POST", path: "/trust/screenings", scopes: ["trust:verify"], body: ScreenSubjectBody, output: View},
  listScreenings: {method: "GET", path: "/trust/screenings", scopes: ["trust:read"], output: t.array(View)},
  getScreening: {method: "GET", path: "/trust/screenings/:id", scopes: ["trust:read"], output: View},
  reviewScreening: {method: "POST", path: "/trust/screenings/:id/review", scopes: ["trust:decide"], body: ReviewScreeningBody, output: View},
  verifyIdentityProofing: {method: "POST", path: "/trust/identity-proofings", scopes: ["trust:verify"], body: VerifyIdentityProofingBody, output: View},
  listIdentityProofings: {method: "GET", path: "/trust/identity-proofings", scopes: ["trust:read"], output: t.array(View)},
  issueCredential: {method: "POST", path: "/trust/credentials", scopes: ["trust:issue"], body: IssueCredentialBody, output: CredentialOutput},
  listCredentials: {method: "GET", path: "/trust/credentials", scopes: ["trust:read"], output: t.array(CredentialOutput)},
  getCredential: {method: "GET", path: "/trust/credentials/:id", scopes: ["trust:read"], output: View},
  verifyCredential: {method: "POST", path: "/trust/credentials/:id/verify", scopes: ["trust:verify"], body: VerifyCredentialBody, output: View},
  revokeCredential: {method: "POST", path: "/trust/credentials/:id/revoke", scopes: ["trust:revoke"], body: RevokeCredentialBody, output: View},
  presentCredential: {method: "POST", path: "/trust/credentials/:id/present", scopes: ["trust:present"], body: PresentCredentialBody, output: View},
  listPresentations: {method: "GET", path: "/trust/presentations", scopes: ["trust:read"], output: t.array(View)},
  getPresentation: {method: "GET", path: "/trust/presentations/:id", scopes: ["trust:read"], output: View},
  verifyPresentation: {method: "POST", path: "/trust/presentations/:id/verify", scopes: ["trust:verify"], body: VerifyPresentationBody, output: View},
  requestSignature: {method: "POST", path: "/trust/signature-requests", scopes: ["trust:issue"], body: RequestSignatureBody, output: View},
  listSignatureRequests: {method: "GET", path: "/trust/signature-requests", scopes: ["trust:read"], output: t.array(View)},
  getSignatureRequest: {method: "GET", path: "/trust/signature-requests/:id", scopes: ["trust:read"], output: View},
  signSignature: {method: "POST", path: "/trust/signature-requests/:id/sign", scopes: ["trust:sign"], body: SignSignatureBody, output: View},
  completeSignature: {method: "POST", path: "/trust/signature-requests/:id/complete", scopes: ["trust:sign"], output: View},
  declineSignature: {method: "POST", path: "/trust/signature-requests/:id/decline", scopes: ["trust:sign"], body: DeclineSignatureBody, output: View},
  cancelSignature: {method: "POST", path: "/trust/signature-requests/:id/cancel", scopes: ["trust:sign"], body: CancelSignatureBody, output: View},
  verifySignature: {method: "POST", path: "/trust/signature-requests/:id/verify", scopes: ["trust:verify"], output: View},
  signatureDossier: {method: "GET", path: "/trust/signature-requests/:id/dossier", scopes: ["trust:read"], output: View},
  issueTimestamp: {method: "POST", path: "/trust/timestamps", scopes: ["trust:issue"], body: TimestampIssueBody, output: View},
  listTimestamps: {method: "GET", path: "/trust/timestamps", scopes: ["trust:read"], output: t.array(View)},
  getTimestamp: {method: "GET", path: "/trust/timestamps/:id", scopes: ["trust:read"], output: View},
  verifyTimestamp: {method: "POST", path: "/trust/timestamps/verify", scopes: ["trust:verify"], body: TimestampVerifyBody, output: View},
  proofOfExistence: {method: "GET", path: "/trust/timestamps/existence", scopes: ["trust:read"], output: View},
  createPersonhoodChallenge: {method: "POST", path: "/trust/personhood/challenges", scopes: ["trust:write"], body: PersonhoodChallengeBody, output: View},
  issuePersonhoodProof: {method: "POST", path: "/trust/personhood/proofs", scopes: ["trust:issue"], body: PersonhoodProofBody, output: View},
  verifyPersonhoodProof: {method: "POST", path: "/trust/personhood/verify", scopes: ["trust:verify"], body: VerifyPersonhoodBody, output: View},
  listPersonhoodProofs: {method: "GET", path: "/trust/personhood/proofs", scopes: ["trust:read"], output: t.array(View)},
  createWallet: {method: "POST", path: "/trust/wallets", scopes: ["trust:write"], body: CreateWalletBody, output: View},
  listWallets: {method: "GET", path: "/trust/wallets", scopes: ["trust:read"], output: t.array(View)},
  getWallet: {method: "GET", path: "/trust/wallets/:id", scopes: ["trust:read"], output: View},
  addWalletCredential: {method: "POST", path: "/trust/wallets/:id/credentials", scopes: ["trust:write"], body: AddWalletCredentialBody, output: View},
  presentFromWallet: {method: "POST", path: "/trust/wallets/:id/present", scopes: ["trust:present"], body: WalletPresentBody, output: View},
  verifyWalletPresentation: {method: "POST", path: "/trust/wallets/:id/verify", scopes: ["trust:verify"], body: WalletVerifyBody, output: View},
  revokeWalletCredential: {method: "POST", path: "/trust/wallets/:id/credentials/:credentialId/revoke", scopes: ["trust:revoke"], body: WalletRevokeBody, output: View},
  revokeWallet: {method: "POST", path: "/trust/wallets/:id/revoke", scopes: ["trust:revoke"], body: RevokeWalletBody, output: View},
} as const satisfies Record<string, TrustHttpContract>
