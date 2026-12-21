import {defineCommand, defineQuery, t} from "raiton/contracts"

const ctx = {
  actorId: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

export const TrustHealthQuery = defineQuery({
  name: "trust.health",
  version: 1,
  description: "Diagnostiquer la configuration, les secrets, l'adaptateur et les migrations.",
  payload: t.object({...ctx}),
})

export const TrustCapabilitiesQuery = defineQuery({
  name: "trust.capabilities",
  version: 1,
  description: "Lister les capacités de confiance et leur état d'activation.",
  payload: t.object({...ctx}),
})

// --- KYC -------------------------------------------------------------------

export const CreateIdentityVerificationCommand = defineCommand({
  name: "trust.identity.create",
  version: 1,
  description: "Créer une demande de vérification d'identité (KYC).",
  payload: t.object({
    subjectId: t.string(),
    subject: t.any(),
    assuranceLevel: t.optional(t.string()),
    documents: t.optional(t.array(t.any())),
    liveness: t.optional(t.any()),
    consent: t.optional(t.any()),
    expectedDocuments: t.optional(t.array(t.string())),
    provider: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const SubmitIdentityDocumentsCommand = defineCommand({
  name: "trust.identity.documents.submit",
  version: 1,
  description: "Soumettre des documents et une preuve de liveness pour une demande KYC.",
  payload: t.object({
    id: t.string(),
    documents: t.optional(t.array(t.any())),
    liveness: t.optional(t.any()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const DecideIdentityVerificationCommand = defineCommand({
  name: "trust.identity.decide",
  version: 1,
  description: "Décider d'une vérification d'identité (approbation, rejet ou revue manuelle).",
  payload: t.object({
    id: t.string(),
    decision: t.string(),
    reason: t.optional(t.string()),
    reasons: t.optional(t.array(t.string())),
    score: t.optional(t.number()),
    documentsReviewed: t.optional(t.array(t.string())),
    ...ctx,
  }),
})

export const GetIdentityVerificationQuery = defineQuery({
  name: "trust.identity.get",
  version: 1,
  payload: t.object({id: t.string(), ...ctx}),
})

export const ListIdentityVerificationsQuery = defineQuery({
  name: "trust.identity.list",
  version: 1,
  payload: t.object({
    subjectId: t.optional(t.string()),
    status: t.optional(t.string()),
    assuranceLevel: t.optional(t.string()),
    ...ctx,
  }),
})

export const IdentityEvidenceQuery = defineQuery({
  name: "trust.identity.evidence",
  version: 1,
  payload: t.object({id: t.string(), ...ctx}),
})

// --- KYB -------------------------------------------------------------------

export const CreateBusinessVerificationCommand = defineCommand({
  name: "trust.business.create",
  version: 1,
  description: "Créer une demande de vérification d'entreprise (KYB).",
  payload: t.object({
    companyName: t.string(),
    registrationNumber: t.string(),
    country: t.string(),
    assuranceLevel: t.optional(t.string()),
    linkedVerificationId: t.optional(t.string()),
    beneficialOwners: t.optional(t.array(t.any())),
    representatives: t.optional(t.array(t.any())),
    representationVerified: t.optional(t.boolean()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const VerifyBusinessRegistryCommand = defineCommand({
  name: "trust.business.registry.verify",
  version: 1,
  description: "Enregistrer le résultat de la vérification du registre d'entreprise.",
  payload: t.object({
    businessId: t.string(),
    status: t.string(),
    source: t.optional(t.string()),
    checkedAt: t.optional(t.string()),
    registrationNumber: t.optional(t.string()),
    companyName: t.optional(t.string()),
    country: t.optional(t.string()),
    raw: t.optional(t.any()),
    ...ctx,
  }),
})

export const UpdateBeneficialOwnersCommand = defineCommand({
  name: "trust.business.owners.update",
  version: 1,
  payload: t.object({businessId: t.string(), owners: t.array(t.any()), ...ctx}),
})

export const SetBusinessRepresentationCommand = defineCommand({
  name: "trust.business.representation.set",
  version: 1,
  payload: t.object({
    businessId: t.string(),
    representatives: t.array(t.any()),
    verified: t.optional(t.boolean()),
    ...ctx,
  }),
})

export const DecideBusinessVerificationCommand = defineCommand({
  name: "trust.business.decide",
  version: 1,
  description: "Décider d'une vérification d'entreprise.",
  payload: t.object({
    businessId: t.string(),
    decision: t.string(),
    reason: t.optional(t.string()),
    reasons: t.optional(t.array(t.string())),
    score: t.optional(t.number()),
    documentsReviewed: t.optional(t.array(t.string())),
    ...ctx,
  }),
})

export const GetBusinessVerificationQuery = defineQuery({
  name: "trust.business.get",
  version: 1,
  payload: t.object({businessId: t.string(), ...ctx}),
})

export const ListBusinessVerificationsQuery = defineQuery({
  name: "trust.business.list",
  version: 1,
  payload: t.object({status: t.optional(t.string()), country: t.optional(t.string()), ...ctx}),
})

export const BusinessEvidenceQuery = defineQuery({
  name: "trust.business.evidence",
  version: 1,
  payload: t.object({businessId: t.string(), ...ctx}),
})

// --- AML -------------------------------------------------------------------

export const ScreenSubjectCommand = defineCommand({
  name: "trust.aml.screen",
  version: 1,
  description: "Lancer un screening sanctions, PEP et listes de surveillance.",
  payload: t.object({
    subject: t.any(),
    lists: t.optional(t.array(t.string())),
    verificationId: t.optional(t.string()),
    provider: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const ReviewScreeningCommand = defineCommand({
  name: "trust.aml.review",
  version: 1,
  description: "Résoudre un faux positif ou confirmer une correspondance AML.",
  payload: t.object({
    screeningId: t.string(),
    resolution: t.string(),
    reason: t.string(),
    ...ctx,
  }),
})

export const GetScreeningQuery = defineQuery({
  name: "trust.aml.get",
  version: 1,
  payload: t.object({screeningId: t.string(), ...ctx}),
})

export const ListScreeningsQuery = defineQuery({
  name: "trust.aml.list",
  version: 1,
  payload: t.object({status: t.optional(t.string()), subjectId: t.optional(t.string()), ...ctx}),
})

export const ScreeningEvidenceQuery = defineQuery({
  name: "trust.aml.evidence",
  version: 1,
  payload: t.object({screeningId: t.string(), ...ctx}),
})

// --- Identity proofing -----------------------------------------------------

export const VerifyIdentityProofingCommand = defineCommand({
  name: "trust.identity-proofing.verify",
  version: 1,
  description: "Vérifier documents, biométrie et liveness et calculer le niveau de garantie.",
  payload: t.object({
    subjectId: t.string(),
    verificationId: t.optional(t.string()),
    requestedLevel: t.optional(t.string()),
    documents: t.array(t.any()),
    biometric: t.optional(t.any()),
    liveness: t.optional(t.any()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const GetIdentityProofingQuery = defineQuery({
  name: "trust.identity-proofing.get",
  version: 1,
  payload: t.object({proofingId: t.string(), ...ctx}),
})

export const ListIdentityProofingsQuery = defineQuery({
  name: "trust.identity-proofing.list",
  version: 1,
  payload: t.object({subjectId: t.optional(t.string()), status: t.optional(t.string()), ...ctx}),
})

// --- Verifiable credentials ------------------------------------------------

export const IssueCredentialCommand = defineCommand({
  name: "trust.credential.issue",
  version: 1,
  description: "Émettre et signer une verifiable credential.",
  payload: t.object({
    subjectId: t.string(),
    claims: t.any(),
    schema: t.string(),
    format: t.optional(t.string()),
    issuer: t.optional(t.string()),
    type: t.optional(t.array(t.string())),
    expiresAt: t.optional(t.string()),
    expiresInSeconds: t.optional(t.number()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const PresentCredentialCommand = defineCommand({
  name: "trust.credential.present",
  version: 1,
  description: "Créer une présentation sélective d'une credential.",
  payload: t.object({
    credentialId: t.string(),
    verifier: t.string(),
    disclosedClaims: t.optional(t.array(t.string())),
    challenge: t.optional(t.string()),
    holder: t.optional(t.string()),
    ...ctx,
  }),
})

export const VerifyCredentialCommand = defineCommand({
  name: "trust.credential.verify",
  version: 1,
  payload: t.object({credentialId: t.string(), ...ctx}),
})

export const VerifyPresentationCommand = defineCommand({
  name: "trust.credential.presentation.verify",
  version: 1,
  payload: t.object({
    presentationId: t.optional(t.string()),
    token: t.optional(t.string()),
    verifier: t.optional(t.string()),
    ...ctx,
  }),
})

export const RevokeCredentialCommand = defineCommand({
  name: "trust.credential.revoke",
  version: 1,
  description: "Révoquer une credential avec preuve auditable.",
  payload: t.object({credentialId: t.string(), reason: t.string(), ...ctx}),
})

export const GetCredentialQuery = defineQuery({
  name: "trust.credential.get",
  version: 1,
  payload: t.object({credentialId: t.string(), ...ctx}),
})

export const ListCredentialsQuery = defineQuery({
  name: "trust.credential.list",
  version: 1,
  payload: t.object({
    subjectId: t.optional(t.string()),
    schema: t.optional(t.string()),
    format: t.optional(t.string()),
    status: t.optional(t.string()),
    ...ctx,
  }),
})

export const GetPresentationQuery = defineQuery({
  name: "trust.presentation.get",
  version: 1,
  payload: t.object({presentationId: t.string(), ...ctx}),
})

export const ListPresentationsQuery = defineQuery({
  name: "trust.presentation.list",
  version: 1,
  payload: t.object({credentialId: t.optional(t.string()), verifier: t.optional(t.string()), ...ctx}),
})

export const ListRevocationsQuery = defineQuery({
  name: "trust.revocation.list",
  version: 1,
  payload: t.object({targetId: t.optional(t.string()), credentialId: t.optional(t.string()), ...ctx}),
})

// --- E-signature -----------------------------------------------------------

export const RequestSignatureCommand = defineCommand({
  name: "trust.signature.request",
  version: 1,
  description: "Créer une demande de signature électronique ordonnée ou libre.",
  payload: t.object({
    document: t.any(),
    signers: t.array(t.any()),
    ordered: t.optional(t.boolean()),
    level: t.optional(t.string()),
    deadlineAt: t.optional(t.string()),
    deadlineSeconds: t.optional(t.number()),
    notifications: t.optional(t.array(t.string())),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const SignSignatureCommand = defineCommand({
  name: "trust.signature.sign",
  version: 1,
  description: "Signer un document dans l'ordre déclaré.",
  payload: t.object({
    requestId: t.string(),
    signerId: t.optional(t.string()),
    signerEmail: t.optional(t.string()),
    signerName: t.optional(t.string()),
    certificate: t.optional(t.any()),
    method: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const CompleteSignatureCommand = defineCommand({
  name: "trust.signature.complete",
  version: 1,
  payload: t.object({requestId: t.string(), ...ctx}),
})

export const DeclineSignatureCommand = defineCommand({
  name: "trust.signature.decline",
  version: 1,
  payload: t.object({
    requestId: t.string(),
    signerId: t.optional(t.string()),
    signerEmail: t.optional(t.string()),
    signerName: t.optional(t.string()),
    reason: t.string(),
    ...ctx,
  }),
})

export const CancelSignatureCommand = defineCommand({
  name: "trust.signature.cancel",
  version: 1,
  payload: t.object({requestId: t.string(), reason: t.string(), ...ctx}),
})

export const VerifySignatureRequestCommand = defineCommand({
  name: "trust.signature.verify",
  version: 1,
  payload: t.object({requestId: t.string(), ...ctx}),
})

export const GetSignatureRequestQuery = defineQuery({
  name: "trust.signature.get",
  version: 1,
  payload: t.object({requestId: t.string(), ...ctx}),
})

export const ListSignatureRequestsQuery = defineQuery({
  name: "trust.signature.list",
  version: 1,
  payload: t.object({status: t.optional(t.string()), level: t.optional(t.string()), ...ctx}),
})

export const SignatureDossierQuery = defineQuery({
  name: "trust.signature.dossier",
  version: 1,
  payload: t.object({requestId: t.string(), ...ctx}),
})

export const SignatureEnvelopeQuery = defineQuery({
  name: "trust.signature.envelope",
  version: 1,
  payload: t.object({requestId: t.string(), ...ctx}),
})

// --- Timestamping ----------------------------------------------------------

export const IssueTimestampCommand = defineCommand({
  name: "trust.timestamp.issue",
  version: 1,
  description: "Émettre un jeton d'horodatage RFC 3161 sur un hash SHA-256.",
  payload: t.object({
    hash: t.string(),
    hashAlgorithm: t.optional(t.string()),
    documentRef: t.optional(t.string()),
    authority: t.optional(t.string()),
    policyOid: t.optional(t.string()),
    nonce: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const VerifyTimestampCommand = defineCommand({
  name: "trust.timestamp.verify",
  version: 1,
  payload: t.object({
    tokenId: t.optional(t.string()),
    token: t.optional(t.string()),
    hash: t.optional(t.string()),
    ...ctx,
  }),
})

export const GetTimestampQuery = defineQuery({
  name: "trust.timestamp.get",
  version: 1,
  payload: t.object({timestampId: t.string(), ...ctx}),
})

export const ListTimestampsQuery = defineQuery({
  name: "trust.timestamp.list",
  version: 1,
  payload: t.object({hash: t.optional(t.string()), ...ctx}),
})

export const ProofOfExistenceQuery = defineQuery({
  name: "trust.timestamp.existence",
  version: 1,
  payload: t.object({hash: t.string(), ...ctx}),
})

// --- Proof of personhood ---------------------------------------------------

export const CreatePersonhoodChallengeCommand = defineCommand({
  name: "trust.personhood.challenge.create",
  version: 1,
  payload: t.object({purpose: t.optional(t.string()), difficulty: t.optional(t.number()), ...ctx}),
})

export const IssuePersonhoodProofCommand = defineCommand({
  name: "trust.personhood.issue",
  version: 1,
  description: "Émettre une preuve de personhood unique sans stocker l'identité brute.",
  payload: t.object({
    subjectId: t.optional(t.string()),
    subjectHash: t.optional(t.string()),
    challengeId: t.string(),
    nonce: t.string(),
    verificationId: t.optional(t.string()),
    evidenceHash: t.optional(t.string()),
    expiresInSeconds: t.optional(t.number()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const VerifyPersonhoodProofQuery = defineQuery({
  name: "trust.personhood.verify",
  version: 1,
  payload: t.object({proofId: t.optional(t.string()), subjectHash: t.optional(t.string()), ...ctx}),
})

export const RevokePersonhoodProofCommand = defineCommand({
  name: "trust.personhood.revoke",
  version: 1,
  payload: t.object({proofId: t.string(), reason: t.string(), ...ctx}),
})

export const ListPersonhoodProofsQuery = defineQuery({
  name: "trust.personhood.list",
  version: 1,
  payload: t.object({status: t.optional(t.string()), ...ctx}),
})

// --- Wallet ----------------------------------------------------------------

export const CreateWalletCommand = defineCommand({
  name: "trust.wallet.create",
  version: 1,
  payload: t.object({
    ownerId: t.string(),
    label: t.optional(t.string()),
    keyReferences: t.optional(t.array(t.any())),
    securityPolicy: t.optional(t.any()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const AddWalletCredentialCommand = defineCommand({
  name: "trust.wallet.credential.add",
  version: 1,
  payload: t.object({walletId: t.string(), credentialId: t.string(), format: t.optional(t.string()), ...ctx}),
})

export const PresentFromWalletCommand = defineCommand({
  name: "trust.wallet.present",
  version: 1,
  payload: t.object({
    walletId: t.string(),
    credentialId: t.string(),
    verifier: t.string(),
    disclosedClaims: t.optional(t.array(t.string())),
    challenge: t.optional(t.string()),
    ...ctx,
  }),
})

export const VerifyWalletPresentationCommand = defineCommand({
  name: "trust.wallet.verify",
  version: 1,
  payload: t.object({
    walletId: t.string(),
    presentationId: t.optional(t.string()),
    token: t.optional(t.string()),
    verifier: t.optional(t.string()),
    ...ctx,
  }),
})

export const RevokeWalletCredentialCommand = defineCommand({
  name: "trust.wallet.credential.revoke",
  version: 1,
  payload: t.object({walletId: t.string(), credentialId: t.string(), reason: t.string(), ...ctx}),
})

export const RevokeWalletCommand = defineCommand({
  name: "trust.wallet.revoke",
  version: 1,
  payload: t.object({
    walletId: t.string(),
    reason: t.string(),
    revokeCredentials: t.optional(t.boolean()),
    ...ctx,
  }),
})

export const GetWalletQuery = defineQuery({
  name: "trust.wallet.get",
  version: 1,
  payload: t.object({walletId: t.string(), ...ctx}),
})

export const ListWalletsQuery = defineQuery({
  name: "trust.wallet.list",
  version: 1,
  payload: t.object({ownerId: t.optional(t.string()), status: t.optional(t.string()), ...ctx}),
})
