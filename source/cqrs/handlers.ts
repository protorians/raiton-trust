import {CommandHandler, QueryHandler} from "raiton/cqrs"
import {Hookable} from "raiton/framework"
import {TrustRuntime, type TrustKernel} from "../kernel.ts"
import {CAPABILITY_DEFINITIONS, type TrustOperationContext} from "../types.ts"
import * as C from "./contracts.ts"

function kernel(): TrustKernel {
  return TrustRuntime.require()
}

function ctxOf(payload: Record<string, any>): TrustOperationContext {
  return {
    actorId: payload.actorId ?? null,
    tenantId: payload.tenantId ?? null,
    correlationId: payload.correlationId ?? payload.requestId ?? null,
    requestId: payload.requestId ?? null,
  }
}

// --- Foundation ------------------------------------------------------------

@Hookable()
@QueryHandler(C.TrustHealthQuery)
export class TrustHealthHandler {
  async handle(message: any) {
    return kernel().health()
  }
}

@Hookable()
@QueryHandler(C.TrustCapabilitiesQuery)
export class TrustCapabilitiesHandler {
  async handle() {
    const active = new Set(kernel().config.capabilities)
    return CAPABILITY_DEFINITIONS.map(definition => ({
      ...definition,
      enabled: active.has(definition.id),
    }))
  }
}

// --- KYC -------------------------------------------------------------------

@Hookable()
@CommandHandler(C.CreateIdentityVerificationCommand)
export class CreateIdentityVerificationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyc.createRequest({
      subjectId: p.subjectId,
      subject: p.subject,
      assuranceLevel: p.assuranceLevel,
      documents: p.documents,
      liveness: p.liveness,
      consent: p.consent,
      expectedDocuments: p.expectedDocuments,
      provider: p.provider,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.SubmitIdentityDocumentsCommand)
export class SubmitIdentityDocumentsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyc.submitDocuments(p.id, {
      documents: p.documents,
      liveness: p.liveness,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.DecideIdentityVerificationCommand)
export class DecideIdentityVerificationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyc.decide(p.id, {
      decision: p.decision,
      reason: p.reason,
      reasons: p.reasons,
      score: p.score,
      documentsReviewed: p.documentsReviewed,
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetIdentityVerificationQuery)
export class GetIdentityVerificationHandler {
  async handle(message: any) {
    return kernel().kyc.get(message.payload.id, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListIdentityVerificationsQuery)
export class ListIdentityVerificationsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyc.list({
      ...(p.subjectId ? {subjectId: p.subjectId} : {}),
      ...(p.status ? {status: p.status} : {}),
      ...(p.assuranceLevel ? {assuranceLevel: p.assuranceLevel} : {}),
    } as any, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.IdentityEvidenceQuery)
export class IdentityEvidenceHandler {
  async handle(message: any) {
    return kernel().kyc.evidence(message.payload.id, ctxOf(message.payload))
  }
}

// --- KYB -------------------------------------------------------------------

@Hookable()
@CommandHandler(C.CreateBusinessVerificationCommand)
export class CreateBusinessVerificationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyb.createRequest({
      companyName: p.companyName,
      registrationNumber: p.registrationNumber,
      country: p.country,
      assuranceLevel: p.assuranceLevel,
      linkedVerificationId: p.linkedVerificationId ?? null,
      beneficialOwners: p.beneficialOwners,
      representatives: p.representatives,
      representationVerified: p.representationVerified,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.VerifyBusinessRegistryCommand)
export class VerifyBusinessRegistryHandler {
  async handle(message: any) {
    const p = message.payload
    const {businessId, actorId: _a, tenantId: _t, correlationId: _c, requestId: _r, ...input} = p
    return kernel().kyb.verifyRegistry(businessId, input as any, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.UpdateBeneficialOwnersCommand)
export class UpdateBeneficialOwnersHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyb.setBeneficialOwners(p.businessId, p.owners, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.SetBusinessRepresentationCommand)
export class SetBusinessRepresentationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyb.setRepresentation(p.businessId, {
      representatives: p.representatives,
      verified: p.verified,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.DecideBusinessVerificationCommand)
export class DecideBusinessVerificationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyb.decide(p.businessId, {
      decision: p.decision,
      reason: p.reason,
      reasons: p.reasons,
      score: p.score,
      documentsReviewed: p.documentsReviewed,
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetBusinessVerificationQuery)
export class GetBusinessVerificationHandler {
  async handle(message: any) {
    return kernel().kyb.get(message.payload.businessId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListBusinessVerificationsQuery)
export class ListBusinessVerificationsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().kyb.list({
      ...(p.status ? {status: p.status} : {}),
      ...(p.country ? {country: p.country} : {}),
    } as any, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.BusinessEvidenceQuery)
export class BusinessEvidenceHandler {
  async handle(message: any) {
    return kernel().kyb.evidence(message.payload.businessId, ctxOf(message.payload))
  }
}

// --- AML -------------------------------------------------------------------

@Hookable()
@CommandHandler(C.ScreenSubjectCommand)
export class ScreenSubjectHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().aml.screen({
      subject: p.subject,
      lists: p.lists,
      verificationId: p.verificationId,
      provider: p.provider,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.ReviewScreeningCommand)
export class ReviewScreeningHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().aml.review(p.screeningId, {resolution: p.resolution, reason: p.reason}, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetScreeningQuery)
export class GetScreeningHandler {
  async handle(message: any) {
    return kernel().aml.get(message.payload.screeningId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListScreeningsQuery)
export class ListScreeningsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().aml.list({
      ...(p.status ? {status: p.status} : {}),
      ...(p.subjectId ? {subjectId: p.subjectId} : {}),
    } as any, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.ScreeningEvidenceQuery)
export class ScreeningEvidenceHandler {
  async handle(message: any) {
    return kernel().aml.evidence(message.payload.screeningId, ctxOf(message.payload))
  }
}

// --- Identity proofing -----------------------------------------------------

@Hookable()
@CommandHandler(C.VerifyIdentityProofingCommand)
export class VerifyIdentityProofingHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().identityProofing.verify({
      subjectId: p.subjectId,
      verificationId: p.verificationId,
      requestedLevel: p.requestedLevel,
      documents: p.documents,
      biometric: p.biometric,
      liveness: p.liveness,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetIdentityProofingQuery)
export class GetIdentityProofingHandler {
  async handle(message: any) {
    return kernel().identityProofing.get(message.payload.proofingId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListIdentityProofingsQuery)
export class ListIdentityProofingsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().identityProofing.list({
      ...(p.subjectId ? {subjectId: p.subjectId} : {}),
      ...(p.status ? {status: p.status} : {}),
    } as any, ctxOf(p))
  }
}

// --- Verifiable credentials ------------------------------------------------

@Hookable()
@CommandHandler(C.IssueCredentialCommand)
export class IssueCredentialHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.issue({
      subjectId: p.subjectId,
      claims: p.claims,
      schema: p.schema,
      format: p.format,
      issuer: p.issuer,
      type: p.type,
      expiresAt: p.expiresAt,
      expiresInSeconds: p.expiresInSeconds,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.PresentCredentialCommand)
export class PresentCredentialHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.present({
      credentialId: p.credentialId,
      verifier: p.verifier,
      disclosedClaims: p.disclosedClaims,
      challenge: p.challenge,
      holder: p.holder,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.VerifyCredentialCommand)
export class VerifyCredentialHandler {
  async handle(message: any) {
    return kernel().verifiableCredentials.verifyCredential(message.payload.credentialId, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.VerifyPresentationCommand)
export class VerifyPresentationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.verifyPresentation({
      ...(p.presentationId ? {presentationId: p.presentationId} : {}),
      ...(p.token ? {token: p.token} : {}),
      ...(p.verifier ? {verifier: p.verifier} : {}),
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.RevokeCredentialCommand)
export class RevokeCredentialHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.revoke(p.credentialId, {reason: p.reason}, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetCredentialQuery)
export class GetCredentialHandler {
  async handle(message: any) {
    return kernel().verifiableCredentials.get(message.payload.credentialId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListCredentialsQuery)
export class ListCredentialsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.list({
      ...(p.subjectId ? {subjectId: p.subjectId} : {}),
      ...(p.schema ? {schema: p.schema} : {}),
      ...(p.format ? {format: p.format} : {}),
      ...(p.status ? {status: p.status} : {}),
    } as any, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetPresentationQuery)
export class GetPresentationHandler {
  async handle(message: any) {
    return kernel().verifiableCredentials.getPresentation(message.payload.presentationId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListPresentationsQuery)
export class ListPresentationsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.listPresentations({
      ...(p.credentialId ? {credentialId: p.credentialId} : {}),
      ...(p.verifier ? {verifier: p.verifier} : {}),
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.ListRevocationsQuery)
export class ListRevocationsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().verifiableCredentials.listRevocations({
      ...(p.targetId ? {targetId: p.targetId} : {}),
      ...(p.credentialId ? {credentialId: p.credentialId} : {}),
    }, ctxOf(p))
  }
}

// --- E-signature -----------------------------------------------------------

@Hookable()
@CommandHandler(C.RequestSignatureCommand)
export class RequestSignatureHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().eSignature.createRequest({
      document: p.document,
      signers: p.signers,
      ordered: p.ordered,
      level: p.level,
      deadlineAt: p.deadlineAt,
      deadlineSeconds: p.deadlineSeconds,
      notifications: p.notifications,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.SignSignatureCommand)
export class SignSignatureHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().eSignature.sign(p.requestId, {
      signerId: p.signerId,
      signerEmail: p.signerEmail,
      signerName: p.signerName,
      certificate: p.certificate,
      method: p.method,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.CompleteSignatureCommand)
export class CompleteSignatureHandler {
  async handle(message: any) {
    return kernel().eSignature.complete(message.payload.requestId, ctxOf(message.payload))
  }
}

@Hookable()
@CommandHandler(C.DeclineSignatureCommand)
export class DeclineSignatureHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().eSignature.decline(p.requestId, {
      signerId: p.signerId,
      signerEmail: p.signerEmail,
      signerName: p.signerName,
      reason: p.reason,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.CancelSignatureCommand)
export class CancelSignatureHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().eSignature.cancel(p.requestId, {reason: p.reason}, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.VerifySignatureRequestCommand)
export class VerifySignatureRequestHandler {
  async handle(message: any) {
    return kernel().eSignature.verifyRequest(message.payload.requestId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.GetSignatureRequestQuery)
export class GetSignatureRequestHandler {
  async handle(message: any) {
    return kernel().eSignature.getRequest(message.payload.requestId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListSignatureRequestsQuery)
export class ListSignatureRequestsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().eSignature.listRequests({
      ...(p.status ? {status: p.status} : {}),
      ...(p.level ? {level: p.level} : {}),
    } as any, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.SignatureDossierQuery)
export class SignatureDossierHandler {
  async handle(message: any) {
    return kernel().eSignature.dossier(message.payload.requestId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.SignatureEnvelopeQuery)
export class SignatureEnvelopeHandler {
  async handle(message: any) {
    return kernel().eSignature.getEnvelope(message.payload.requestId, ctxOf(message.payload))
  }
}

// --- Timestamping ----------------------------------------------------------

@Hookable()
@CommandHandler(C.IssueTimestampCommand)
export class IssueTimestampHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().timestamping.issue({
      hash: p.hash,
      hashAlgorithm: p.hashAlgorithm,
      documentRef: p.documentRef,
      authority: p.authority,
      policyOid: p.policyOid,
      nonce: p.nonce,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.VerifyTimestampCommand)
export class VerifyTimestampHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().timestamping.verify({
      ...(p.tokenId ? {tokenId: p.tokenId} : {}),
      ...(p.token ? {token: p.token} : {}),
      ...(p.hash ? {hash: p.hash} : {}),
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetTimestampQuery)
export class GetTimestampHandler {
  async handle(message: any) {
    return kernel().timestamping.get(message.payload.timestampId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListTimestampsQuery)
export class ListTimestampsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().timestamping.list(p.hash ? {hash: p.hash} : {}, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.ProofOfExistenceQuery)
export class ProofOfExistenceHandler {
  async handle(message: any) {
    return kernel().timestamping.proofOfExistence(message.payload.hash, ctxOf(message.payload))
  }
}

// --- Proof of personhood ---------------------------------------------------

@Hookable()
@CommandHandler(C.CreatePersonhoodChallengeCommand)
export class CreatePersonhoodChallengeHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().personhood.createChallenge({
      purpose: p.purpose,
      difficulty: p.difficulty,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.IssuePersonhoodProofCommand)
export class IssuePersonhoodProofHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().personhood.issueProof({
      subjectId: p.subjectId,
      subjectHash: p.subjectHash,
      challengeId: p.challengeId,
      nonce: p.nonce,
      verificationId: p.verificationId,
      evidenceHash: p.evidenceHash,
      expiresInSeconds: p.expiresInSeconds,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.VerifyPersonhoodProofQuery)
export class VerifyPersonhoodProofHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().personhood.verifyProof({
      ...(p.proofId ? {proofId: p.proofId} : {}),
      ...(p.subjectHash ? {subjectHash: p.subjectHash} : {}),
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.RevokePersonhoodProofCommand)
export class RevokePersonhoodProofHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().personhood.revokeProof(p.proofId, p.reason, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.ListPersonhoodProofsQuery)
export class ListPersonhoodProofsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().personhood.listProofs(p.status ? {status: p.status as any} : {}, ctxOf(p))
  }
}

// --- Wallet ----------------------------------------------------------------

@Hookable()
@CommandHandler(C.CreateWalletCommand)
export class CreateWalletHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.create({
      ownerId: p.ownerId,
      label: p.label,
      keyReferences: p.keyReferences,
      securityPolicy: p.securityPolicy,
      metadata: p.metadata,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.AddWalletCredentialCommand)
export class AddWalletCredentialHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.addCredential(p.walletId, {
      credentialId: p.credentialId,
      format: p.format,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.PresentFromWalletCommand)
export class PresentFromWalletHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.present(p.walletId, {
      credentialId: p.credentialId,
      verifier: p.verifier,
      disclosedClaims: p.disclosedClaims,
      challenge: p.challenge,
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.VerifyWalletPresentationCommand)
export class VerifyWalletPresentationHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.verifyPresentation(p.walletId, {
      ...(p.presentationId ? {presentationId: p.presentationId} : {}),
      ...(p.token ? {token: p.token} : {}),
      ...(p.verifier ? {verifier: p.verifier} : {}),
    }, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.RevokeWalletCredentialCommand)
export class RevokeWalletCredentialHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.revokeCredential(p.walletId, p.credentialId, p.reason, ctxOf(p))
  }
}

@Hookable()
@CommandHandler(C.RevokeWalletCommand)
export class RevokeWalletHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.revoke(p.walletId, {
      reason: p.reason,
      revokeCredentials: p.revokeCredentials,
    }, ctxOf(p))
  }
}

@Hookable()
@QueryHandler(C.GetWalletQuery)
export class GetWalletHandler {
  async handle(message: any) {
    return kernel().wallet.get(message.payload.walletId, ctxOf(message.payload))
  }
}

@Hookable()
@QueryHandler(C.ListWalletsQuery)
export class ListWalletsHandler {
  async handle(message: any) {
    const p = message.payload
    return kernel().wallet.list({
      ...(p.ownerId ? {ownerId: p.ownerId} : {}),
      ...(p.status ? {status: p.status} : {}),
    } as any, ctxOf(p))
  }
}
