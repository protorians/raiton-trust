import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import {
  type AssuranceLevel,
  type IdentityProofingResult,
  type LivenessEvidence,
  type TrustOperationContext,
} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustIdentityProofingCompleted} from "../events.ts"

export interface ProofingDocumentInput {
  type: string
  hash?: string
  fileRef?: string
  verified?: boolean
}

export interface VerifyIdentityProofingInput {
  subjectId: string
  verificationId?: string | null
  requestedLevel?: AssuranceLevel
  documents: ProofingDocumentInput[]
  biometric?: {matchScore: number; provider?: string; evidenceHash?: string}
  liveness?: LivenessEvidence
  metadata?: Record<string, unknown>
}

const LEVEL_RANK: Record<AssuranceLevel, number> = {low: 1, substantial: 2, high: 3}

export class IdentityProofingService {
  constructor(private readonly kernel: TrustKernel) {}

  async verify(input: VerifyIdentityProofingInput, ctx: TrustOperationContext = {}): Promise<IdentityProofingResult> {
    this.kernel.assertCapability("identity-proofing")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.subjectId || !String(input.subjectId).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "subjectId"})
    }
    const config = this.kernel.config.identityProofing
    const requestedLevel = input.requestedLevel ?? "substantial"
    if (!["low", "substantial", "high"].includes(requestedLevel)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "requestedLevel", value: requestedLevel})
    }
    if (input.verificationId) await this.kernel.kyc.get(input.verificationId, ctx)

    const documents = Array.isArray(input.documents) ? input.documents : []
    const documentVerified = documents.some(document =>
      Boolean(document?.type) && Boolean(document.hash || document.fileRef || document.verified === true),
    )
    const livenessPerformed = Boolean(input.liveness?.performed)
    const livenessScore = input.liveness?.score
    if (livenessScore !== undefined && (!Number.isFinite(livenessScore) || livenessScore < 0 || livenessScore > 1)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "liveness.score", value: livenessScore})
    }
    const biometricScore = input.biometric?.matchScore
    if (biometricScore !== undefined && (!Number.isFinite(biometricScore) || biometricScore < 0 || biometricScore > 1)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "biometric.matchScore", value: biometricScore})
    }
    const livenessOk = livenessPerformed && (livenessScore === undefined || livenessScore >= config.livenessThreshold)
    const biometricOk = biometricScore !== undefined && biometricScore >= config.biometricThreshold

    const missing: string[] = []
    if (config.requireDocument && !documentVerified) missing.push("document-evidence-missing")
    if (config.requireLiveness && requestedLevel !== "low" && !livenessPerformed) missing.push("liveness-evidence-missing")
    if (requestedLevel === "high" && biometricScore === undefined) missing.push("biometric-evidence-missing")
    if (missing.length) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE, {
        reasons: missing,
        hint: "Fournissez les documents, la liveness et la biométrie requis avant de demander un niveau de garantie.",
      })
    }

    let achievedLevel: AssuranceLevel = "low"
    if (documentVerified && livenessOk) achievedLevel = "substantial"
    if (documentVerified && livenessOk && biometricOk) achievedLevel = "high"
    if (documentVerified && livenessOk && requestedLevel !== "high" && biometricOk) achievedLevel = "substantial"
    if (LEVEL_RANK[achievedLevel] < LEVEL_RANK[requestedLevel]) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_PROOFING_ASSURANCE_UNMET, {
        requestedLevel,
        achievedLevel,
        livenessScore: livenessScore ?? null,
        livenessThreshold: config.livenessThreshold,
        biometricScore: biometricScore ?? null,
        biometricThreshold: config.biometricThreshold,
      })
    }

    const checks = [
      {name: "document", passed: documentVerified},
      {name: "liveness", passed: requestedLevel === "low" ? true : livenessOk},
      {name: "biometric", passed: requestedLevel === "high" ? biometricOk : true},
    ]
    if (checks.some(check => !check.passed)) {
      const reasons = checks.filter(check => !check.passed).map(check => `${check.name}-check-failed`)
      throw new TrustError(TRUST_ERRORS.IDENTITY_PROOFING_ASSURANCE_UNMET, {
        requestedLevel,
        achievedLevel,
        reasons,
      })
    }

    const record = await this.kernel.adapter.identityProofings.create({
      subjectId: String(input.subjectId),
      verificationId: input.verificationId ?? null,
      requestedLevel,
      achievedLevel,
      status: "passed",
      evidence: {
        documentCount: documents.length,
        documentVerified,
        biometric: biometricOk,
        ...(biometricScore !== undefined ? {biometricScore} : {}),
        liveness: livenessOk,
        ...(livenessScore !== undefined ? {livenessScore} : {}),
      },
      checks,
      reasons: [],
      actorId: ctx.actorId ?? null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("identity_proofing", record.id, "identity-proofing.verify", "passed", ctx, {
      requestedLevel,
      achievedLevel,
      documentCount: documents.length,
      liveness: livenessOk,
      biometric: biometricOk,
    })
    await this.kernel.publish(TrustIdentityProofingCompleted, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      proofingId: record.id,
      subjectId: record.subjectId,
      requestedLevel,
      achievedLevel,
      status: record.status,
    }, ctx)
    return record
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<IdentityProofingResult> {
    this.kernel.assertCapability("identity-proofing")
    return this.kernel.scopedFind(
      this.kernel.adapter.identityProofings,
      id,
      ctx,
      TRUST_ERRORS.IDENTITY_PROOFING_NOT_FOUND,
    )
  }

  async list(
    filter: {subjectId?: string; status?: IdentityProofingResult["status"]} = {},
    ctx: TrustOperationContext = {},
  ): Promise<IdentityProofingResult[]> {
    this.kernel.assertCapability("identity-proofing")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<IdentityProofingResult> = {tenantId}
    if (filter.subjectId) where.subjectId = filter.subjectId
    if (filter.status) where.status = filter.status
    return this.kernel.adapter.identityProofings.findMany(where, {orderBy: "createdAt", order: "desc"})
  }
}
