import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import {
  type AssuranceLevel,
  type ConsentRecord,
  type IdentityDocument,
  type IdentityDocumentInput,
  type IdentitySubject,
  type IdentityVerification,
  type LivenessEvidence,
  type TrustAudit,
  type TrustOperationContext,
  type VerificationDecision,
  type VerificationOutcome,
} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustVerificationCreated, TrustVerificationDecided} from "../events.ts"
import {canonicalize, maskNumber, sha256Hex} from "./shared.ts"

export interface CreateIdentityVerificationInput {
  subjectId: string
  subject: IdentitySubject
  assuranceLevel?: AssuranceLevel
  documents?: IdentityDocumentInput[]
  liveness?: LivenessEvidence
  consent?: Partial<ConsentRecord>
  expectedDocuments?: string[]
  provider?: string
  metadata?: Record<string, unknown>
}

export interface SubmitIdentityDocumentsInput {
  documents?: IdentityDocumentInput[]
  liveness?: LivenessEvidence
  metadata?: Record<string, unknown>
}

export interface DecideIdentityVerificationInput {
  decision: VerificationOutcome | "approve" | "reject"
  reason?: string
  reasons?: string[]
  score?: number
  documentsReviewed?: string[]
}

export interface IdentityVerificationFilter {
  subjectId?: string
  status?: IdentityVerification["status"]
  assuranceLevel?: AssuranceLevel
}

export interface IdentityEvidenceDossier {
  verificationId: string
  subjectId: string
  assuranceLevel: AssuranceLevel
  status: IdentityVerification["status"]
  decision: VerificationDecision | null
  consent: ConsentRecord
  documents: Array<{
    id: string
    type: string
    numberMasked: string
    hash: string
    status: string
    encrypted: boolean
    signature?: string
  }>
  liveness: {performed: boolean; score?: number; method?: string; evidenceHash?: string} | null
  audits: TrustAudit[]
  generatedAt: string
}

function isDocumentType(value: string): boolean {
  return typeof value === "string" && value.trim().length > 0
}

export class KycService {
  constructor(private readonly kernel: TrustKernel) {}

  private async protectDocument(doc: IdentityDocumentInput, ctx: TrustOperationContext): Promise<IdentityDocument> {
    if (!doc || !isDocumentType(String(doc.type ?? ""))) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_INVALID, {field: "documents.type"})
    }
    const hash = sha256Hex(canonicalize({
      type: doc.type,
      number: doc.number ?? null,
      country: doc.country ?? null,
      issuedAt: doc.issuedAt ?? null,
      expiresAt: doc.expiresAt ?? null,
      fileRef: doc.fileRef ?? null,
      content: doc.content ?? null,
    }))
    let encrypted = false
    let encryptedPayload: unknown
    if (this.kernel.hooks.vault?.encrypt) {
      encrypted = true
      encryptedPayload = await this.kernel.hooks.vault.encrypt(
        {number: doc.number, fileRef: doc.fileRef, content: doc.content, metadata: doc.metadata},
        {tenantId: this.kernel.tenantOf(ctx), purpose: "identity-document"},
      )
    }
    const signature = await this.kernel.sign({documentHash: hash, type: doc.type}, "identity-document", ctx)
    return {
      id: randomUUID(),
      type: String(doc.type),
      label: doc.label ?? null,
      numberMasked: maskNumber(doc.number),
      country: doc.country ?? null,
      issuedAt: doc.issuedAt ?? null,
      expiresAt: doc.expiresAt ?? null,
      fileRef: doc.fileRef ?? null,
      hash,
      status: "submitted",
      encrypted,
      ...(encrypted ? {encryptedPayload} : {}),
      signature: signature.signature,
      metadata: doc.metadata,
    }
  }

  private normalizeLiveness(input: LivenessEvidence, ctx: TrustOperationContext): LivenessEvidence {
    const performed = Boolean(input?.performed)
    const score = input?.score === undefined ? undefined : Number(input.score)
    if (score !== undefined && (!Number.isFinite(score) || score < 0 || score > 1)) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_INVALID, {field: "liveness.score", value: input.score})
    }
    return {
      performed,
      ...(score !== undefined ? {score} : {}),
      method: input?.method ?? "passive",
      at: input?.at ?? this.kernel.iso(),
      evidenceHash: input?.evidenceHash ?? sha256Hex(`${ctx.tenantId ?? "global"}:${score ?? "none"}:${this.kernel.iso()}`),
    }
  }

  async createRequest(input: CreateIdentityVerificationInput, ctx: TrustOperationContext = {}): Promise<IdentityVerification> {
    this.kernel.assertCapability("kyc")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.subjectId || !String(input.subjectId).trim()) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_INVALID, {field: "subjectId"})
    }
    if (!input.subject || !String(input.subject.fullName ?? "").trim()) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_INVALID, {field: "subject.fullName"})
    }
    const assuranceLevel = input.assuranceLevel ?? "substantial"
    if (!["low", "substantial", "high"].includes(assuranceLevel)) {
      throw new TrustError(TRUST_ERRORS.IDENTITY_INVALID, {field: "assuranceLevel", value: assuranceLevel})
    }
    const config = this.kernel.config.kyc
    if (config.requireConsent && !input.consent?.granted) {
      throw new TrustError(TRUST_ERRORS.CONSENT_REQUIRED, {
        subjectId: input.subjectId,
        hint: "Recueillez un consentement explicite avant de créer la demande KYC.",
      })
    }
    const consent: ConsentRecord = {
      granted: Boolean(input.consent?.granted),
      grantedAt: input.consent?.granted ? this.kernel.iso() : undefined,
      version: input.consent?.version ?? "1.0",
      scope: input.consent?.scope,
      withdrawnAt: input.consent?.withdrawnAt ?? null,
    }
    const documents: IdentityDocument[] = []
    for (const doc of input.documents ?? []) documents.push(await this.protectDocument(doc, ctx))
    const liveness = input.liveness ? this.normalizeLiveness(input.liveness, ctx) : null
    const status = documents.length > 0 ? "documents-submitted" : "pending"
    const record = await this.kernel.adapter.identityVerifications.create({
      subjectId: String(input.subjectId),
      subject: {...input.subject},
      assuranceLevel,
      expectedDocuments: input.expectedDocuments ?? ["passport", "national-id"],
      documents,
      liveness,
      consent,
      status,
      decision: null,
      provider: input.provider ?? null,
      score: null,
      riskLevel: null,
      verifiedAt: null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("identity_verification", record.id, "kyc.create", "created", ctx, {
      assuranceLevel,
      documentCount: documents.length,
      hasLiveness: Boolean(liveness?.performed),
      status,
    })
    await this.kernel.publish(TrustVerificationCreated, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      verificationId: record.id,
      subjectId: record.subjectId,
      assuranceLevel,
      status,
    }, ctx)
    return record
  }

  async submitDocuments(id: string, input: SubmitIdentityDocumentsInput, ctx: TrustOperationContext = {}): Promise<IdentityVerification> {
    this.kernel.assertCapability("kyc")
    const current = await this.get(id, ctx)
    if (current.status === "approved" || current.status === "rejected") {
      throw new TrustError(TRUST_ERRORS.IDENTITY_ALREADY_DECIDED, {verificationId: id})
    }
    const documents = [...current.documents]
    for (const doc of input.documents ?? []) documents.push(await this.protectDocument(doc, ctx))
    const liveness = input.liveness ? this.normalizeLiveness(input.liveness, ctx) : current.liveness ?? null
    const updated = await this.kernel.adapter.identityVerifications.update(current.id, {
      documents,
      liveness,
      status: "documents-submitted",
      metadata: input.metadata ? {...(current.metadata ?? {}), ...input.metadata} : current.metadata,
    })
    await this.kernel.recordAudit("identity_verification", current.id, "kyc.documents.submitted", "submitted", ctx, {
      documentCount: documents.length,
      hasLiveness: Boolean(liveness?.performed),
    })
    return updated!
  }

  async decide(id: string, input: DecideIdentityVerificationInput, ctx: TrustOperationContext = {}): Promise<IdentityVerification> {
    this.kernel.assertCapability("kyc")
    const current = await this.get(id, ctx)
    if (current.status === "approved" || current.status === "rejected" || current.decision?.outcome === "approved" || current.decision?.outcome === "rejected") {
      throw new TrustError(TRUST_ERRORS.IDENTITY_ALREADY_DECIDED, {verificationId: id})
    }
    const requested = input?.decision
    if (!["approve", "reject", "review"].includes(String(requested))) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "decision", allowed: ["approve", "reject", "review"]})
    }
    if (input.score !== undefined && (!Number.isFinite(input.score) || input.score < 0 || input.score > 100)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "score", value: input.score})
    }
    const config = this.kernel.config.kyc
    const reasons = [...(input.reasons ?? [])]
    if (input.reason) reasons.unshift(input.reason)
    let outcome: VerificationOutcome = requested === "approve" ? "approved" : requested === "reject" ? "rejected" : "review"

    if (outcome === "approved") {
      if (config.requireConsent && !current.consent.granted) {
        throw new TrustError(TRUST_ERRORS.CONSENT_REQUIRED, {verificationId: id})
      }
      if (config.requireDocuments && current.documents.length === 0) {
        throw new TrustError(TRUST_ERRORS.DOCUMENT_MISSING, {verificationId: id})
      }
      if (config.requireLiveness && !current.liveness?.performed) {
        throw new TrustError(TRUST_ERRORS.LIVENESS_REQUIRED, {verificationId: id})
      }
      if (input.score !== undefined && input.score < config.approveThreshold) {
        outcome = "review"
        reasons.push(`Score ${input.score} inférieur au seuil d'approbation ${config.approveThreshold}; revue manuelle requise.`)
      }
    }

    const documentsReviewed = input.documentsReviewed?.length
      ? input.documentsReviewed
      : current.documents.map(document => document.id)
    const status = outcome === "approved" ? "approved" : outcome === "rejected" ? "rejected" : "in-review"
    const decision: VerificationDecision = {
      outcome,
      reason: input.reason,
      reasons,
      ...(input.score !== undefined ? {score: input.score} : {}),
      decidedBy: ctx.actorId ?? null,
      decidedAt: this.kernel.iso(),
      documentsReviewed,
      evidenceId: null,
    }
    const riskLevel = input.score === undefined
      ? current.riskLevel ?? null
      : input.score >= config.approveThreshold ? "low" : input.score >= config.approveThreshold - 20 ? "medium" : "high"
    const updated = await this.kernel.adapter.identityVerifications.update(current.id, {
      status,
      decision,
      score: input.score ?? current.score ?? null,
      riskLevel,
      verifiedAt: outcome === "approved" ? this.kernel.iso() : null,
    })
    await this.kernel.recordAudit("identity_verification", current.id, "kyc.decide", outcome, ctx, {
      reason: input.reason ?? null,
      reasons,
      score: input.score ?? null,
      documentsReviewed,
      status,
    })
    await this.kernel.publish(TrustVerificationDecided, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      verificationId: current.id,
      decision: outcome,
      status,
      ...(input.score !== undefined ? {score: input.score} : {}),
    }, ctx)
    if (outcome === "review" && this.kernel.hooks.workflow?.startReview) {
      try {
        await this.kernel.hooks.workflow.startReview({
          resourceType: "identity_verification",
          resourceId: current.id,
          reason: reasons.join("; "),
          tenantId: current.tenantId ?? null,
          actorId: ctx.actorId ?? null,
        })
      } catch {
        // The workflow hook is optional and never corrupts the decision.
      }
    }
    return updated!
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<IdentityVerification> {
    this.kernel.assertCapability("kyc")
    return this.kernel.scopedFind(
      this.kernel.adapter.identityVerifications,
      id,
      ctx,
      TRUST_ERRORS.IDENTITY_NOT_FOUND,
    )
  }

  async list(filter: IdentityVerificationFilter = {}, ctx: TrustOperationContext = {}): Promise<IdentityVerification[]> {
    this.kernel.assertCapability("kyc")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<IdentityVerification> = {tenantId}
    if (filter.subjectId) where.subjectId = filter.subjectId
    if (filter.status) where.status = filter.status
    if (filter.assuranceLevel) where.assuranceLevel = filter.assuranceLevel
    return this.kernel.adapter.identityVerifications.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async evidence(id: string, ctx: TrustOperationContext = {}): Promise<IdentityEvidenceDossier> {
    this.kernel.assertCapability("kyc")
    const verification = await this.get(id, ctx)
    const tenantId = this.kernel.tenantOf(ctx)
    const audits = await this.kernel.adapter.audits.findMany({
      resourceType: "identity_verification",
      resourceId: verification.id,
      tenantId,
    })
    return {
      verificationId: verification.id,
      subjectId: verification.subjectId,
      assuranceLevel: verification.assuranceLevel,
      status: verification.status,
      decision: verification.decision ?? null,
      consent: verification.consent,
      documents: verification.documents.map(document => ({
        id: document.id,
        type: document.type,
        numberMasked: document.numberMasked,
        hash: document.hash,
        status: document.status,
        encrypted: Boolean(document.encrypted),
        ...(document.signature ? {signature: document.signature} : {}),
      })),
      liveness: verification.liveness
        ? {
            performed: verification.liveness.performed,
            ...(verification.liveness.score !== undefined ? {score: verification.liveness.score} : {}),
            method: verification.liveness.method,
            evidenceHash: verification.liveness.evidenceHash,
          }
        : null,
      audits: audits.sort((left, right) => left.at.localeCompare(right.at)),
      generatedAt: this.kernel.iso(),
    }
  }
}
