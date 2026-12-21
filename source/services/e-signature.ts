import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import {
  type EidasLevel,
  type EvidenceDossier,
  type SignatureCertificate,
  type SignatureDocument,
  type SignatureDossier,
  type SignatureEnvelope,
  type SignatureRecord,
  type SignatureRequest,
  type SignatureSigner,
  type SignatureVerificationResult,
  type TrustOperationContext,
} from "../types.ts"
import {TRUST_ERRORS, TrustError, isTrustError} from "../errors.ts"
import {
  TrustSignatureCancelled,
  TrustSignatureCompleted,
  TrustSignatureDeclined,
  TrustSignatureRequested,
  TrustSignatureSigned,
} from "../events.ts"
import {canonicalize, sha256Hex} from "./shared.ts"

export interface SignatureDocumentInput {
  name: string
  hash?: string
  content?: string
  contentRef?: string
  mimeType?: string
  size?: number
}

export interface SignatureSignerInput {
  id?: string
  name: string
  email?: string
  role?: string
  order?: number
}

export interface CreateSignatureRequestInput {
  document: SignatureDocumentInput
  signers: SignatureSignerInput[]
  ordered?: boolean
  level?: EidasLevel
  deadlineAt?: string
  deadlineSeconds?: number
  notifications?: string[]
  metadata?: Record<string, unknown>
}

export interface SignSignatureInput {
  signerId?: string
  signerEmail?: string
  signerName?: string
  certificate?: SignatureCertificate
  method?: string
  metadata?: Record<string, unknown>
}

export interface DeclineSignatureInput {
  signerId?: string
  signerEmail?: string
  signerName?: string
  reason: string
}

export interface CancelSignatureInput {
  reason: string
}

export type SignatureSignResult = SignatureRequest & {
  envelope: SignatureEnvelope
  signature: SignatureRecord
}

export type SignatureCompleteResult = SignatureRequest & {envelope: SignatureEnvelope}

function normalizeHash(value: string): string {
  const raw = String(value ?? "").trim().toLowerCase().replace(/^sha256:/, "")
  if (!/^[0-9a-f]{64}$/.test(raw)) {
    throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
      field: "document.hash",
      hint: "Fournissez un hash SHA-256 de 64 caractères ou le contenu du document.",
    })
  }
  return raw
}

function signaturePayload(input: {
  requestId: string
  documentHash: string
  signerId: string
  signedAt: string
  certificateFingerprint: string | null
  level: EidasLevel
  method: string
}) {
  return {
    requestId: input.requestId,
    documentHash: input.documentHash,
    signerId: input.signerId,
    signedAt: input.signedAt,
    certificateFingerprint: input.certificateFingerprint,
    level: input.level,
    method: input.method,
  }
}

export class ESignatureService {
  constructor(private readonly kernel: TrustKernel) {}

  private defaultCertificate(signer: SignatureSigner, issuedAt: string): SignatureCertificate {
    const validTo = new Date(this.kernel.now() + 365 * 24 * 60 * 60 * 1000).toISOString()
    return {
      serialNumber: sha256Hex(`${signer.id}:${issuedAt}`).slice(0, 16).toUpperCase(),
      subject: signer.name,
      issuer: "Raiton Test CA",
      validFrom: issuedAt,
      validTo,
      status: "valid",
      fingerprint: sha256Hex(`${signer.name}:${signer.email ?? signer.id}`).slice(0, 32),
    }
  }

  private async checkCertificate(
    certificate: SignatureCertificate,
  ): Promise<{certificate: SignatureCertificate; degraded: boolean}> {
    const now = this.kernel.now()
    let status: SignatureCertificate["status"] = certificate.status ?? "valid"
    if (status !== "revoked" && Date.parse(certificate.validTo) <= now) status = "expired"
    if (status === "valid" && Date.parse(certificate.validFrom) > now) status = "expired"
    if (status === "valid") return {certificate: {...certificate, status: "valid"}, degraded: false}
    if (this.kernel.config.eSignature.certificatePolicy === "reject") {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_CERTIFICATE_INVALID, {
        certificate: {serialNumber: certificate.serialNumber, status, subject: certificate.subject},
      })
    }
    return {certificate: {...certificate, status}, degraded: true}
  }

  private findSigner(request: SignatureRequest, input: {signerId?: string; signerEmail?: string; signerName?: string}): SignatureSigner {
    const signer = input.signerId
      ? request.signers.find(candidate => candidate.id === input.signerId)
      : input.signerEmail
        ? request.signers.find(candidate => candidate.email?.toLowerCase() === input.signerEmail!.toLowerCase())
        : input.signerName
          ? request.signers.find(candidate => candidate.name === input.signerName)
          : undefined
    if (!signer) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_SIGNER_NOT_FOUND, {
        requestId: request.id,
        signerId: input.signerId ?? null,
        signerEmail: input.signerEmail ?? null,
      })
    }
    return signer
  }

  private async buildEvidence(
    request: SignatureRequest,
    envelopeId: string,
    signatures: SignatureRecord[],
    certificates: Array<{signerId: string; serialNumber: string; status: string; validTo: string}>,
    timestamps: string[],
    complete: boolean,
    missing: string[],
    seal: string | null,
  ): Promise<EvidenceDossier> {
    const audits = await this.kernel.adapter.audits.findMany({
      resourceType: "signature_request",
      resourceId: request.id,
      tenantId: request.tenantId ?? null,
    })
    return {
      id: envelopeId,
      generatedAt: this.kernel.iso(),
      requestId: request.id,
      document: request.document,
      signers: request.signers.map(signer => ({
        id: signer.id,
        name: signer.name,
        ...(signer.email ? {email: signer.email} : {}),
        order: signer.order,
        status: signer.status,
        signedAt: signer.signedAt ?? null,
      })),
      signatures,
      certificates,
      timestamps,
      auditTrail: audits
        .sort((left, right) => left.at.localeCompare(right.at))
        .map(audit => `${audit.at}:${audit.action}:${audit.decision}`),
      seal,
      complete,
      missing,
    }
  }

  async createRequest(input: CreateSignatureRequestInput, ctx: TrustOperationContext = {}): Promise<SignatureRequest> {
    this.kernel.assertCapability("e-signature")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.document?.name || !String(input.document.name).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "document.name"})
    }
    let hash: string
    let encrypted = false
    let encryptedContent: unknown
    if (input.document.content !== undefined) {
      hash = normalizeHash(sha256Hex(input.document.content))
      if (this.kernel.hooks.vault?.encrypt) {
        encrypted = true
        encryptedContent = await this.kernel.hooks.vault.encrypt(input.document.content, {
          tenantId,
          purpose: "signature-document",
        })
      }
    } else if (input.document.hash) {
      hash = normalizeHash(input.document.hash)
    } else {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
        field: "document.hash",
        hint: "Fournissez document.hash ou document.content.",
      })
    }
    const document: SignatureDocument = {
      name: String(input.document.name),
      hash,
      ...(input.document.mimeType ? {mimeType: input.document.mimeType} : {}),
      ...(input.document.size !== undefined ? {size: input.document.size} : {}),
      ...(input.document.contentRef ? {contentRef: input.document.contentRef} : {}),
      ...(input.document.content !== undefined ? {encrypted} : {}),
      ...(encrypted ? {encryptedContent} : {}),
    }
    const signersInput = Array.isArray(input.signers) ? input.signers : []
    if (signersInput.length === 0) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "signers", hint: "Au moins un signataire est requis."})
    }
    const ordered = input.ordered ?? true
    const seenIds = new Set<string>()
    const seenOrders = new Set<number>()
    const signers: SignatureSigner[] = signersInput.map((signer, index) => {
      if (!signer?.name || !String(signer.name).trim()) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: `signers.${index}.name`})
      }
      const id = signer.id ? String(signer.id) : randomUUID()
      if (seenIds.has(id)) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: `signers.${index}.id`, hint: "Identifiant de signataire dupliqué."})
      seenIds.add(id)
      const order = signer.order === undefined ? index + 1 : Number(signer.order)
      if (!Number.isInteger(order) || order < 1) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: `signers.${index}.order`})
      }
      if (seenOrders.has(order)) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "signers.order", hint: "Chaque signataire doit avoir un ordre distinct."})
      }
      seenOrders.add(order)
      return {
        id,
        name: String(signer.name),
        ...(signer.email ? {email: String(signer.email)} : {}),
        ...(signer.role ? {role: String(signer.role)} : {}),
        order,
        status: "pending",
        signedAt: null,
        declinedAt: null,
        declineReason: null,
        certificate: null,
        signatureId: null,
      }
    })
    signers.sort((left, right) => left.order - right.order)
    const level = (input.level ?? this.kernel.config.eSignature.defaultLevel) as EidasLevel
    if (!["simple", "advanced", "qualified"].includes(level)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "level", allowed: ["simple", "advanced", "qualified"]})
    }
    let deadlineAt: string
    if (input.deadlineAt) {
      const parsed = Date.parse(input.deadlineAt)
      if (!Number.isFinite(parsed)) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "deadlineAt", value: input.deadlineAt})
      }
      deadlineAt = new Date(parsed).toISOString()
    } else {
      const seconds = input.deadlineSeconds ?? this.kernel.config.eSignature.defaultDeadlineSeconds
      if (!Number.isFinite(seconds) || seconds <= 0) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "deadlineSeconds", value: seconds})
      }
      deadlineAt = new Date(this.kernel.now() + seconds * 1000).toISOString()
    }
    const notifications = input.notifications?.length ? input.notifications.map(String) : ["email"]
    const request = await this.kernel.adapter.signatureRequests.create({
      document,
      signers,
      ordered,
      level,
      deadlineAt,
      notifications,
      status: "pending",
      envelopeId: null,
      completedAt: null,
      cancelledAt: null,
      declineReason: null,
      evidenceId: null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("signature_request", request.id, "signature.request", "requested", ctx, {
      level,
      ordered,
      signers: signers.length,
      deadlineAt,
      notifications,
    })
    if (this.kernel.hooks.notify?.send) {
      for (const signer of signers) {
        try {
          await this.kernel.hooks.notify.send({
            channel: "email",
            recipient: signer.email ?? signer.id,
            template: "signature.requested",
            data: {requestId: request.id, signerId: signer.id, level, deadlineAt},
            tenantId,
          })
        } catch {
          // Notifications are retried by the host queue; the request stays valid.
        }
      }
    }
    await this.kernel.publish(TrustSignatureRequested, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      requestId: request.id,
      level,
      signers: signers.length,
      deadlineAt,
    }, ctx)
    return request
  }

  async sign(requestId: string, input: SignSignatureInput, ctx: TrustOperationContext = {}): Promise<SignatureSignResult> {
    this.kernel.assertCapability("e-signature")
    const tenantId = this.kernel.tenantOf(ctx)
    const request = await this.getRequest(requestId, ctx)
    if (request.status === "expired" || (request.deadlineAt && Date.parse(request.deadlineAt) <= this.kernel.now())) {
      if (request.status !== "expired") {
        await this.kernel.adapter.signatureRequests.update(request.id, {status: "expired"})
        await this.kernel.recordAudit("signature_request", request.id, "signature.expire", "expired", ctx, {deadlineAt: request.deadlineAt})
      }
      throw new TrustError(TRUST_ERRORS.SIGNATURE_DEADLINE_EXPIRED, {requestId: request.id, deadlineAt: request.deadlineAt})
    }
    if (!["pending", "in-progress"].includes(request.status)) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED, {requestId: request.id, status: request.status})
    }
    const signer = this.findSigner(request, input ?? {})
    if (signer.status === "signed" || signer.signatureId) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_ALREADY_SIGNED, {requestId: request.id, signerId: signer.id})
    }
    if (signer.status === "declined") {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED, {requestId: request.id, signerId: signer.id, status: "declined"})
    }
    if (request.ordered) {
      const next = [...request.signers].filter(item => item.status === "pending").sort((left, right) => left.order - right.order)[0]
      if (next && next.order !== signer.order) {
        throw new TrustError(TRUST_ERRORS.SIGNATURE_ORDER_VIOLATION, {
          requestId: request.id,
          expectedSignerId: next.id,
          expectedOrder: next.order,
          providedOrder: signer.order,
          hint: "Signez dans l'ordre déclaré des signataires.",
        })
      }
    }
    const signedAt = this.kernel.iso()
    const rawCertificate = input.certificate ?? this.defaultCertificate(signer, signedAt)
    if (!rawCertificate.serialNumber || !rawCertificate.subject || !rawCertificate.issuer || !rawCertificate.validFrom || !rawCertificate.validTo) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_CERTIFICATE_INVALID, {hint: "Certificat incomplet."})
    }
    const {certificate, degraded} = await this.checkCertificate(rawCertificate)
    const level: EidasLevel = degraded ? "simple" : request.level
    const method = input.method ?? "test-certificate"
    const payload = signaturePayload({
      requestId: request.id,
      documentHash: request.document.hash,
      signerId: signer.id,
      signedAt,
      certificateFingerprint: certificate.fingerprint ?? null,
      level,
      method,
    })
    const hash = sha256Hex(canonicalize(payload))
    const signed = await this.kernel.sign(payload, "e-signature", ctx)
    let timestampTokenId: string | null = null
    let timestampError: string | null = null
    if (this.kernel.config.capabilities.includes("timestamping")) {
      try {
        const token = await this.kernel.timestamping.issue({
          hash,
          documentRef: request.document.contentRef ?? request.document.name,
          metadata: {requestId: request.id, signerId: signer.id},
        }, ctx)
        timestampTokenId = token.id
      } catch (error) {
        timestampError = isTrustError(error) ? error.code : error instanceof Error ? error.message : String(error)
      }
    }
    const signature: SignatureRecord = {
      id: randomUUID(),
      signerId: signer.id,
      signerName: signer.name,
      signedAt,
      level,
      certificate,
      documentHash: request.document.hash,
      hash,
      signature: signed.signature,
      algorithm: signed.algorithm,
      verificationMethod: signed.verificationMethod,
      timestampTokenId,
      timestampError,
      ...(degraded ? {degraded: true} : {}),
      metadata: {...(input.metadata ?? {}), method},
    }
    const signers: SignatureSigner[] = request.signers.map(item =>
      item.id === signer.id
        ? {...item, status: "signed" as const, signedAt, certificate, signatureId: signature.id}
        : item,
    )
    const allSigned = signers.every(item => item.status === "signed")
    const timestampingActive = this.kernel.config.capabilities.includes("timestamping")
    const existing = await this.kernel.adapter.signatureEnvelopes.findOne({
      requestId: request.id,
      tenantId: tenantId ?? null,
    })
    const envelopeId = existing?.id ?? request.envelopeId ?? randomUUID()
    const signatures = [...(existing?.signatures ?? []), signature]
    const certificates = [
      ...(existing?.certificates ?? []),
      {signerId: signer.id, serialNumber: certificate.serialNumber, status: certificate.status, validTo: certificate.validTo},
    ]
    const timestamps = [...(existing?.timestamps ?? []), ...(timestampTokenId ? [timestampTokenId] : [])]
    const missing: string[] = []
    if (!allSigned) {
      for (const item of signers.filter(candidate => candidate.status === "pending")) missing.push(`signer:${item.id}`)
    }
    if (timestampingActive && signatures.some(item => !item.timestampTokenId)) missing.push("timestamp")
    const complete = allSigned && missing.length === 0
    let seal: string | null = null
    if (complete) {
      const sealed = await this.kernel.sign({
        envelopeId,
        requestId: request.id,
        documentHash: request.document.hash,
        signatureHashes: signatures.map(item => item.hash),
      }, "signature-envelope", ctx)
      seal = sealed.signature
    }
    const requestPatch: Partial<SignatureRequest> = {
      signers,
      envelopeId,
      status: complete ? "completed" : "in-progress",
      ...(complete ? {completedAt: signedAt} : {}),
    }
    const updatedRequest = (await this.kernel.adapter.signatureRequests.update(request.id, requestPatch))!
    await this.kernel.recordAudit("signature_request", request.id, "signature.sign", complete ? "completed" : "signed", ctx, {
      signerId: signer.id,
      level,
      degraded,
      timestamped: Boolean(timestampTokenId),
      ...(timestampError ? {timestampError} : {}),
    })
    const evidence = await this.buildEvidence(
      updatedRequest,
      envelopeId,
      signatures,
      certificates,
      timestamps,
      complete,
      missing,
      seal,
    )
    const envelopeData: Partial<SignatureEnvelope> = {
      requestId: request.id,
      documentHash: request.document.hash,
      signatures,
      certificates,
      timestamps,
      hashes: {document: request.document.hash, signatures: signatures.map(item => item.hash)},
      evidence,
      sealed: complete,
      seal,
      complete,
      completedAt: complete ? signedAt : null,
    }
    const envelope = existing
      ? (await this.kernel.adapter.signatureEnvelopes.update(existing.id, envelopeData))!
      : await this.kernel.adapter.signatureEnvelopes.create({
          id: envelopeId,
          ...(envelopeData as Omit<SignatureEnvelope, "id" | "createdAt" | "updatedAt">),
          tenantId: tenantId ?? null,
        })
    if (complete) {
      await this.kernel.adapter.signatureRequests.update(request.id, {evidenceId: evidence.id})
    }
    await this.kernel.publish(TrustSignatureSigned, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      requestId: request.id,
      signatureId: signature.id,
      signerId: signer.id,
      requestStatus: complete ? "completed" : "in-progress",
      timestamped: Boolean(timestampTokenId),
    }, ctx)
    if (complete) {
      await this.kernel.publish(TrustSignatureCompleted, {
        eventId: randomUUID(),
        occurredAt: this.kernel.iso(),
        requestId: request.id,
        envelopeId: envelope.id,
        complete: true,
      }, ctx)
    }
    return {...updatedRequest, evidenceId: complete ? evidence.id : updatedRequest.evidenceId, envelope, signature}
  }

  async complete(requestId: string, ctx: TrustOperationContext = {}): Promise<SignatureCompleteResult> {
    this.kernel.assertCapability("e-signature")
    const request = await this.getRequest(requestId, ctx)
    if (request.status === "completed") {
      const envelope = await this.kernel.adapter.signatureEnvelopes.findOne({
        requestId: request.id,
        tenantId: request.tenantId ?? null,
      })
      if (envelope) return {...request, envelope}
    }
    if (!["pending", "in-progress"].includes(request.status)) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED, {requestId: request.id, status: request.status})
    }
    const missing: string[] = []
    for (const signer of request.signers) if (signer.status !== "signed") missing.push(`signer:${signer.id}`)
    const existing = await this.kernel.adapter.signatureEnvelopes.findOne({
      requestId: request.id,
      tenantId: request.tenantId ?? null,
    })
    if (this.kernel.config.capabilities.includes("timestamping") && existing?.signatures.some(item => !item.timestampTokenId)) {
      missing.push("timestamp")
    }
    if (missing.length || !existing) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_INCOMPLETE, {requestId: request.id, missing})
    }
    const sealed = await this.kernel.sign({
      envelopeId: existing.id,
      requestId: request.id,
      documentHash: request.document.hash,
      signatureHashes: existing.signatures.map(item => item.hash),
    }, "signature-envelope", ctx)
    const evidence = await this.buildEvidence(
      request,
      existing.id,
      existing.signatures,
      existing.certificates,
      existing.timestamps,
      true,
      [],
      sealed.signature,
    )
    const envelope = (await this.kernel.adapter.signatureEnvelopes.update(existing.id, {
      sealed: true,
      seal: sealed.signature,
      complete: true,
      completedAt: this.kernel.iso(),
      evidence,
    }))!
    const updated = (await this.kernel.adapter.signatureRequests.update(request.id, {
      status: "completed",
      completedAt: this.kernel.iso(),
      evidenceId: evidence.id,
    }))!
    await this.kernel.recordAudit("signature_request", request.id, "signature.complete", "completed", ctx, {
      envelopeId: envelope.id,
    })
    await this.kernel.publish(TrustSignatureCompleted, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      requestId: request.id,
      envelopeId: envelope.id,
      complete: true,
    }, ctx)
    return {...updated, envelope}
  }

  async decline(requestId: string, input: DeclineSignatureInput, ctx: TrustOperationContext = {}): Promise<SignatureRequest> {
    this.kernel.assertCapability("e-signature")
    const request = await this.getRequest(requestId, ctx)
    if (!["pending", "in-progress"].includes(request.status)) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED, {requestId: request.id, status: request.status})
    }
    const reason = input?.reason ? String(input.reason).trim() : ""
    if (!reason) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "reason"})
    const signer = this.findSigner(request, input)
    if (signer.status === "signed") {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_ALREADY_SIGNED, {requestId: request.id, signerId: signer.id})
    }
    const declinedAt = this.kernel.iso()
    const signers = request.signers.map(item =>
      item.id === signer.id ? {...item, status: "declined" as const, declinedAt, declineReason: reason} : item,
    )
    const updated = (await this.kernel.adapter.signatureRequests.update(request.id, {
      signers,
      status: "declined",
      declineReason: reason,
    }))!
    await this.kernel.recordAudit("signature_request", request.id, "signature.decline", "declined", ctx, {
      signerId: signer.id,
      reason,
    })
    await this.kernel.publish(TrustSignatureDeclined, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      requestId: request.id,
      signerId: signer.id,
      reason,
    }, ctx)
    return updated
  }

  async cancel(requestId: string, input: CancelSignatureInput, ctx: TrustOperationContext = {}): Promise<SignatureRequest> {
    this.kernel.assertCapability("e-signature")
    const request = await this.getRequest(requestId, ctx)
    if (!["pending", "in-progress"].includes(request.status)) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED, {requestId: request.id, status: request.status})
    }
    const reason = input?.reason ? String(input.reason).trim() : ""
    if (!reason) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "reason"})
    const updated = (await this.kernel.adapter.signatureRequests.update(request.id, {
      status: "cancelled",
      cancelledAt: this.kernel.iso(),
      declineReason: reason,
    }))!
    await this.kernel.recordAudit("signature_request", request.id, "signature.cancel", "cancelled", ctx, {reason})
    await this.kernel.publish(TrustSignatureCancelled, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      requestId: request.id,
      reason,
    }, ctx)
    return updated
  }

  async verifyRequest(requestId: string, ctx: TrustOperationContext = {}): Promise<SignatureVerificationResult> {
    this.kernel.assertCapability("e-signature")
    const request = await this.getRequest(requestId, ctx)
    const envelope = await this.kernel.adapter.signatureEnvelopes.findOne({
      requestId: request.id,
      tenantId: request.tenantId ?? null,
    })
    const checks: Array<{name: string; passed: boolean; message?: string}> = []
    const errors: Array<{code: string; message: string}> = []
    let degraded = false
    if (!envelope) {
      errors.push({code: TRUST_ERRORS.SIGNATURE_INCOMPLETE.code, message: "Aucune enveloppe de signature."})
      return {
        valid: false,
        requestId: request.id,
        level: request.level,
        degraded: false,
        checks: [{name: "envelope", passed: false, message: "Enveloppe absente"}],
        errors,
        checkedAt: this.kernel.iso(),
      }
    }
    const documentCheck = envelope.documentHash === request.document.hash
    checks.push({name: "documentHash", passed: documentCheck})
    if (!documentCheck) errors.push({code: TRUST_ERRORS.SIGNATURE_INCOMPLETE.code, message: "Hash du document divergent."})
    let signaturesValid = envelope.signatures.length === request.signers.length
    for (const signature of envelope.signatures) {
      const payload = signaturePayload({
        requestId: request.id,
        documentHash: signature.documentHash,
        signerId: signature.signerId,
        signedAt: signature.signedAt,
        certificateFingerprint: signature.certificate.fingerprint ?? null,
        level: signature.level,
        method: String(signature.metadata?.method ?? "test-certificate"),
      })
      const ok = await this.kernel.verify(payload, signature.signature, "e-signature", ctx, signature.verificationMethod)
      if (!ok) {
        signaturesValid = false
        errors.push({code: TRUST_ERRORS.PROOF_INVALID.code, message: `Signature invalide pour ${signature.signerId}.`})
      }
      const cert = signature.certificate
      const certValid = cert.status === "valid" && Date.parse(cert.validTo) > this.kernel.now()
      if (!certValid) {
        if (this.kernel.config.eSignature.certificatePolicy === "reject") {
          signaturesValid = false
          errors.push({code: TRUST_ERRORS.SIGNATURE_CERTIFICATE_INVALID.code, message: `Certificat ${cert.status} pour ${signature.signerId}.`})
        } else {
          degraded = true
        }
      }
      if (signature.degraded) degraded = true
    }
    checks.push({name: "signatures", passed: signaturesValid})
    let certificatesValid = true
    for (const certificate of envelope.certificates) {
      if (certificate.status !== "valid" || Date.parse(certificate.validTo) <= this.kernel.now()) {
        certificatesValid = false
        if (this.kernel.config.eSignature.certificatePolicy === "degrade") degraded = true
      }
    }
    checks.push({name: "certificates", passed: certificatesValid || this.kernel.config.eSignature.certificatePolicy === "degrade"})
    if (!certificatesValid && this.kernel.config.eSignature.certificatePolicy === "reject" && !errors.some(error => error.code === TRUST_ERRORS.SIGNATURE_CERTIFICATE_INVALID.code)) {
      errors.push({code: TRUST_ERRORS.SIGNATURE_CERTIFICATE_INVALID.code, message: "Certificat de signature invalide."})
    }
    let timestampsValid = true
    if (this.kernel.config.capabilities.includes("timestamping")) {
      if (envelope.signatures.some(signature => !signature.timestampTokenId)) timestampsValid = false
      for (const timestampId of envelope.timestamps) {
        try {
          await this.kernel.timestamping.verify({tokenId: timestampId}, ctx)
        } catch (error) {
          timestampsValid = false
          errors.push({code: TRUST_ERRORS.TIMESTAMP_INVALID.code, message: isTrustError(error) ? error.message : String(error)})
        }
      }
    }
    checks.push({name: "timestamps", passed: timestampsValid})
    const completeCheck = envelope.complete && envelope.sealed && Boolean(envelope.seal)
    checks.push({name: "complete", passed: completeCheck})
    if (!completeCheck) errors.push({code: TRUST_ERRORS.SIGNATURE_INCOMPLETE.code, message: "Dossier de signature incomplet."})
    const valid = errors.length === 0
    await this.kernel.recordAudit("signature_request", request.id, "signature.verify", valid ? "valid" : "invalid", ctx, {
      degraded,
      errors: errors.map(error => error.code),
    })
    return {
      valid,
      requestId: request.id,
      level: degraded ? "simple" : request.level,
      degraded,
      checks,
      errors,
      checkedAt: this.kernel.iso(),
    }
  }

  async dossier(requestId: string, ctx: TrustOperationContext = {}): Promise<SignatureDossier> {
    this.kernel.assertCapability("e-signature")
    const request = await this.getRequest(requestId, ctx)
    const envelope = await this.kernel.adapter.signatureEnvelopes.findOne({
      requestId: request.id,
      tenantId: request.tenantId ?? null,
    })
    const verification = await this.verifyRequest(request.id, ctx)
    const audits = await this.kernel.adapter.audits.findMany({
      resourceType: "signature_request",
      resourceId: request.id,
      tenantId: request.tenantId ?? null,
    })
    const base: EvidenceDossier = envelope?.evidence ?? {
      id: request.id,
      generatedAt: this.kernel.iso(),
      requestId: request.id,
      document: request.document,
      signers: request.signers.map(signer => ({
        id: signer.id,
        name: signer.name,
        ...(signer.email ? {email: signer.email} : {}),
        order: signer.order,
        status: signer.status,
        signedAt: signer.signedAt ?? null,
      })),
      signatures: [],
      certificates: [],
      timestamps: [],
      auditTrail: audits
        .sort((left, right) => left.at.localeCompare(right.at))
        .map(audit => `${audit.at}:${audit.action}:${audit.decision}`),
      seal: null,
      complete: false,
      missing: request.signers.filter(signer => signer.status !== "signed").map(signer => `signer:${signer.id}`),
    }
    return {
      ...base,
      request,
      envelope,
      document: request.document,
      verifiable: verification.valid,
      generatedAt: this.kernel.iso(),
    }
  }

  async getRequest(id: string, ctx: TrustOperationContext = {}): Promise<SignatureRequest> {
    this.kernel.assertCapability("e-signature")
    return this.kernel.scopedFind(
      this.kernel.adapter.signatureRequests,
      id,
      ctx,
      TRUST_ERRORS.SIGNATURE_NOT_FOUND,
    )
  }

  async listRequests(
    filter: {status?: SignatureRequest["status"]; level?: EidasLevel} = {},
    ctx: TrustOperationContext = {},
  ): Promise<SignatureRequest[]> {
    this.kernel.assertCapability("e-signature")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<SignatureRequest> = {tenantId}
    if (filter.status) where.status = filter.status
    if (filter.level) where.level = filter.level
    return this.kernel.adapter.signatureRequests.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async getEnvelope(requestId: string, ctx: TrustOperationContext = {}): Promise<SignatureEnvelope> {
    this.kernel.assertCapability("e-signature")
    const request = await this.getRequest(requestId, ctx)
    const envelope = await this.kernel.adapter.signatureEnvelopes.findOne({
      requestId: request.id,
      tenantId: request.tenantId ?? null,
    })
    if (!envelope) {
      throw new TrustError(TRUST_ERRORS.SIGNATURE_INCOMPLETE, {requestId, hint: "Aucune enveloppe de signature n'a encore été créée."})
    }
    return envelope
  }
}
