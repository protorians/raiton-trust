import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import type {TimestampToken, TrustOperationContext} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustTimestampIssued} from "../events.ts"
import {base64UrlDecode, base64UrlEncode, canonicalize} from "./shared.ts"

export interface IssueTimestampInput {
  hash: string
  hashAlgorithm?: "sha256"
  documentRef?: string
  authority?: string
  policyOid?: string
  nonce?: string
  metadata?: Record<string, unknown>
}

export interface VerifyTimestampInput {
  tokenId?: string
  token?: string
  hash?: string
}

export interface ProofOfExistenceResult {
  exists: boolean
  hash: string
  timestampId: string
  authority: string
  issuedAt: string
  verified: boolean
}

export class TimestampingService {
  constructor(private readonly kernel: TrustKernel) {}

  normalizeHash(value: string): string {
    if (typeof value !== "string") {
      throw new TrustError(TRUST_ERRORS.TIMESTAMP_INVALID, {field: "hash"})
    }
    const raw = value.trim().toLowerCase().replace(/^sha256:/, "")
    if (!/^[0-9a-f]{64}$/.test(raw)) {
      throw new TrustError(TRUST_ERRORS.TIMESTAMP_INVALID, {
        field: "hash",
        hint: "Fournissez un hash SHA-256 hexadécimal de 64 caractères.",
      })
    }
    return raw
  }

  private tstInfo(record: Pick<TimestampToken, "hash" | "authority" | "issuedAt" | "serialNumber" | "policyOid" | "nonce">) {
    return {
      version: 1,
      policy: record.policyOid,
      messageImprint: {hashAlgorithm: "sha256", hashedMessage: record.hash},
      serialNumber: record.serialNumber,
      genTime: record.issuedAt,
      authority: record.authority,
      ...(record.nonce ? {nonce: record.nonce} : {}),
    }
  }

  async issue(input: IssueTimestampInput, ctx: TrustOperationContext = {}): Promise<TimestampToken> {
    this.kernel.assertCapability("timestamping")
    const tenantId = this.kernel.tenantOf(ctx)
    const hash = this.normalizeHash(input?.hash)
    const issuedAt = this.kernel.iso()
    const authority = input.authority ?? this.kernel.config.timestamping.authority
    const policyOid = input.policyOid ?? this.kernel.config.timestamping.policyOid
    const serialNumber = randomUUID()
    const tst = this.tstInfo({
      hash,
      authority,
      issuedAt,
      serialNumber,
      policyOid,
      nonce: input.nonce ?? null,
    })
    let proof = await this.kernel.sign(tst, "timestamp", ctx)
    let token = `rfc3161.${base64UrlEncode(canonicalize(tst))}.${base64UrlEncode(proof.signature)}`
    let signature = proof.signature
    let finalSerial: string = serialNumber
    const hook = this.kernel.hooks.timestamping?.issue
    if (hook) {
      try {
        const result = await hook({hash, authority, issuedAt, policyOid})
        if (!result || typeof result.token !== "string" || !result.token) {
          throw new Error("Réponse d'autorité invalide.")
        }
        token = result.token
        if (result.signature && result.signature !== signature) {
          signature = result.signature
          proof = {signature, algorithm: "external", verificationMethod: "external"}
        }
        finalSerial = result.serialNumber ?? finalSerial
      } catch (error) {
        throw new TrustError(TRUST_ERRORS.TIMESTAMP_AUTHORITY_UNAVAILABLE, {
          authority,
          message: error instanceof Error ? error.message : String(error),
          hint: "Réessayez plus tard; une signature en attente n'est pas déclarée complète.",
        })
      }
    }
    const record = await this.kernel.adapter.timestamps.create({
      hash,
      hashAlgorithm: "sha256",
      authority,
      issuedAt,
      serialNumber: finalSerial,
      policyOid,
      nonce: input.nonce ?? null,
      token,
      signature,
      proof: {...proof, issuedAt},
      verification: null,
      documentRef: input.documentRef ?? null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("timestamp", record.id, "timestamp.issue", "issued", ctx, {
      hash,
      authority,
      policyOid,
    })
    await this.kernel.publish(TrustTimestampIssued, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      timestampId: record.id,
      hash,
      authority,
      issuedAt,
    }, ctx)
    return record
  }

  async verify(input: VerifyTimestampInput, ctx: TrustOperationContext = {}): Promise<{token: TimestampToken; verification: NonNullable<TimestampToken["verification"]>}> {
    this.kernel.assertCapability("timestamping")
    const tenantId = this.kernel.tenantOf(ctx)
    let token: TimestampToken | null
    if (input?.tokenId) {
      token = await this.kernel.scopedFind(
        this.kernel.adapter.timestamps,
        input.tokenId,
        ctx,
        TRUST_ERRORS.TIMESTAMP_NOT_FOUND,
      )
    } else if (input?.token) {
      token = await this.kernel.adapter.timestamps.findOne({token: input.token, tenantId})
    } else if (input?.hash) {
      const hash = this.normalizeHash(input.hash)
      const list = await this.kernel.adapter.timestamps.findMany({hash, tenantId}, {orderBy: "createdAt", order: "desc"})
      token = list[0] ?? null
    } else {
      token = null
    }
    if (!token) {
      throw new TrustError(TRUST_ERRORS.TIMESTAMP_NOT_FOUND, {hint: "Fournissez un identifiant, un jeton ou un hash horodaté."})
    }
    if (input.hash) {
      const expected = this.normalizeHash(input.hash)
      if (expected !== token.hash) {
        throw new TrustError(TRUST_ERRORS.TIMESTAMP_TAMPERED, {
          timestampId: token.id,
          expected: token.hash,
          provided: expected,
        })
      }
    }
    const errors: string[] = []
    if (token.token.startsWith("rfc3161.")) {
      const parts = token.token.split(".")
      if (parts.length !== 3) {
        errors.push("malformed-token")
      } else {
        try {
          const parsed = JSON.parse(base64UrlDecode(parts[1]))
          if (parsed?.messageImprint?.hashedMessage !== token.hash) errors.push("hash-mismatch")
          if (parsed?.serialNumber !== token.serialNumber) errors.push("serial-mismatch")
          if (parsed?.genTime !== token.issuedAt) errors.push("date-mismatch")
        } catch {
          errors.push("malformed-tst-info")
        }
      }
    }
    const tst = this.tstInfo(token)
    if (token.proof.verificationMethod !== "external") {
      const signatureValid = await this.kernel.verify(tst, token.signature, "timestamp", ctx, token.proof.verificationMethod)
      if (!signatureValid) errors.push("signature-invalid")
    }
    const hookVerify = this.kernel.hooks.timestamping?.verify
    if (hookVerify) {
      try {
        const valid = await hookVerify({token: token.token, hash: token.hash})
        if (!valid) errors.push("authority-verification-failed")
      } catch (error) {
        throw new TrustError(TRUST_ERRORS.TIMESTAMP_AUTHORITY_UNAVAILABLE, {
          message: error instanceof Error ? error.message : String(error),
        })
      }
    }
    if (errors.length) {
      await this.kernel.adapter.timestamps.update(token.id, {
        verification: {valid: false, checkedAt: this.kernel.iso(), errors},
      })
      throw new TrustError(TRUST_ERRORS.TIMESTAMP_INVALID, {errors, timestampId: token.id})
    }
    const verification = {valid: true, checkedAt: this.kernel.iso(), errors: []}
    const updated = await this.kernel.adapter.timestamps.update(token.id, {verification})
    return {token: updated!, verification}
  }

  async proofOfExistence(hash: string, ctx: TrustOperationContext = {}): Promise<ProofOfExistenceResult> {
    this.kernel.assertCapability("timestamping")
    const tenantId = this.kernel.tenantOf(ctx)
    const normalized = this.normalizeHash(hash)
    const list = await this.kernel.adapter.timestamps.findMany({hash: normalized, tenantId}, {orderBy: "createdAt", order: "desc"})
    if (!list.length) {
      throw new TrustError(TRUST_ERRORS.TIMESTAMP_NOT_FOUND, {hash: normalized})
    }
    const {token} = await this.verify({tokenId: list[0].id}, ctx)
    return {
      exists: true,
      hash: token.hash,
      timestampId: token.id,
      authority: token.authority,
      issuedAt: token.issuedAt,
      verified: true,
    }
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<TimestampToken> {
    this.kernel.assertCapability("timestamping")
    return this.kernel.scopedFind(this.kernel.adapter.timestamps, id, ctx, TRUST_ERRORS.TIMESTAMP_NOT_FOUND)
  }

  async list(filter: {hash?: string} = {}, ctx: TrustOperationContext = {}): Promise<TimestampToken[]> {
    this.kernel.assertCapability("timestamping")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<TimestampToken> = {tenantId}
    if (filter.hash) where.hash = this.normalizeHash(filter.hash)
    return this.kernel.adapter.timestamps.findMany(where, {orderBy: "createdAt", order: "desc"})
  }
}
