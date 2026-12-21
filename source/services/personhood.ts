import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import type {PersonhoodChallenge, PersonhoodProof, TrustOperationContext} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustPersonhoodIssued} from "../events.ts"
import {sha256Hex} from "./shared.ts"

export interface CreatePersonhoodChallengeInput {
  purpose?: string
  difficulty?: number
}

export interface IssuePersonhoodProofInput {
  subjectId?: string
  subjectHash?: string
  challengeId: string
  nonce: string
  verificationId?: string
  evidenceHash?: string
  expiresInSeconds?: number
  metadata?: Record<string, unknown>
}

export interface VerifyPersonhoodInput {
  proofId?: string
  subjectHash?: string
}

export interface PersonhoodVerification {
  valid: boolean
  proofId: string
  subjectHash: string
  status: PersonhoodProof["status"]
  issuedAt: string
  expiresAt?: string | null
  proof: PersonhoodProof["proof"]
}

/** Deterministic anti-bot solver used by tests, CLI demos and agents. */
export function solvePersonhoodChallenge(challenge: Pick<PersonhoodChallenge, "challenge" | "difficulty">): string {
  const prefix = "0".repeat(Math.max(0, challenge.difficulty))
  for (let nonce = 0; nonce < 10_000_000; nonce += 1) {
    const candidate = String(nonce)
    if (sha256Hex(`${challenge.challenge}:${candidate}`).startsWith(prefix)) return candidate
  }
  throw new TrustError(TRUST_ERRORS.PERSONHOOD_CHALLENGE_INVALID, {hint: "Impossible de résoudre le défi anti-bot."})
}

export class PersonhoodService {
  constructor(private readonly kernel: TrustKernel) {}

  async createChallenge(input: CreatePersonhoodChallengeInput = {}, ctx: TrustOperationContext = {}): Promise<PersonhoodChallenge> {
    this.kernel.assertCapability("proof-of-personhood")
    const tenantId = this.kernel.tenantOf(ctx)
    const difficulty = input.difficulty ?? this.kernel.config.proofOfPersonhood.difficulty
    if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 6) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "difficulty", value: difficulty})
    }
    const challenge = await this.kernel.adapter.personhoodChallenges.create({
      challenge: randomUUID().replace(/-/g, ""),
      difficulty,
      expiresAt: new Date(this.kernel.now() + this.kernel.config.proofOfPersonhood.challengeTtlSeconds * 1000).toISOString(),
      used: false,
      purpose: input.purpose ?? null,
      tenantId,
    })
    await this.kernel.recordAudit("personhood_challenge", challenge.id, "personhood.challenge", "issued", ctx, {
      difficulty,
      expiresAt: challenge.expiresAt,
    })
    return challenge
  }

  private subjectHashFor(subjectId: string, tenantId: string | null): string {
    return this.kernel.hmacHex(`${tenantId ?? "global"}:${subjectId}`, "personhood-subject")
  }

  async issueProof(input: IssuePersonhoodProofInput, ctx: TrustOperationContext = {}): Promise<PersonhoodProof> {
    this.kernel.assertCapability("proof-of-personhood")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.challengeId) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "challengeId"})
    }
    let subjectHash = input.subjectHash ? String(input.subjectHash).trim() : ""
    if (input.subjectId) {
      if (!String(input.subjectId).trim()) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "subjectId"})
      }
      const derived = this.subjectHashFor(String(input.subjectId), tenantId)
      if (subjectHash && subjectHash !== derived) {
        throw new TrustError(TRUST_ERRORS.PERSONHOOD_INVALID, {field: "subjectHash", hint: "Le hash fourni ne correspond pas au sujet."})
      }
      subjectHash = derived
    }
    if (!subjectHash) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
        fields: ["subjectId", "subjectHash"],
        hint: "Fournissez un identifiant de sujet (haché avant stockage) ou un hash opaque.",
      })
    }
    if (input.verificationId) await this.kernel.kyc.get(input.verificationId, ctx)
    const challenge = await this.kernel.scopedFind(
      this.kernel.adapter.personhoodChallenges,
      input.challengeId,
      ctx,
      TRUST_ERRORS.PERSONHOOD_CHALLENGE_NOT_FOUND,
    )
    if (challenge.used) throw new TrustError(TRUST_ERRORS.PERSONHOOD_CHALLENGE_USED, {challengeId: challenge.id})
    if (Date.parse(challenge.expiresAt) <= this.kernel.now()) {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_CHALLENGE_EXPIRED, {challengeId: challenge.id, expiresAt: challenge.expiresAt})
    }
    const nonce = input.nonce === undefined || input.nonce === null ? "" : String(input.nonce)
    const prefix = "0".repeat(Math.max(0, challenge.difficulty))
    if (!nonce || !sha256Hex(`${challenge.challenge}:${nonce}`).startsWith(prefix)) {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_CHALLENGE_INVALID, {
        challengeId: challenge.id,
        difficulty: challenge.difficulty,
        hint: "Le nonce ne satisfait pas la difficulté du défi anti-bot.",
      })
    }
    const existing = await this.kernel.adapter.personhoodProofs.findMany({subjectHash, tenantId})
    const active = existing.find(proof =>
      proof.status === "active" && (!proof.expiresAt || Date.parse(proof.expiresAt) > this.kernel.now()),
    )
    if (active) {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_DUPLICATE, {
        subjectHash,
        existingProofId: active.id,
        hint: "Un humain unique ne peut détenir qu'une preuve de personhood active.",
      })
    }
    const issuedAt = this.kernel.iso()
    const expiresAt = input.expiresInSeconds !== undefined
      ? new Date(this.kernel.now() + Number(input.expiresInSeconds) * 1000).toISOString()
      : this.kernel.config.proofOfPersonhood.proofTtlSeconds
        ? new Date(this.kernel.now() + this.kernel.config.proofOfPersonhood.proofTtlSeconds * 1000).toISOString()
        : null
    const evidenceHash = input.evidenceHash ?? sha256Hex(`${subjectHash}:${challenge.id}:${issuedAt}`)
    const payload = {subjectHash, challengeId: challenge.id, issuedAt, expiresAt, evidenceHash}
    const signed = await this.kernel.sign(payload, "personhood", ctx)
    await this.kernel.adapter.personhoodChallenges.update(challenge.id, {used: true})
    const proof = await this.kernel.adapter.personhoodProofs.create({
      subjectHash,
      challengeId: challenge.id,
      status: "active",
      issuedAt,
      expiresAt,
      proof: {
        signature: signed.signature,
        algorithm: signed.algorithm,
        verificationMethod: signed.verificationMethod,
      },
      evidenceHash,
      revokedAt: null,
      revocationReason: null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("personhood_proof", proof.id, "personhood.issue", "issued", ctx, {
      subjectHash,
      challengeId: challenge.id,
      expiresAt,
    })
    await this.kernel.publish(TrustPersonhoodIssued, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      proofId: proof.id,
      subjectHash,
      status: proof.status,
    }, ctx)
    return proof
  }

  async getProof(id: string, ctx: TrustOperationContext = {}): Promise<PersonhoodProof> {
    this.kernel.assertCapability("proof-of-personhood")
    return this.kernel.scopedFind(
      this.kernel.adapter.personhoodProofs,
      id,
      ctx,
      TRUST_ERRORS.PERSONHOOD_NOT_FOUND,
    )
  }

  async verifyProof(input: string | VerifyPersonhoodInput, ctx: TrustOperationContext = {}): Promise<PersonhoodVerification> {
    this.kernel.assertCapability("proof-of-personhood")
    const tenantId = this.kernel.tenantOf(ctx)
    let proof: PersonhoodProof | null
    if (typeof input === "string") {
      proof = await this.kernel.scopedFind(
        this.kernel.adapter.personhoodProofs,
        input,
        ctx,
        TRUST_ERRORS.PERSONHOOD_NOT_FOUND,
      )
    } else if (input?.proofId) {
      proof = await this.kernel.scopedFind(
        this.kernel.adapter.personhoodProofs,
        input.proofId,
        ctx,
        TRUST_ERRORS.PERSONHOOD_NOT_FOUND,
      )
    } else if (input?.subjectHash) {
      const list = await this.kernel.adapter.personhoodProofs.findMany({subjectHash: input.subjectHash, tenantId})
      proof = list.find(item => item.status === "active") ?? list[0] ?? null
    } else {
      proof = null
    }
    if (!proof) {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_NOT_FOUND, {hint: "Fournissez un identifiant de preuve ou un hash de sujet."})
    }
    if (proof.status !== "active") {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_INVALID, {proofId: proof.id, reason: "revoked"})
    }
    if (proof.expiresAt && Date.parse(proof.expiresAt) <= this.kernel.now()) {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_INVALID, {proofId: proof.id, reason: "expired"})
    }
    const payload = {
      subjectHash: proof.subjectHash,
      challengeId: proof.challengeId,
      issuedAt: proof.issuedAt,
      expiresAt: proof.expiresAt ?? null,
      evidenceHash: proof.evidenceHash ?? null,
    }
    const valid = await this.kernel.verify(
      payload,
      proof.proof.signature,
      "personhood",
      ctx,
      proof.proof.verificationMethod,
    )
    if (!valid) {
      throw new TrustError(TRUST_ERRORS.PERSONHOOD_INVALID, {proofId: proof.id, reason: "signature"})
    }
    await this.kernel.recordAudit("personhood_proof", proof.id, "personhood.verify", "valid", ctx, {
      subjectHash: proof.subjectHash,
    })
    return {
      valid: true,
      proofId: proof.id,
      subjectHash: proof.subjectHash,
      status: proof.status,
      issuedAt: proof.issuedAt,
      expiresAt: proof.expiresAt ?? null,
      proof: proof.proof,
    }
  }

  async revokeProof(id: string, reason: string, ctx: TrustOperationContext = {}): Promise<PersonhoodProof> {
    this.kernel.assertCapability("proof-of-personhood")
    const proof = await this.getProof(id, ctx)
    if (proof.status === "revoked") return proof
    if (!reason || !String(reason).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "reason"})
    }
    const updated = (await this.kernel.adapter.personhoodProofs.update(proof.id, {
      status: "revoked",
      revokedAt: this.kernel.iso(),
      revocationReason: String(reason).trim(),
    }))!
    await this.kernel.recordAudit("personhood_proof", proof.id, "personhood.revoke", "revoked", ctx, {
      reason: updated.revocationReason,
    })
    return updated
  }

  async listProofs(filter: {status?: PersonhoodProof["status"]} = {}, ctx: TrustOperationContext = {}): Promise<PersonhoodProof[]> {
    this.kernel.assertCapability("proof-of-personhood")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<PersonhoodProof> = {tenantId}
    if (filter.status) where.status = filter.status
    return this.kernel.adapter.personhoodProofs.findMany(where, {orderBy: "createdAt", order: "desc"})
  }
}
