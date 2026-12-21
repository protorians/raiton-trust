import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import type {
  CredentialFormat,
  Presentation,
  Revocation,
  TrustOperationContext,
  Wallet,
  WalletCredentialReference,
  WalletKeyReference,
} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustWalletCreated} from "../events.ts"
import type {PresentationVerification} from "./credentials.ts"

export interface CreateWalletInput {
  ownerId: string
  label?: string
  keyReferences?: WalletKeyReference[]
  securityPolicy?: Partial<Wallet["securityPolicy"]>
  metadata?: Record<string, unknown>
}

export interface AddWalletCredentialInput {
  credentialId: string
  format?: CredentialFormat
}

export interface WalletPresentInput {
  credentialId: string
  verifier: string
  disclosedClaims?: string[]
  challenge?: string
}

export interface RevokeWalletInput {
  reason: string
  revokeCredentials?: boolean
}

export type WalletCredentialRevokeResult = Wallet & {revocation: Revocation}

const FORBIDDEN_KEY = /private[-_]?key|secret|seed|mnemonic|passphrase|key[-_]?material|raw[-_]?key/i

function assertReferenceOnly(value: unknown, path = "wallet"): void {
  if (!value || typeof value !== "object") return
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertReferenceOnly(item, `${path}.${index}`))
    return
  }
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_KEY.test(key)) {
      throw new TrustError(TRUST_ERRORS.WALLET_KEY_MATERIAL_FORBIDDEN, {
        field: `${path}.${key}`,
        hint: "Stockez uniquement des références de clés gérées par @raiton/vault.",
      })
    }
    if (typeof entry === "string" && (entry.startsWith("-----BEGIN") || /^0x[0-9a-f]{64}$/i.test(entry))) {
      throw new TrustError(TRUST_ERRORS.WALLET_KEY_MATERIAL_FORBIDDEN, {
        field: `${path}.${key}`,
        hint: "Les valeurs de clé brute sont interdites dans un wallet.",
      })
    }
    assertReferenceOnly(entry, `${path}.${key}`)
  }
}

export class WalletService {
  constructor(private readonly kernel: TrustKernel) {}

  private validateKeyReferences(references: WalletKeyReference[] = []): WalletKeyReference[] {
    assertReferenceOnly(references, "wallet.keyReferences")
    return references.map((reference, index) => {
      if (!reference?.alias || !String(reference.alias).trim()) {
        throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {field: `keyReferences.${index}.alias`})
      }
      if (!["signing", "authentication", "encryption"].includes(reference.purpose)) {
        throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {field: `keyReferences.${index}.purpose`})
      }
      if (!reference.provider || !String(reference.provider).trim()) {
        throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {field: `keyReferences.${index}.provider`})
      }
      if (!reference.reference || !String(reference.reference).trim()) {
        throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {field: `keyReferences.${index}.reference`})
      }
      return {
        id: reference.id ?? randomUUID(),
        alias: String(reference.alias),
        purpose: reference.purpose,
        provider: String(reference.provider),
        reference: String(reference.reference),
        ...(reference.publicKey ? {publicKey: String(reference.publicKey)} : {}),
      }
    })
  }

  async create(input: CreateWalletInput, ctx: TrustOperationContext = {}): Promise<Wallet> {
    this.kernel.assertCapability("wallet")
    const tenantId = this.kernel.tenantOf(ctx)
    assertReferenceOnly(input, "wallet")
    if (!input?.ownerId || !String(input.ownerId).trim()) {
      throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {field: "ownerId"})
    }
    const keyReferences = this.validateKeyReferences(input.keyReferences ?? [])
    const wallet = await this.kernel.adapter.wallets.create({
      ownerId: String(input.ownerId),
      label: input.label ?? null,
      status: "active",
      keyReferences,
      credentials: [],
      securityPolicy: {
        requireUserPresence: input.securityPolicy?.requireUserPresence ?? true,
        rotationDays: input.securityPolicy?.rotationDays ?? null,
      },
      revokedAt: null,
      revocationReason: null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("wallet", wallet.id, "wallet.create", "created", ctx, {
      ownerId: wallet.ownerId,
      keyReferences: keyReferences.length,
    })
    await this.kernel.publish(TrustWalletCreated, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      walletId: wallet.id,
      status: wallet.status,
    }, ctx)
    return wallet
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<Wallet> {
    this.kernel.assertCapability("wallet")
    return this.kernel.scopedFind(this.kernel.adapter.wallets, id, ctx, TRUST_ERRORS.WALLET_NOT_FOUND)
  }

  async list(filter: {ownerId?: string; status?: Wallet["status"]} = {}, ctx: TrustOperationContext = {}): Promise<Wallet[]> {
    this.kernel.assertCapability("wallet")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<Wallet> = {tenantId}
    if (filter.ownerId) where.ownerId = filter.ownerId
    if (filter.status) where.status = filter.status
    return this.kernel.adapter.wallets.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async addCredential(walletId: string, input: AddWalletCredentialInput, ctx: TrustOperationContext = {}): Promise<Wallet> {
    this.kernel.assertCapability("wallet")
    const wallet = await this.get(walletId, ctx)
    if (wallet.status === "revoked") throw new TrustError(TRUST_ERRORS.WALLET_REVOKED, {walletId})
    if (wallet.status !== "active") throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {walletId, status: wallet.status})
    if (!input?.credentialId) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "credentialId"})
    const credential = await this.kernel.verifiableCredentials.get(input.credentialId, ctx)
    const activeRefs = wallet.credentials.filter(reference => reference.status === "active")
    if (activeRefs.some(reference => reference.credentialId === credential.id)) {
      throw new TrustError(TRUST_ERRORS.WALLET_CREDENTIAL_ALREADY_ADDED, {walletId, credentialId: credential.id})
    }
    if (activeRefs.length >= this.kernel.config.wallet.maxCredentialsPerWallet) {
      throw new TrustError(TRUST_ERRORS.WALLET_LIMIT, {
        walletId,
        limit: this.kernel.config.wallet.maxCredentialsPerWallet,
      })
    }
    const reference: WalletCredentialReference = {
      credentialId: credential.id,
      format: input.format ?? credential.format,
      addedAt: this.kernel.iso(),
      status: "active",
    }
    const updated = await this.kernel.adapter.wallets.update(wallet.id, {
      credentials: [...wallet.credentials, reference],
    })
    await this.kernel.recordAudit("wallet", wallet.id, "wallet.credential.add", "added", ctx, {
      credentialId: credential.id,
      format: reference.format,
    })
    return updated!
  }

  async present(walletId: string, input: WalletPresentInput, ctx: TrustOperationContext = {}): Promise<Presentation> {
    this.kernel.assertCapability("wallet")
    const wallet = await this.get(walletId, ctx)
    if (wallet.status === "revoked") throw new TrustError(TRUST_ERRORS.WALLET_REVOKED, {walletId})
    if (wallet.status !== "active") throw new TrustError(TRUST_ERRORS.WALLET_INVALID, {walletId, status: wallet.status})
    if (!input?.credentialId) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "credentialId"})
    const reference = wallet.credentials.find(item => item.credentialId === input.credentialId && item.status === "active")
    if (!reference) {
      throw new TrustError(TRUST_ERRORS.WALLET_CREDENTIAL_NOT_FOUND, {walletId, credentialId: input.credentialId})
    }
    if (wallet.securityPolicy.requireUserPresence && ctx.metadata?.userPresent === false) {
      throw new TrustError(TRUST_ERRORS.PERMISSION_DENIED, {walletId, reason: "user-presence-required"})
    }
    const presentation = await this.kernel.verifiableCredentials.present({
      credentialId: input.credentialId,
      verifier: input.verifier,
      disclosedClaims: input.disclosedClaims,
      challenge: input.challenge,
      holder: wallet.ownerId,
    }, ctx)
    await this.kernel.recordAudit("wallet", wallet.id, "wallet.present", "presented", ctx, {
      credentialId: input.credentialId,
      verifier: input.verifier,
      presentationId: presentation.id,
    })
    return presentation
  }

  async verifyPresentation(
    walletId: string,
    input: string | {presentationId?: string; token?: string; verifier?: string},
    ctx: TrustOperationContext = {},
  ): Promise<PresentationVerification> {
    this.kernel.assertCapability("wallet")
    const wallet = await this.get(walletId, ctx)
    if (wallet.status === "revoked") throw new TrustError(TRUST_ERRORS.WALLET_REVOKED, {walletId})
    return this.kernel.verifiableCredentials.verifyPresentation(input, ctx)
  }

  async revokeCredential(
    walletId: string,
    credentialId: string,
    reason: string,
    ctx: TrustOperationContext = {},
  ): Promise<WalletCredentialRevokeResult> {
    this.kernel.assertCapability("wallet")
    const wallet = await this.get(walletId, ctx)
    const reference = wallet.credentials.find(item => item.credentialId === credentialId && item.status === "active")
    if (!reference) {
      throw new TrustError(TRUST_ERRORS.WALLET_CREDENTIAL_NOT_FOUND, {walletId, credentialId})
    }
    const revoked = await this.kernel.verifiableCredentials.revoke(credentialId, {reason}, ctx)
    const credentials = wallet.credentials.map(item =>
      item.credentialId === credentialId ? {...item, status: "revoked" as const} : item,
    )
    const updated = (await this.kernel.adapter.wallets.update(wallet.id, {credentials}))!
    await this.kernel.recordAudit("wallet", wallet.id, "wallet.credential.revoke", "revoked", ctx, {
      credentialId,
      reason,
    })
    return {...updated, revocation: revoked.revocation}
  }

  async revoke(walletId: string, input: RevokeWalletInput, ctx: TrustOperationContext = {}): Promise<Wallet> {
    this.kernel.assertCapability("wallet")
    const wallet = await this.get(walletId, ctx)
    if (wallet.status === "revoked") {
      throw new TrustError(TRUST_ERRORS.WALLET_REVOKED, {walletId})
    }
    const reason = input?.reason ? String(input.reason).trim() : ""
    if (!reason) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "reason"})
    const revokedAt = this.kernel.iso()
    const revokeCredentials = input.revokeCredentials !== false
    const revokedCredentialIds: string[] = []
    const credentials = [...wallet.credentials]
    if (revokeCredentials) {
      for (const reference of credentials) {
        if (reference.status !== "active") continue
        try {
          await this.kernel.verifiableCredentials.revoke(reference.credentialId, {reason: `wallet-revoked: ${reason}`}, ctx)
          revokedCredentialIds.push(reference.credentialId)
          reference.status = "revoked"
        } catch {
          // A credential already revoked by another path remains traceable.
          reference.status = "revoked"
        }
      }
    }
    const signed = await this.kernel.sign(
      {walletId, reason, revokedAt, revokedCredentialIds},
      "wallet-revocation",
      ctx,
    )
    const updated = (await this.kernel.adapter.wallets.update(wallet.id, {
      status: "revoked",
      revokedAt,
      revocationReason: reason,
      credentials,
      metadata: {
        ...(wallet.metadata ?? {}),
        revocationProof: {signature: signed.signature, algorithm: signed.algorithm, verificationMethod: signed.verificationMethod, revokedAt},
      },
    }))!
    await this.kernel.recordAudit("wallet", wallet.id, "wallet.revoke", "revoked", ctx, {
      reason,
      revokedCredentialIds,
      proof: signed.signature,
    })
    return updated
  }
}
