import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import {
  type AssuranceLevel,
  type BeneficialOwner,
  type BusinessVerification,
  type RegistryCheck,
  type Representation,
  type Representative,
  type TrustAudit,
  type TrustOperationContext,
  type VerificationDecision,
} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustBusinessVerificationCreated, TrustBusinessVerificationDecided} from "../events.ts"

export interface BeneficialOwnerInput {
  name: string
  ownershipPercent: number
  country?: string
  dateOfBirth?: string
  verified?: boolean
  metadata?: Record<string, unknown>
}

export interface RepresentativeInput {
  name: string
  role?: string
  email?: string
  authority?: string
}

export interface CreateBusinessVerificationInput {
  companyName: string
  registrationNumber: string
  country: string
  assuranceLevel?: AssuranceLevel
  linkedVerificationId?: string | null
  beneficialOwners?: BeneficialOwnerInput[]
  representatives?: RepresentativeInput[]
  representationVerified?: boolean
  metadata?: Record<string, unknown>
}

export interface VerifyRegistryInput {
  status: RegistryCheck["status"]
  source?: string
  checkedAt?: string
  registrationNumber?: string
  companyName?: string
  country?: string
  raw?: Record<string, unknown>
}

export interface DecideBusinessVerificationInput {
  decision: "approve" | "reject" | "review"
  reason?: string
  reasons?: string[]
  score?: number
  documentsReviewed?: string[]
}

export interface BusinessEvidenceDossier {
  business: BusinessVerification
  registry: RegistryCheck
  beneficialOwners: BeneficialOwner[]
  representation: Representation
  linkedVerificationId: string | null
  audits: TrustAudit[]
  generatedAt: string
}

export class KybService {
  constructor(private readonly kernel: TrustKernel) {}

  private validateOwners(owners: BeneficialOwnerInput[]): BeneficialOwner[] {
    const total = owners.reduce((sum, owner) => sum + Number(owner.ownershipPercent ?? 0), 0)
    if (total > 100.0001) {
      throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {field: "beneficialOwners", total})
    }
    return owners.map(owner => {
      if (!owner?.name || !String(owner.name).trim()) {
        throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {field: "beneficialOwners.name"})
      }
      const percent = Number(owner.ownershipPercent)
      if (!Number.isFinite(percent) || percent <= 0 || percent > 100) {
        throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {field: "beneficialOwners.ownershipPercent", value: owner.ownershipPercent})
      }
      return {
        id: randomUUID(),
        name: String(owner.name),
        ownershipPercent: percent,
        country: owner.country,
        dateOfBirth: owner.dateOfBirth,
        verified: Boolean(owner.verified),
        metadata: owner.metadata,
      }
    })
  }

  private mapRepresentatives(representatives: RepresentativeInput[]): Representative[] {
    return representatives.map(representative => {
      if (!representative?.name || !String(representative.name).trim()) {
        throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {field: "representatives.name"})
      }
      return {
        id: randomUUID(),
        name: String(representative.name),
        role: representative.role,
        email: representative.email,
        authority: representative.authority,
      }
    })
  }

  async createRequest(input: CreateBusinessVerificationInput, ctx: TrustOperationContext = {}): Promise<BusinessVerification> {
    this.kernel.assertCapability("kyb")
    const tenantId = this.kernel.tenantOf(ctx)
    for (const field of ["companyName", "registrationNumber", "country"] as const) {
      if (!input?.[field] || !String(input[field]).trim()) {
        throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {field})
      }
    }
    if (this.kernel.config.kyb.requireLinkedKyc && !input.linkedVerificationId) {
      throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {
        field: "linkedVerificationId",
        hint: "Liez la vérification d'entreprise à une vérification KYC.",
      })
    }
    if (input.linkedVerificationId) {
      await this.kernel.kyc.get(input.linkedVerificationId, ctx)
    }
    const assuranceLevel = input.assuranceLevel ?? "substantial"
    if (!["low", "substantial", "high"].includes(assuranceLevel)) {
      throw new TrustError(TRUST_ERRORS.BUSINESS_INVALID, {field: "assuranceLevel", value: assuranceLevel})
    }
    const beneficialOwners = this.validateOwners(input.beneficialOwners ?? [])
    const representatives = this.mapRepresentatives(input.representatives ?? [])
    const record = await this.kernel.adapter.businessVerifications.create({
      companyName: String(input.companyName),
      registrationNumber: String(input.registrationNumber),
      country: String(input.country),
      assuranceLevel,
      registry: {
        checked: false,
        source: null,
        status: "pending",
        checkedAt: null,
        registrationNumber: String(input.registrationNumber),
        companyName: String(input.companyName),
        country: String(input.country),
      },
      beneficialOwners,
      representation: {
        representatives,
        verified: Boolean(input.representationVerified),
      },
      linkedVerificationId: input.linkedVerificationId ?? null,
      status: "pending",
      decision: null,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("business_verification", record.id, "kyb.create", "created", ctx, {
      country: record.country,
      linkedVerificationId: record.linkedVerificationId ?? null,
      beneficialOwners: beneficialOwners.length,
      representatives: representatives.length,
    })
    await this.kernel.publish(TrustBusinessVerificationCreated, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      businessId: record.id,
      country: record.country,
      status: record.status,
    }, ctx)
    return record
  }

  async verifyRegistry(id: string, input: VerifyRegistryInput, ctx: TrustOperationContext = {}): Promise<BusinessVerification> {
    this.kernel.assertCapability("kyb")
    const current = await this.get(id, ctx)
    const allowed: RegistryCheck["status"][] = ["pending", "verified", "not-found", "mismatch", "unavailable"]
    if (!allowed.includes(input?.status)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "status", allowed})
    }
    const registry: RegistryCheck = {
      checked: input.status !== "pending",
      source: input.source ?? "registry",
      status: input.status,
      checkedAt: this.kernel.iso(),
      registrationNumber: input.registrationNumber ?? current.registrationNumber,
      companyName: input.companyName ?? current.companyName,
      country: input.country ?? current.country,
      ...(input.raw ? {raw: input.raw} : {}),
    }
    const updated = await this.kernel.adapter.businessVerifications.update(current.id, {
      registry,
      ...(input.status !== "verified" && current.status === "pending" ? {status: "in-review" as const} : {}),
    })
    await this.kernel.recordAudit("business_verification", current.id, "kyb.registry.checked", input.status, ctx, {
      source: registry.source,
      status: registry.status,
    })
    return updated!
  }

  async setBeneficialOwners(
    id: string,
    owners: BeneficialOwnerInput[],
    ctx: TrustOperationContext = {},
  ): Promise<BusinessVerification> {
    this.kernel.assertCapability("kyb")
    const current = await this.get(id, ctx)
    if (current.status === "approved" || current.status === "rejected") {
      throw new TrustError(TRUST_ERRORS.BUSINESS_ALREADY_DECIDED, {businessId: id})
    }
    const beneficialOwners = this.validateOwners(owners)
    const updated = await this.kernel.adapter.businessVerifications.update(current.id, {beneficialOwners})
    await this.kernel.recordAudit("business_verification", current.id, "kyb.beneficial-owners.updated", "updated", ctx, {
      count: beneficialOwners.length,
    })
    return updated!
  }

  async setRepresentation(
    id: string,
    input: {representatives: RepresentativeInput[]; verified?: boolean},
    ctx: TrustOperationContext = {},
  ): Promise<BusinessVerification> {
    this.kernel.assertCapability("kyb")
    const current = await this.get(id, ctx)
    if (current.status === "approved" || current.status === "rejected") {
      throw new TrustError(TRUST_ERRORS.BUSINESS_ALREADY_DECIDED, {businessId: id})
    }
    const representatives = this.mapRepresentatives(input?.representatives ?? [])
    const representation: Representation = {
      representatives,
      verified: Boolean(input?.verified),
    }
    const updated = await this.kernel.adapter.businessVerifications.update(current.id, {representation})
    await this.kernel.recordAudit("business_verification", current.id, "kyb.representation.updated", "updated", ctx, {
      count: representatives.length,
      verified: representation.verified,
    })
    return updated!
  }

  async decide(id: string, input: DecideBusinessVerificationInput, ctx: TrustOperationContext = {}): Promise<BusinessVerification> {
    this.kernel.assertCapability("kyb")
    const current = await this.get(id, ctx)
    if (current.status === "approved" || current.status === "rejected" || current.decision?.outcome === "approved" || current.decision?.outcome === "rejected") {
      throw new TrustError(TRUST_ERRORS.BUSINESS_ALREADY_DECIDED, {businessId: id})
    }
    if (!["approve", "reject", "review"].includes(String(input?.decision))) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "decision", allowed: ["approve", "reject", "review"]})
    }
    const config = this.kernel.config.kyb
    const reasons = [...(input.reasons ?? [])]
    if (input.reason) reasons.unshift(input.reason)
    const outcome = input.decision === "approve" ? "approved" : input.decision === "reject" ? "rejected" : "review"
    if (outcome === "approved") {
      if (!current.registry.checked || current.registry.status !== "verified") {
        throw new TrustError(TRUST_ERRORS.REGISTRY_NOT_VERIFIED, {businessId: id, registry: current.registry.status})
      }
      if (config.requireBeneficialOwners && current.beneficialOwners.length === 0) {
        throw new TrustError(TRUST_ERRORS.BENEFICIAL_OWNERS_REQUIRED, {businessId: id})
      }
      if (config.requireRepresentation && (current.representation.representatives.length === 0 || !current.representation.verified)) {
        throw new TrustError(TRUST_ERRORS.REPRESENTATION_REQUIRED, {businessId: id})
      }
    }
    const status = outcome === "approved" ? "approved" : outcome === "rejected" ? "rejected" : "in-review"
    const decision: VerificationDecision = {
      outcome,
      reason: input.reason,
      reasons,
      ...(input.score !== undefined ? {score: input.score} : {}),
      decidedBy: ctx.actorId ?? null,
      decidedAt: this.kernel.iso(),
      documentsReviewed: input.documentsReviewed ?? [],
      evidenceId: null,
    }
    const updated = await this.kernel.adapter.businessVerifications.update(current.id, {status, decision})
    await this.kernel.recordAudit("business_verification", current.id, "kyb.decide", outcome, ctx, {
      reason: input.reason ?? null,
      reasons,
      registryStatus: current.registry.status,
      status,
    })
    await this.kernel.publish(TrustBusinessVerificationDecided, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      businessId: current.id,
      decision: outcome,
      status,
    }, ctx)
    if (outcome === "review" && this.kernel.hooks.workflow?.startReview) {
      try {
        await this.kernel.hooks.workflow.startReview({
          resourceType: "business_verification",
          resourceId: current.id,
          reason: reasons.join("; "),
          tenantId: current.tenantId ?? null,
          actorId: ctx.actorId ?? null,
        })
      } catch {
        // Optional hook.
      }
    }
    return updated!
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<BusinessVerification> {
    this.kernel.assertCapability("kyb")
    return this.kernel.scopedFind(
      this.kernel.adapter.businessVerifications,
      id,
      ctx,
      TRUST_ERRORS.BUSINESS_NOT_FOUND,
    )
  }

  async list(
    filter: {status?: BusinessVerification["status"]; country?: string} = {},
    ctx: TrustOperationContext = {},
  ): Promise<BusinessVerification[]> {
    this.kernel.assertCapability("kyb")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<BusinessVerification> = {tenantId}
    if (filter.status) where.status = filter.status
    if (filter.country) where.country = filter.country
    return this.kernel.adapter.businessVerifications.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async evidence(id: string, ctx: TrustOperationContext = {}): Promise<BusinessEvidenceDossier> {
    const business = await this.get(id, ctx)
    const tenantId = this.kernel.tenantOf(ctx)
    const audits = await this.kernel.adapter.audits.findMany({
      resourceType: "business_verification",
      resourceId: business.id,
      tenantId,
    })
    return {
      business,
      registry: business.registry,
      beneficialOwners: business.beneficialOwners,
      representation: business.representation,
      linkedVerificationId: business.linkedVerificationId ?? null,
      audits: audits.sort((left, right) => left.at.localeCompare(right.at)),
      generatedAt: this.kernel.iso(),
    }
  }
}
