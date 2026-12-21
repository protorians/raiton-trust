import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import {
  type ScreeningListEntry,
  type ScreeningMatch,
  type ScreeningResult,
  type ScreeningReview,
  type ScreeningSubject,
  type TrustAudit,
  type TrustOperationContext,
} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import {TrustScreeningCompleted, TrustScreeningReviewed} from "../events.ts"
import {normalizeText} from "./shared.ts"

export interface ScreenSubjectInput {
  subject: ScreeningSubject
  lists?: string[]
  verificationId?: string | null
  provider?: string
  metadata?: Record<string, unknown>
}

export interface ReviewScreeningInput {
  resolution: "false-positive" | "confirmed"
  reason: string
}

export interface ScreeningEvidenceDossier {
  screening: ScreeningResult
  lists: string[]
  matches: ScreeningMatch[]
  review: ScreeningReview | null
  audits: TrustAudit[]
  generatedAt: string
}

function nameScore(candidate: string, target: string): number {
  const left = normalizeText(candidate)
  const right = normalizeText(target)
  if (!left || !right) return 0
  if (left === right) return 100
  const leftTokens = new Set(left.split(" ").filter(Boolean))
  const rightTokens = new Set(right.split(" ").filter(Boolean))
  if (leftTokens.size === 0 || rightTokens.size === 0) return 0
  let intersection = 0
  for (const token of leftTokens) if (rightTokens.has(token)) intersection += 1
  const union = new Set([...leftTokens, ...rightTokens]).size
  return Math.round((intersection / union) * 100)
}

function matchScore(subject: ScreeningSubject, entry: ScreeningListEntry): {score: number; matchedFields: string[]} {
  let score = 0
  let matchedName = ""
  const primary = nameScore(subject.name, entry.name)
  if (primary > score) {
    score = primary
    matchedName = entry.name
  }
  for (const alias of subject.aliases ?? []) {
    for (const target of [entry.name, ...(entry.aliases ?? [])]) {
      const candidate = nameScore(alias, target)
      if (candidate > score) {
        score = candidate
        matchedName = target
      }
    }
  }
  for (const alias of entry.aliases ?? []) {
    const candidate = nameScore(subject.name, alias)
    if (candidate > score) {
      score = candidate
      matchedName = alias
    }
  }
  const matchedFields: string[] = []
  if (matchedName) matchedFields.push("name")
  if (subject.dateOfBirth && entry.dateOfBirth && subject.dateOfBirth === entry.dateOfBirth) {
    matchedFields.push("dateOfBirth")
    score = Math.min(100, score + 5)
  }
  if (subject.country && entry.country && subject.country.toUpperCase() === entry.country.toUpperCase()) {
    matchedFields.push("country")
  }
  if (subject.type && entry.type && subject.type === entry.type) matchedFields.push("type")
  return {score, matchedFields}
}

export class AmlService {
  constructor(private readonly kernel: TrustKernel) {}

  private async providerMatches(
    subject: ScreeningSubject,
    lists: string[],
    ctx: TrustOperationContext,
  ): Promise<ScreeningMatch[] | null> {
    const hook = this.kernel.hooks.aml?.screen
    if (!hook) return null
    let result: ScreeningMatch[] | null
    try {
      result = await hook({subject, lists, tenantId: this.kernel.tenantOf(ctx)})
    } catch (error) {
      throw new TrustError(TRUST_ERRORS.SCREENING_PROVIDER_UNAVAILABLE, {
        message: error instanceof Error ? error.message : String(error),
        hint: "Réessayez selon la politique de retry; aucun succès n'est simulé.",
      })
    }
    if (result === null || result === undefined) return null
    if (!Array.isArray(result)) {
      throw new TrustError(TRUST_ERRORS.SCREENING_PROVIDER_UNAVAILABLE, {
        reason: "invalid-provider-response",
        hint: "Le fournisseur AML doit retourner une liste de correspondances.",
      })
    }
    return result.map(match => ({
      list: String(match.list ?? "provider"),
      entryId: String(match.entryId ?? "provider"),
      name: String(match.name ?? ""),
      score: Math.max(0, Math.min(100, Math.round(Number(match.score ?? 0)))),
      matchedFields: Array.isArray(match.matchedFields) ? match.matchedFields.map(String) : ["name"],
      ...(match.aliases ? {aliases: match.aliases.map(String)} : {}),
    }))
  }

  async screen(input: ScreenSubjectInput, ctx: TrustOperationContext = {}): Promise<ScreeningResult> {
    this.kernel.assertCapability("aml")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.subject?.name || !String(input.subject.name).trim()) {
      throw new TrustError(TRUST_ERRORS.SCREENING_INVALID, {field: "subject.name"})
    }
    const lists = input.lists?.length ? input.lists.map(String) : [...this.kernel.config.aml.lists]
    if (lists.length === 0) {
      throw new TrustError(TRUST_ERRORS.SCREENING_INVALID, {field: "lists", hint: "Déclarez au moins une liste AML."})
    }
    const provider = await this.providerMatches(input.subject, lists, ctx)
    let matches: ScreeningMatch[]
    if (provider !== null) {
      matches = provider
    } else {
      matches = []
      for (const entry of this.kernel.config.aml.entries ?? []) {
        if (!lists.includes(entry.list)) continue
        const {score, matchedFields} = matchScore(input.subject, entry)
        if (score >= this.kernel.config.aml.reviewThreshold) {
          matches.push({
            list: entry.list,
            entryId: entry.id,
            name: entry.name,
            score,
            matchedFields,
            ...(entry.aliases ? {aliases: entry.aliases} : {}),
          })
        }
      }
    }
    matches.sort((left, right) => right.score - left.score || left.name.localeCompare(right.name))
    const score = matches.reduce((max, match) => Math.max(max, match.score), 0)
    const {reviewThreshold, blockThreshold} = this.kernel.config.aml
    const riskLevel: ScreeningResult["riskLevel"] = score >= blockThreshold ? "high" : score >= reviewThreshold ? "medium" : "low"
    const status: ScreeningResult["status"] = score >= reviewThreshold ? "potential-match" : "clear"
    const decision: ScreeningResult["decision"] = score >= blockThreshold ? "block" : score >= reviewThreshold ? "escalate" : "clear"
    const record = await this.kernel.adapter.screeningResults.create({
      subjectId: input.subject.subjectId ?? input.verificationId ?? null,
      verificationId: input.verificationId ?? null,
      subject: {
        name: String(input.subject.name),
        ...(input.subject.aliases ? {aliases: input.subject.aliases.map(String)} : {}),
        ...(input.subject.dateOfBirth ? {dateOfBirth: input.subject.dateOfBirth} : {}),
        ...(input.subject.country ? {country: input.subject.country} : {}),
        ...(input.subject.type ? {type: input.subject.type} : {}),
      },
      lists,
      matches,
      score,
      riskLevel,
      status,
      decision,
      review: null,
      provider: provider !== null ? "hook" : input.provider ?? "deterministic",
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("screening", record.id, "aml.screen", decision, ctx, {
      lists,
      score,
      riskLevel,
      matches: matches.length,
      status,
    })
    await this.kernel.publish(TrustScreeningCompleted, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      screeningId: record.id,
      ...(record.subjectId ? {subjectId: record.subjectId} : {}),
      score,
      riskLevel,
      decision,
      matches: matches.length,
    }, ctx)
    return record
  }

  async review(id: string, input: ReviewScreeningInput, ctx: TrustOperationContext = {}): Promise<ScreeningResult> {
    this.kernel.assertCapability("aml")
    const current = await this.get(id, ctx)
    if (current.review) {
      throw new TrustError(TRUST_ERRORS.SCREENING_ALREADY_REVIEWED, {screeningId: id})
    }
    if (!["false-positive", "confirmed"].includes(String(input?.resolution))) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "resolution", allowed: ["false-positive", "confirmed"]})
    }
    if (!input.reason || !String(input.reason).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "reason", hint: "Justifiez la résolution du screening."})
    }
    const review: ScreeningReview = {
      resolution: input.resolution,
      reason: String(input.reason).trim(),
      reviewedBy: ctx.actorId ?? null,
      reviewedAt: this.kernel.iso(),
    }
    const decision = input.resolution === "false-positive" ? "clear" : "block"
    const status: ScreeningResult["status"] = input.resolution === "false-positive" ? "false-positive" : "confirmed-match"
    const updated = await this.kernel.adapter.screeningResults.update(current.id, {review, decision, status})
    await this.kernel.recordAudit("screening", current.id, "aml.review", input.resolution, ctx, {
      reason: review.reason,
      previousDecision: current.decision,
      newDecision: decision,
      reviewedBy: review.reviewedBy,
    })
    await this.kernel.publish(TrustScreeningReviewed, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      screeningId: current.id,
      resolution: input.resolution,
      decision,
      reason: review.reason,
    }, ctx)
    return updated!
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<ScreeningResult> {
    this.kernel.assertCapability("aml")
    return this.kernel.scopedFind(
      this.kernel.adapter.screeningResults,
      id,
      ctx,
      TRUST_ERRORS.SCREENING_NOT_FOUND,
    )
  }

  async list(
    filter: {status?: ScreeningResult["status"]; subjectId?: string} = {},
    ctx: TrustOperationContext = {},
  ): Promise<ScreeningResult[]> {
    this.kernel.assertCapability("aml")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<ScreeningResult> = {tenantId}
    if (filter.status) where.status = filter.status
    if (filter.subjectId) where.subjectId = filter.subjectId
    return this.kernel.adapter.screeningResults.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async evidence(id: string, ctx: TrustOperationContext = {}): Promise<ScreeningEvidenceDossier> {
    const screening = await this.get(id, ctx)
    const tenantId = this.kernel.tenantOf(ctx)
    const audits = await this.kernel.adapter.audits.findMany({
      resourceType: "screening",
      resourceId: screening.id,
      tenantId,
    })
    return {
      screening,
      lists: screening.lists,
      matches: screening.matches,
      review: screening.review ?? null,
      audits: audits.sort((left, right) => left.at.localeCompare(right.at)),
      generatedAt: this.kernel.iso(),
    }
  }
}
