import {defineEvent, t} from "raiton/contracts"

const envelope = {
  eventId: t.string(),
  occurredAt: t.string(),
  tenantId: t.optional(t.string()),
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

export const TrustInstallationCompleted = defineEvent({
  name: "trust.installation.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    capabilities: t.array(t.string()),
    adapter: t.string(),
  }),
})

export const TrustStarted = defineEvent({
  name: "trust.started",
  version: 1,
  payload: t.object({
    ...envelope,
    capabilities: t.array(t.string()),
    adapter: t.string(),
  }),
})

export const TrustVerificationCreated = defineEvent({
  name: "trust.identity.verification.created",
  version: 1,
  payload: t.object({
    ...envelope,
    verificationId: t.string(),
    subjectId: t.string(),
    assuranceLevel: t.string(),
    status: t.string(),
  }),
})

export const TrustVerificationDecided = defineEvent({
  name: "trust.identity.verification.decided",
  version: 1,
  payload: t.object({
    ...envelope,
    verificationId: t.string(),
    decision: t.string(),
    status: t.string(),
    score: t.optional(t.number()),
  }),
})

export const TrustBusinessVerificationCreated = defineEvent({
  name: "trust.business.verification.created",
  version: 1,
  payload: t.object({
    ...envelope,
    businessId: t.string(),
    country: t.string(),
    status: t.string(),
  }),
})

export const TrustBusinessVerificationDecided = defineEvent({
  name: "trust.business.verification.decided",
  version: 1,
  payload: t.object({
    ...envelope,
    businessId: t.string(),
    decision: t.string(),
    status: t.string(),
  }),
})

export const TrustScreeningCompleted = defineEvent({
  name: "trust.screening.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    screeningId: t.string(),
    subjectId: t.optional(t.string()),
    score: t.number(),
    riskLevel: t.string(),
    decision: t.string(),
    matches: t.number(),
  }),
})

export const TrustScreeningReviewed = defineEvent({
  name: "trust.screening.reviewed",
  version: 1,
  payload: t.object({
    ...envelope,
    screeningId: t.string(),
    resolution: t.string(),
    decision: t.string(),
    reason: t.string(),
  }),
})

export const TrustIdentityProofingCompleted = defineEvent({
  name: "trust.identity.proofing.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    proofingId: t.string(),
    subjectId: t.string(),
    requestedLevel: t.string(),
    achievedLevel: t.string(),
    status: t.string(),
  }),
})

export const TrustCredentialIssued = defineEvent({
  name: "trust.credential.issued",
  version: 1,
  payload: t.object({
    ...envelope,
    credentialId: t.string(),
    format: t.string(),
    schema: t.string(),
    issuer: t.string(),
    subjectId: t.string(),
    expiresAt: t.optional(t.string()),
  }),
})

export const TrustCredentialPresented = defineEvent({
  name: "trust.credential.presented",
  version: 1,
  payload: t.object({
    ...envelope,
    presentationId: t.string(),
    credentialId: t.string(),
    verifier: t.string(),
    format: t.string(),
    disclosedCount: t.number(),
    hiddenCount: t.number(),
  }),
})

export const TrustCredentialVerified = defineEvent({
  name: "trust.credential.verified",
  version: 1,
  payload: t.object({
    ...envelope,
    presentationId: t.string(),
    credentialId: t.string(),
    verifier: t.string(),
    valid: t.boolean(),
  }),
})

export const TrustCredentialRevoked = defineEvent({
  name: "trust.credential.revoked",
  version: 1,
  payload: t.object({
    ...envelope,
    credentialId: t.string(),
    revocationId: t.string(),
    reason: t.string(),
  }),
})

export const TrustSignatureRequested = defineEvent({
  name: "trust.signature.requested",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    level: t.string(),
    signers: t.number(),
    deadlineAt: t.optional(t.string()),
  }),
})

export const TrustSignatureSigned = defineEvent({
  name: "trust.signature.signed",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    signatureId: t.string(),
    signerId: t.string(),
    requestStatus: t.string(),
    timestamped: t.boolean(),
  }),
})

export const TrustSignatureCompleted = defineEvent({
  name: "trust.signature.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    envelopeId: t.string(),
    complete: t.boolean(),
  }),
})

export const TrustSignatureDeclined = defineEvent({
  name: "trust.signature.declined",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    signerId: t.string(),
    reason: t.string(),
  }),
})

export const TrustSignatureCancelled = defineEvent({
  name: "trust.signature.cancelled",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    reason: t.string(),
  }),
})

export const TrustTimestampIssued = defineEvent({
  name: "trust.timestamp.issued",
  version: 1,
  payload: t.object({
    ...envelope,
    timestampId: t.string(),
    hash: t.string(),
    authority: t.string(),
    issuedAt: t.string(),
  }),
})

export const TrustPersonhoodIssued = defineEvent({
  name: "trust.personhood.issued",
  version: 1,
  payload: t.object({
    ...envelope,
    proofId: t.string(),
    subjectHash: t.string(),
    status: t.string(),
  }),
})

export const TrustWalletCreated = defineEvent({
  name: "trust.wallet.created",
  version: 1,
  payload: t.object({
    ...envelope,
    walletId: t.string(),
    status: t.string(),
  }),
})

export const TrustAuditRecorded = defineEvent({
  name: "trust.audit.recorded",
  version: 1,
  payload: t.object({
    ...envelope,
    auditId: t.string(),
    resourceType: t.string(),
    resourceId: t.string(),
    action: t.string(),
    decision: t.string(),
  }),
})

export const TRUST_EVENTS = {
  InstallationCompleted: TrustInstallationCompleted,
  Started: TrustStarted,
  VerificationCreated: TrustVerificationCreated,
  VerificationDecided: TrustVerificationDecided,
  BusinessVerificationCreated: TrustBusinessVerificationCreated,
  BusinessVerificationDecided: TrustBusinessVerificationDecided,
  ScreeningCompleted: TrustScreeningCompleted,
  ScreeningReviewed: TrustScreeningReviewed,
  IdentityProofingCompleted: TrustIdentityProofingCompleted,
  CredentialIssued: TrustCredentialIssued,
  CredentialPresented: TrustCredentialPresented,
  CredentialVerified: TrustCredentialVerified,
  CredentialRevoked: TrustCredentialRevoked,
  SignatureRequested: TrustSignatureRequested,
  SignatureSigned: TrustSignatureSigned,
  SignatureCompleted: TrustSignatureCompleted,
  SignatureDeclined: TrustSignatureDeclined,
  SignatureCancelled: TrustSignatureCancelled,
  TimestampIssued: TrustTimestampIssued,
  PersonhoodIssued: TrustPersonhoodIssued,
  WalletCreated: TrustWalletCreated,
  AuditRecorded: TrustAuditRecorded,
} as const

export interface PublishedTrustEvent {
  name: string
  version: number
  occurredAt: string
  payload: Record<string, unknown>
  metadata: {
    actorId?: string | null
    tenantId?: string | null
    correlationId?: string | null
  }
}

export type TrustEventListener = (event: PublishedTrustEvent) => void | Promise<void>

/**
 * Lifecycle event publisher. It publishes typed, timestamped envelopes to
 * local subscribers and never fails when no listener is registered. An
 * optional host publisher (for example Raiton's EventBus) receives the same
 * contract definition and payload.
 */
export class TrustEventPublisher {
  private readonly listeners = new Set<TrustEventListener>()
  private readonly history: PublishedTrustEvent[] = []
  private host?: (definition: any, payload: any, metadata: any) => Promise<unknown>

  constructor(host?: (definition: any, payload: any, metadata: any) => Promise<unknown>) {
    this.host = host
  }

  setHost(host: ((definition: any, payload: any, metadata: any) => Promise<unknown>) | undefined): this {
    this.host = host
    return this
  }

  on(listener: TrustEventListener): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  published(): PublishedTrustEvent[] {
    return this.history.map(event => structuredClone(event))
  }

  async publish(
    definition: {name: string; version?: number},
    payload: Record<string, unknown>,
    metadata: {actorId?: string | null; tenantId?: string | null; correlationId?: string | null} = {},
  ): Promise<PublishedTrustEvent> {
    const occurredAt = typeof payload.occurredAt === "string" ? payload.occurredAt : new Date().toISOString()
    const event: PublishedTrustEvent = {
      name: definition.name,
      version: definition.version ?? 1,
      occurredAt,
      payload: sanitizeSecrets({...payload, occurredAt}),
      metadata: {...metadata},
    }
    this.history.push(event)
    for (const listener of this.listeners) {
      try {
        await listener(event)
      } catch {
        // A failing consumer never breaks the trust transition.
      }
    }
    if (this.host) {
      try {
        await this.host(definition, event.payload, metadata)
      } catch {
        // The host bus outage is retried by the host; local consistency remains.
      }
    }
    return event
  }
}

const SECRET_KEY = /pass(word)?|secret|pin|api[-_]?key|authorization|cookie|private[-_]?key|mnemonic|seed|access[-_]?token|refresh[-_]?token|signing[-_]?key|encryption[-_]?key|raw[-_]?key|^credential$/i

export function sanitizeSecrets<T>(value: T): T {
  if (value === null || value === undefined) return value
  if (Array.isArray(value)) return value.map(item => sanitizeSecrets(item)) as unknown as T
  if (typeof value !== "object") return value
  const output: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_KEY.test(key)) output[key] = "[redacted]"
    else output[key] = sanitizeSecrets(entry)
  }
  return output as T
}

const PII_KEY = /^(fullName|email|phone|dateOfBirth|address|number|numberMasked|documentNumber|taxId|iban|ssn|selfie|biometric|rawIdentity|name)$/i

/** Mask personal data before it enters logs, events or audit metadata. */
export function maskPii<T>(value: T): T {
  if (value === null || value === undefined) return value
  if (Array.isArray(value)) return value.map(item => maskPii(item)) as unknown as T
  if (typeof value !== "object") return value
  const output: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (PII_KEY.test(key) && (typeof entry === "string" || typeof entry === "number")) {
      output[key] = "[masked]"
    } else {
      output[key] = maskPii(entry)
    }
  }
  return output as T
}
