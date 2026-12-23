import "reflect-metadata"
import {Every, Hookable, Scheduler} from "raiton/framework"
import {Processor, QUEUE_PROCESSOR_METADATA} from "raiton/queues"
import type {ProcessorMetadataInterface} from "raiton/types"
import type {CapabilityId, TrustModuleConfig} from "./types.ts"
import {TrustRuntime} from "./kernel.ts"

export interface TrustJobDefinition {
  name: string
  capability: CapabilityId
  queue: string
  description: string
  deduplicationKey: string
  retry: {attempts: number; backoffMs: number}
  dlq: boolean
  timeoutMs: number
  schedule: string | null
  outbox: boolean
}

/**
 * Job descriptors consumed by the host Raiton queue. The module declares
 * names, deduplication keys, retries, DLQ and outbox semantics; it never
 * implements a second queue, scheduler or outbox.
 */
export const TRUST_JOBS: readonly TrustJobDefinition[] = [
  {
    name: "trust.identity.expire",
    capability: "kyc",
    queue: "trust",
    description: "Marque les vérifications d'identité expirées sans supprimer les preuves.",
    deduplicationKey: "trust:identity:expire:{tenantId}:{verificationId}",
    retry: {attempts: 3, backoffMs: 30_000},
    dlq: true,
    timeoutMs: 60_000,
    schedule: "0 * * * *",
    outbox: true,
  },
  {
    name: "trust.aml.rescreen",
    capability: "aml",
    queue: "trust",
    description: "Relance périodiquement le screening AML des sujets actifs.",
    deduplicationKey: "trust:aml:rescreen:{tenantId}:{screeningId}:{date}",
    retry: {attempts: 3, backoffMs: 15_000},
    dlq: true,
    timeoutMs: 300_000,
    schedule: "0 3 * * *",
    outbox: true,
  },
  {
    name: "trust.credential.expire",
    capability: "verifiable-credentials",
    queue: "trust",
    description: "Publie les événements d'expiration des credentials et met à jour les index.",
    deduplicationKey: "trust:credential:expire:{tenantId}:{credentialId}",
    retry: {attempts: 3, backoffMs: 30_000},
    dlq: true,
    timeoutMs: 60_000,
    schedule: "0 2 * * *",
    outbox: true,
  },
  {
    name: "trust.signature.remind",
    capability: "e-signature",
    queue: "trust",
    description: "Envoie les relances de signature aux signataires en attente.",
    deduplicationKey: "trust:signature:remind:{requestId}:{signerId}:{date}",
    retry: {attempts: 5, backoffMs: 60_000},
    dlq: true,
    timeoutMs: 120_000,
    schedule: "0 * * * *",
    outbox: true,
  },
  {
    name: "trust.timestamp.verify",
    capability: "timestamping",
    queue: "trust",
    description: "Revérifie les jetons d'horodatage périodiquement.",
    deduplicationKey: "trust:timestamp:verify:{tenantId}:{timestampId}",
    retry: {attempts: 3, backoffMs: 60_000},
    dlq: true,
    timeoutMs: 120_000,
    schedule: "0 1 * * *",
    outbox: false,
  },
  {
    name: "trust.wallet.reissue",
    capability: "wallet",
    queue: "trust",
    description: "Prépare la réémission des credentials d'un wallet révoqué ou compromis.",
    deduplicationKey: "trust:wallet:reissue:{tenantId}:{walletId}",
    retry: {attempts: 3, backoffMs: 60_000},
    dlq: true,
    timeoutMs: 120_000,
    schedule: null,
    outbox: true,
  },
  {
    name: "trust.audit.archive",
    capability: "foundation",
    queue: "trust",
    description: "Archive les preuves d'audit selon la politique de rétention.",
    deduplicationKey: "trust:audit:archive:{tenantId}:{date}",
    retry: {attempts: 3, backoffMs: 60_000},
    dlq: true,
    timeoutMs: 300_000,
    schedule: "0 5 * * *",
    outbox: false,
  },
]

export interface TrustJobPlan {
  jobs: TrustJobDefinition[]
  queues: string[]
  outbox: boolean
}

export function planTrustJobs(config: Pick<TrustModuleConfig, "capabilities">): TrustJobPlan {
  const enabled = new Set(config.capabilities)
  const jobs = TRUST_JOBS
    .filter(job => enabled.has(job.capability))
    .map(job => ({...job, retry: {...job.retry}}))
  return {
    jobs,
    queues: [...new Set(jobs.map(job => job.queue))],
    outbox: jobs.some(job => job.outbox),
  }
}

@Hookable()
@Scheduler({name: "raiton-trust-maintenance"})
export class TrustMaintenanceScheduler {
  @Every("1h", {name: "trust:maintenance"})
  async maintenance(): Promise<void> {
    const kernel = TrustRuntime.current
    if (!kernel) return
    if (kernel.config.capabilities.includes("proof-of-personhood")) {
      const challenges = await kernel.adapter.personhoodChallenges.findMany({used: false})
      const now = kernel.now()
      for (const challenge of challenges) {
        if (Date.parse(challenge.expiresAt) <= now) {
          await kernel.adapter.personhoodChallenges.update(challenge.id, {used: true})
        }
      }
    }
  }
}

function ProcessCompat(name: string) {
  return (target: any, propertyKey: string): void => {
    const construct = target.constructor
    let metadata = Reflect.getMetadata(QUEUE_PROCESSOR_METADATA, construct) as ProcessorMetadataInterface | undefined
    if (!metadata) {
      metadata = {name: construct.name, queue: "default", processes: [], events: []}
      Reflect.defineMetadata(QUEUE_PROCESSOR_METADATA, metadata, construct)
      Reflect.defineMetadata(QUEUE_PROCESSOR_METADATA, metadata, target)
    }
    metadata.processes.push({name, propertyKey, options: {}})
  }
}

@Hookable()
@Processor("trust", {concurrency: 5, timeoutMs: 30_000})
export class TrustJobProcessor {
  @ProcessCompat("signature-remind")
  async remind(job: any): Promise<void> {
    const kernel = TrustRuntime.current
    if (!kernel || !kernel.config.capabilities.includes("e-signature")) return
    const requestId = job?.data?.requestId
    if (!requestId) return
    const request = await kernel.eSignature.getRequest(requestId, {
      tenantId: job?.data?.tenantId ?? null,
      actorId: job?.data?.actorId ?? "system",
    })
    if (request.status !== "pending" && request.status !== "in-progress") return
    for (const signer of request.signers.filter(item => item.status === "pending")) {
      if (!kernel.hooks.notify?.send) break
      await kernel.hooks.notify.send({
        channel: "email",
        recipient: signer.email ?? signer.id,
        template: "signature.reminder",
        data: {requestId: request.id, signerId: signer.id},
        tenantId: request.tenantId ?? null,
      })
    }
  }

  @ProcessCompat("credential-verify")
  async verifyCredential(job: any): Promise<void> {
    const kernel = TrustRuntime.current
    if (!kernel || !kernel.config.capabilities.includes("verifiable-credentials")) return
    if (!job?.data?.credentialId) return
    await kernel.verifiableCredentials.verifyCredential(job.data.credentialId, {
      tenantId: job?.data?.tenantId ?? null,
      actorId: job?.data?.actorId ?? "system",
    })
  }
}

export const TRUST_QUEUE_NAMES = ["trust"] as const
