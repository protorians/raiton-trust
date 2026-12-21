import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import {
  normalizeCapability,
  resolveCapabilities,
  resolveTrustConfig,
  validateCapabilityComposition,
  validateTrustSecrets,
} from "./config.ts"
import {MemoryTrustAdapter, validateTrustAdapter} from "./adapters/memory.ts"
import {TRUST_ERRORS, TrustError, type TrustErrorDefinition} from "./errors.ts"
import * as eventsModule from "./events.ts"
import {maskPii, sanitizeSecrets, TrustEventPublisher, type PublishedTrustEvent, type TrustEventListener} from "./events.ts"
import {canonicalize} from "./services/shared.ts"
import {KycService} from "./services/kyc.ts"
import {KybService} from "./services/kyb.ts"
import {AmlService} from "./services/aml.ts"
import {IdentityProofingService} from "./services/identity-proofing.ts"
import {VerifiableCredentialsService} from "./services/credentials.ts"
import {TimestampingService} from "./services/timestamping.ts"
import {ESignatureService} from "./services/e-signature.ts"
import {PersonhoodService} from "./services/personhood.ts"
import {WalletService} from "./services/wallet.ts"
import type {
  BaseRecord,
  CapabilityId,
  Repository,
  TrustAdapter,
  TrustAudit,
  TrustEvidenceEntry,
  TrustHealthCheck,
  TrustHealthReport,
  TrustHooks,
  TrustModuleConfig,
  TrustModuleConfigInput,
  TrustOperationContext,
} from "./types.ts"

let providedAdapter: TrustAdapter | (() => TrustAdapter) | null = null
let lastKernel: TrustKernel | null = null

export function setTrustAdapter(adapter: TrustAdapter | (() => TrustAdapter) | null): void {
  providedAdapter = adapter
}

export function getTrustAdapter(): TrustAdapter {
  if (!providedAdapter) return new MemoryTrustAdapter()
  return typeof providedAdapter === "function" ? providedAdapter() : providedAdapter
}

export function getTrustKernel(): TrustKernel | null {
  return lastKernel
}

export function pendingTrustMigrations(config: TrustModuleConfig, workdir = process.cwd()): string[] {
  const orm = config.persistence.orm
  if (!orm) return []
  const manifestPath = path.join(workdir, config.persistence.manifest)
  if (!fs.existsSync(manifestPath)) return [`${orm}:initial`]
  try {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"))
    const capabilities = Array.isArray(manifest?.capabilities) ? manifest.capabilities : []
    return config.capabilities
      .filter(capability => !capabilities.includes(capability))
      .map(capability => `${orm}:${capability}`)
  } catch {
    return [`${orm}:manifest-invalid`]
  }
}

function isResolvedConfig(value: unknown): value is TrustModuleConfig {
  const candidate = value as TrustModuleConfig | undefined
  return Boolean(
    candidate
    && Array.isArray(candidate.capabilities)
    && candidate.kyc
    && candidate.kyb
    && candidate.aml
    && candidate.identityProofing
    && candidate.verifiableCredentials
    && candidate.eSignature
    && candidate.timestamping
    && candidate.proofOfPersonhood
    && candidate.wallet
    && candidate.persistence
    && candidate.secrets,
  )
}

function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left)
  const b = Buffer.from(right)
  if (a.length !== b.length) return false
  try {
    return crypto.timingSafeEqual(a, b)
  } catch {
    return false
  }
}

export interface TrustKernelOptions {
  adapter?: TrustAdapter
  now?: () => number
  validateSecrets?: boolean
  hooks?: TrustHooks
}

export class TrustKernel {
  readonly config: TrustModuleConfig
  readonly adapter: TrustAdapter
  readonly events: TrustEventPublisher
  readonly hooks: TrustHooks
  readonly eventsModule = eventsModule
  readonly kyc: KycService
  readonly kyb: KybService
  readonly aml: AmlService
  readonly identityProofing: IdentityProofingService
  readonly verifiableCredentials: VerifiableCredentialsService
  readonly eSignature: ESignatureService
  readonly timestamping: TimestampingService
  readonly personhood: PersonhoodService
  readonly wallet: WalletService

  private readonly clock: () => number
  private readonly namedListeners = new Map<string, Set<TrustEventListener>>()

  constructor(
    config: TrustModuleConfig,
    adapter: TrustAdapter,
    clock: () => number = () => Date.now(),
    hooks: TrustHooks = {},
  ) {
    validateTrustAdapter(adapter)
    const capabilities = resolveCapabilities(config.capabilities)
    validateCapabilityComposition({...config, capabilities})
    const supported = new Set<string>()
    for (const capability of adapter.capabilities) {
      try {
        supported.add(normalizeCapability(capability))
      } catch {
        supported.add(String(capability))
      }
    }
    const missingCapabilities = capabilities.filter(capability => !supported.has(capability))
    if (missingCapabilities.length) {
      throw new TrustError(TRUST_ERRORS.ADAPTER_INCOMPLETE, {
        adapter: adapter.name,
        missingCapabilities,
        supported: adapter.capabilities,
        hint: "Activez uniquement les capacités prises en charge ou régénérez l'adaptateur.",
      })
    }
    this.config = {...config, capabilities}
    this.adapter = adapter
    this.clock = clock
    this.hooks = hooks
    this.events = new TrustEventPublisher()
    this.kyc = new KycService(this)
    this.kyb = new KybService(this)
    this.aml = new AmlService(this)
    this.identityProofing = new IdentityProofingService(this)
    this.timestamping = new TimestampingService(this)
    this.verifiableCredentials = new VerifiableCredentialsService(this)
    this.eSignature = new ESignatureService(this)
    this.personhood = new PersonhoodService(this)
    this.wallet = new WalletService(this)
  }

  now(): number {
    return this.clock()
  }

  iso(at?: number): string {
    return new Date(at ?? this.now()).toISOString()
  }

  /** Effective tenant boundary. Mono-tenant installations store tenantId = null. */
  tenantOf(ctx: TrustOperationContext = {}): string | null {
    if (!this.config.multiTenant) return null
    if (!ctx.tenantId) {
      throw new TrustError(TRUST_ERRORS.TENANT_REQUIRED, {
        hint: "Le mode multi-tenant exige un tenant résolu côté serveur.",
      })
    }
    return String(ctx.tenantId)
  }

  assertCapability(capability: CapabilityId): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new TrustError(TRUST_ERRORS.CAPABILITY_DISABLED, {
        capability,
        active: this.config.capabilities,
        hint: "Activez la capacité dans la configuration ou via `raiton trust init`.",
      })
    }
  }

  async scopedFind<T extends BaseRecord>(
    repository: Repository<T>,
    id: string,
    ctx: TrustOperationContext,
    notFound: TrustErrorDefinition,
  ): Promise<T> {
    const tenantId = this.tenantOf(ctx)
    if (!id) throw new TrustError(notFound, {id})
    const record = await repository.findById(id)
    if (!record) throw new TrustError(notFound, {id})
    if (this.config.multiTenant && (record.tenantId ?? null) !== tenantId) {
      throw new TrustError(notFound, {id})
    }
    return record
  }

  on(name: string, listener: TrustEventListener): () => void {
    const listeners = this.namedListeners.get(name) ?? new Set<TrustEventListener>()
    listeners.add(listener)
    this.namedListeners.set(name, listeners)
    return () => listeners.delete(listener)
  }

  onAny(listener: TrustEventListener): () => void {
    return this.events.on(listener)
  }

  registerHooks(hooks: TrustHooks): void {
    if (hooks.vault) this.hooks.vault = {...this.hooks.vault, ...hooks.vault}
    if (hooks.compliance) this.hooks.compliance = {...this.hooks.compliance, ...hooks.compliance}
    if (hooks.notify) this.hooks.notify = {...this.hooks.notify, ...hooks.notify}
    if (hooks.workflow) this.hooks.workflow = {...this.hooks.workflow, ...hooks.workflow}
    if (hooks.aml) this.hooks.aml = {...this.hooks.aml, ...hooks.aml}
    if (hooks.timestamping) this.hooks.timestamping = {...this.hooks.timestamping, ...hooks.timestamping}
  }

  async publish(
    definition: {name: string; version?: number},
    payload: Record<string, unknown>,
    ctx: TrustOperationContext = {},
  ): Promise<PublishedTrustEvent> {
    const event = await this.events.publish(definition, {
      eventId: typeof payload.eventId === "string" ? payload.eventId : crypto.randomUUID(),
      occurredAt: typeof payload.occurredAt === "string" ? payload.occurredAt : this.iso(),
      ...payload,
      tenantId: (payload.tenantId as string | undefined) ?? ctx.tenantId ?? undefined,
      actorId: (payload.actorId as string | undefined) ?? ctx.actorId ?? undefined,
      correlationId: (payload.correlationId as string | undefined) ?? ctx.correlationId ?? undefined,
    }, {
      actorId: ctx.actorId ?? null,
      tenantId: ctx.tenantId ?? null,
      correlationId: ctx.correlationId ?? null,
    })
    for (const listener of this.namedListeners.get(event.name) ?? []) {
      try {
        await listener(event)
      } catch {
        // A failing listener never breaks the trust transition.
      }
    }
    return event
  }

  async recordAudit(
    resourceType: string,
    resourceId: string,
    action: string,
    decision: string,
    ctx: TrustOperationContext = {},
    metadata?: Record<string, unknown>,
  ): Promise<TrustAudit> {
    const tenantId = this.tenantOf(ctx)
    const safeMetadata = metadata
      ? sanitizeSecrets(maskPii(metadata)) as Record<string, unknown>
      : undefined
    const audit = await this.adapter.audits.create({
      actorId: ctx.actorId ?? null,
      tenantId,
      resourceType,
      resourceId,
      action,
      decision,
      correlationId: ctx.correlationId ?? ctx.requestId ?? null,
      at: this.iso(),
      metadata: safeMetadata,
    })
    await this.publish(eventsModule.TrustAuditRecorded, {
      eventId: crypto.randomUUID(),
      occurredAt: this.iso(),
      auditId: audit.id,
      resourceType,
      resourceId,
      action,
      decision,
    }, ctx)
    if (this.hooks.compliance?.evidence) {
      const entry: TrustEvidenceEntry = {
        resourceType,
        resourceId,
        action,
        decision,
        actorId: audit.actorId ?? null,
        tenantId: audit.tenantId ?? null,
        correlationId: audit.correlationId ?? null,
        metadata: audit.metadata,
      }
      try {
        await this.hooks.compliance.evidence(entry)
      } catch {
        // Compliance hook failures are observable by the host; the transition remains consistent.
      }
    }
    return audit
  }

  async encryptField(
    value: unknown,
    purpose: string,
    ctx: TrustOperationContext = {},
  ): Promise<{encrypted: boolean; value: unknown}> {
    if (!this.hooks.vault?.encrypt) return {encrypted: false, value}
    return {
      encrypted: true,
      value: await this.hooks.vault.encrypt(value, {tenantId: this.config.multiTenant ? ctx.tenantId ?? null : null, purpose}),
    }
  }

  async decryptField(
    value: unknown,
    purpose: string,
    ctx: TrustOperationContext = {},
  ): Promise<unknown> {
    if (!this.hooks.vault?.decrypt) return value
    return this.hooks.vault.decrypt(value, {tenantId: this.config.multiTenant ? ctx.tenantId ?? null : null, purpose})
  }

  private signingSecret(): string {
    return process.env[this.config.secrets.signingKeyEnv] || "raiton-trust-insecure-test-key"
  }

  hmacHex(value: string, purpose: string): string {
    return crypto.createHmac("sha256", this.signingSecret()).update(purpose).update(":").update(value).digest("hex")
  }

  async sign(
    payload: unknown,
    purpose: string,
    ctx: TrustOperationContext = {},
  ): Promise<{signature: string; algorithm: string; verificationMethod: string}> {
    if (this.hooks.vault?.sign) {
      const signature = await this.hooks.vault.sign(payload, {
        tenantId: this.config.multiTenant ? ctx.tenantId ?? null : null,
        purpose,
      })
      if (typeof signature !== "string" || !signature) {
        throw new TrustError(TRUST_ERRORS.PROOF_INVALID, {purpose, hint: "Le hook vault a retourné une signature vide."})
      }
      return {signature, algorithm: "vault", verificationMethod: "vault"}
    }
    const signature = crypto
      .createHmac("sha256", this.signingSecret())
      .update(`${purpose}:${canonicalize(payload)}`)
      .digest("hex")
    return {signature, algorithm: "HS256", verificationMethod: "hmac-sha256:trust-signing-key"}
  }

  async verify(
    payload: unknown,
    signature: string,
    purpose: string,
    ctx: TrustOperationContext = {},
    verificationMethod?: string,
  ): Promise<boolean> {
    if (typeof signature !== "string" || !signature) return false
    const tenantId = this.config.multiTenant ? ctx.tenantId ?? null : null
    const method = verificationMethod ?? (this.hooks.vault?.sign || this.hooks.vault?.verify ? "vault" : "hmac-sha256:trust-signing-key")
    if (method === "vault" || method.startsWith("vault:")) {
      if (this.hooks.vault?.verify) {
        try {
          return Boolean(await this.hooks.vault.verify(payload, signature, {tenantId, purpose}))
        } catch {
          return false
        }
      }
      if (this.hooks.vault?.sign) {
        try {
          const candidate = await this.hooks.vault.sign(payload, {tenantId, purpose})
          return typeof candidate === "string" && safeEqual(candidate, signature)
        } catch {
          return false
        }
      }
      return false
    }
    const expected = crypto
      .createHmac("sha256", this.signingSecret())
      .update(`${purpose}:${canonicalize(payload)}`)
      .digest("hex")
    return safeEqual(expected, signature)
  }

  async health(options: {workdir?: string} = {}): Promise<TrustHealthReport> {
    const checks: TrustHealthCheck[] = []
    checks.push({name: "adapter", status: "pass", message: `Adaptateur ${this.adapter.name} (${this.adapter.version})`})
    const supported = new Set<string>()
    for (const capability of this.adapter.capabilities) {
      try {
        supported.add(normalizeCapability(capability))
      } catch {
        supported.add(String(capability))
      }
    }
    for (const capability of this.config.capabilities) {
      if (!supported.has(capability)) {
        checks.push({
          name: `capability:${capability}`,
          status: "fail",
          message: "Capacité non prise en charge par l'adaptateur",
          remediation: "Régénérez l'adaptateur pour cette capacité ou désactivez-la.",
        })
      } else {
        checks.push({name: `capability:${capability}`, status: "pass"})
      }
    }
    for (const [label, name] of [
      ["signature", this.config.secrets.signingKeyEnv],
      ["chiffrement", this.config.secrets.encryptionKeyEnv],
    ] as const) {
      checks.push(process.env[name]
        ? {name: `secret:${name}`, status: "pass"}
        : {
            name: `secret:${name}`,
            status: "fail",
            message: `Secret de ${label} absent`,
            remediation: `Définissez ${name} dans l'environnement.`,
          })
    }
    const migrations = pendingTrustMigrations(this.config, options.workdir)
    if (migrations.length) {
      checks.push({
        name: "migrations",
        status: "warn",
        message: `Migrations en attente: ${migrations.join(", ")}`,
        remediation: `Exécutez \`raiton trust generate --orm ${this.config.persistence.orm ?? "generic"}\` (aucune application automatique en production).`,
      })
    } else if (this.config.persistence.orm) {
      checks.push({name: "migrations", status: "pass"})
    }
    const pendingReviews = await this.adapter.screeningResults.findMany({
      status: "potential-match",
      tenantId: this.config.multiTenant ? undefined : null,
    })
    if (pendingReviews.length) {
      checks.push({
        name: "aml:reviews",
        status: "warn",
        message: `${pendingReviews.length} screening(s) en attente de revue`,
        remediation: "Révisez les faux positifs avec `aml.review` ou `raiton trust verify`.",
      })
    }
    const status = checks.some(check => check.status === "fail")
      ? "unhealthy"
      : checks.some(check => check.status === "warn")
        ? "degraded"
        : "healthy"
    return {
      status,
      adapter: this.adapter.name,
      adapterVersion: this.adapter.version,
      capabilities: this.config.capabilities,
      pendingMigrations: migrations,
      checks,
    }
  }
}

export function createTrustKernel(
  input: TrustModuleConfigInput | TrustModuleConfig = {},
  options: TrustKernelOptions = {},
): TrustKernel {
  const config = isResolvedConfig(input) ? input : resolveTrustConfig(input)
  if (options.validateSecrets !== false) validateTrustSecrets(config)
  const adapter = options.adapter ?? getTrustAdapter()
  return new TrustKernel(config, adapter, options.now, options.hooks)
}

/** Process-wide runtime consumed by handlers, controllers, MCP tools and CLI. */
export class TrustRuntime {
  private static _instance: TrustKernel | null = null

  static get current(): TrustKernel | null {
    return this._instance
  }

  static configure(input: TrustModuleConfigInput | TrustModuleConfig, options: TrustKernelOptions = {}): TrustKernel {
    const kernel = createTrustKernel(input, options)
    this._instance = kernel
    lastKernel = kernel
    return kernel
  }

  static use(kernel: TrustKernel): TrustKernel {
    this._instance = kernel
    lastKernel = kernel
    return kernel
  }

  static require(): TrustKernel {
    if (!this._instance) {
      throw new TrustError(TRUST_ERRORS.ADAPTER_MISSING, {
        hint: "Montez TrustPlugin ou appelez TrustRuntime.configure() avant d'utiliser @raiton/trust.",
      })
    }
    return this._instance
  }

  static reset(): void {
    this._instance = null
  }
}

