import fs from "node:fs"
import path from "node:path"
import {
  DEFAULT_TRUST_CONFIG,
  MANIFEST_FILE,
  configPath,
  resolveCapabilities,
  resolveTrustConfig,
} from "../config.ts"
import {isTrustError, TRUST_ERRORS, TrustError} from "../errors.ts"
import {MemoryTrustAdapter} from "../adapters/memory.ts"
import {createTrustKernel, TrustKernel, TrustRuntime} from "../kernel.ts"
import {applyPlan, buildPlan, checkAgainstManifest} from "../persistence/generator.ts"
import {CAPABILITY_DEFINITIONS, type TrustModuleConfigInput, type TrustOperationContext} from "../types.ts"
import {
  boolean,
  list,
  loadJsonInput,
  loadModuleConfig,
  loadResolvedConfig,
  parseInput,
  projectExists,
  writeModuleConfig as writeConfig,
} from "./runtime.ts"

export interface CliResult {
  code: number
  data?: unknown
  message?: string
}

const EXIT = {success: 0, failure: 1, error: 2}

const SERVICE_ERROR_CODES = new Set<string>([
  TRUST_ERRORS.CONFIG_INVALID.code,
  TRUST_ERRORS.CAPABILITY_UNKNOWN.code,
  TRUST_ERRORS.CAPABILITY_DEPENDENCY.code,
  TRUST_ERRORS.CAPABILITY_DISABLED.code,
  TRUST_ERRORS.SECRET_MISSING.code,
  TRUST_ERRORS.ADAPTER_MISSING.code,
  TRUST_ERRORS.ADAPTER_INCOMPLETE.code,
  TRUST_ERRORS.TENANT_REQUIRED.code,
  TRUST_ERRORS.CONFIRMATION_REQUIRED.code,
])

function result(code: number, data?: unknown, message?: string): CliResult {
  return {code, data, message}
}

export function cliErrorResult(error: unknown): CliResult {
  if (isTrustError(error)) {
    const code = error.status >= 500 || SERVICE_ERROR_CODES.has(error.code) ? EXIT.error : EXIT.failure
    return result(code, {error: true, ...error.toJSON()}, error.message)
  }
  const anyError = error as any
  const message = anyError?.message ?? String(error)
  return result(EXIT.error, {error: true, code: "TRUST_INTERNAL_ERROR", message}, message)
}

function parseSigners(workdir: string, value: unknown): Array<{id?: string; name: string; email?: string; role?: string; order?: number}> {
  if (!value) return []
  let parsed: unknown = value
  if (typeof value === "string") {
    const candidate = path.isAbsolute(value) ? value : path.resolve(workdir, value)
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      parsed = JSON.parse(fs.readFileSync(candidate, "utf-8"))
    } else {
      try {
        parsed = JSON.parse(value)
      } catch {
        parsed = list(value).map(name => ({name}))
      }
    }
  }
  if (typeof parsed === "string") parsed = [{name: parsed}]
  if (parsed && !Array.isArray(parsed) && typeof parsed === "object") parsed = [parsed]
  if (!Array.isArray(parsed)) return []
  return parsed.map(item => {
    if (typeof item === "string") return {name: item}
    if (!item || typeof item !== "object") throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "signers"})
    const signer = item as Record<string, any>
    return {
      ...(signer.id ? {id: String(signer.id)} : {}),
      name: String(signer.name ?? ""),
      ...(signer.email ? {email: String(signer.email)} : {}),
      ...(signer.role ? {role: String(signer.role)} : {}),
      ...(signer.order !== undefined ? {order: Number(signer.order)} : {}),
    }
  })
}

function parseDocuments(workdir: string, value: unknown): any[] | undefined {
  if (value === undefined || value === null || value === "") return undefined
  const parsed = loadJsonInput(workdir, value)
  if (Array.isArray(parsed)) return parsed
  if (parsed && typeof parsed === "object") return [parsed]
  return undefined
}

export class TrustCliService {
  private kernels = new Map<string, TrustKernel>()

  constructor(private readonly workdir: string) {}

  useKernel(kernel: TrustKernel): this {
    this.kernels.set(this.workdir, kernel)
    TrustRuntime.use(kernel)
    return this
  }

  reset(): void {
    this.kernels.delete(this.workdir)
    TrustRuntime.reset()
  }

  private ctxOf(options: Record<string, any>): TrustOperationContext {
    return {
      actorId: options.actorId ? String(options.actorId) : "cli",
      tenantId: options.tenantId ?? options.tenant ?? null,
      correlationId: options.correlationId ?? null,
    }
  }

  private async kernel(options: {fresh?: boolean} = {}): Promise<TrustKernel> {
    if (!options.fresh) {
      const cached = this.kernels.get(this.workdir)
      if (cached) return cached
    }
    const config = await loadResolvedConfig(this.workdir)
    const kernel = createTrustKernel(config, {
      adapter: new MemoryTrustAdapter(),
      validateSecrets: false,
    })
    this.kernels.set(this.workdir, kernel)
    TrustRuntime.use(kernel)
    return kernel
  }

  async init(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      if (!projectExists(this.workdir)) {
        return result(EXIT.error, {error: true, code: "NOT_A_PROJECT"}, "package.json introuvable dans le répertoire courant.")
      }
      const existing = configPath(this.workdir)
      if (existing && !boolean(options.force) && !boolean(options.yes)) {
        return result(EXIT.error, {
          error: true,
          code: TRUST_ERRORS.CONFIRMATION_REQUIRED.code,
          file: path.relative(this.workdir, existing),
          hint: "Relancez avec --yes ou --force pour fusionner la configuration.",
        }, "Une configuration existe déjà. Relancez avec --yes ou --force.")
      }
      const current = (await loadModuleConfig(this.workdir)) ?? {}
      const capabilities = resolveCapabilities(
        options.capabilities
          ? list(options.capabilities)
          : current.capabilities ?? DEFAULT_TRUST_CONFIG.capabilities,
      )
      const orm = options.orm ?? current.persistence?.orm
      const dialect = (options.dialect ?? current.persistence?.dialect ?? "postgres") as any
      const config: TrustModuleConfigInput = {
        ...current,
        capabilities,
        multiTenant: options.multiTenant !== undefined ? boolean(options.multiTenant) : current.multiTenant ?? false,
        persistence: {
          ...(current.persistence ?? {}),
          ...(orm ? {orm} : {}),
          dialect,
          directory: options.directory ?? current.persistence?.directory ?? "source/database",
          tablePrefix: current.persistence?.tablePrefix ?? "trust_",
          strategy: current.persistence?.strategy ?? "row",
          manifest: MANIFEST_FILE,
        },
      }
      const resolved = resolveTrustConfig(config)
      const dryRun = boolean(options.dryRun)
      const outputs: string[] = ["raiton-trust.config.json"]
      if (!dryRun) writeConfig(this.workdir, config, true)
      const cliManifest = path.join(this.workdir, "main.console.ts")
      if (!fs.existsSync(cliManifest)) {
        if (!dryRun) {
          fs.writeFileSync(cliManifest, [
            "import {defineCli} from \"raiton/core\"",
            "",
            "export default defineCli({",
            "  packages: [\"@raiton/trust\"],",
            "})",
            "",
          ].join("\n"), "utf-8")
        }
        outputs.push("main.console.ts")
      } else if (!fs.readFileSync(cliManifest, "utf-8").includes("@raiton/trust")) {
        outputs.push("main.console.ts (à compléter: packages: [\"@raiton/trust\"])")
      }
      if (boolean(options.withPersistence)) {
        const planOptions = {
          workdir: this.workdir,
          orm: (orm ?? "generic") as any,
          dialect,
          capabilities: resolved.capabilities,
          artifacts: ["schema", "model", "repository", "migration", "adapter"] as any,
          mode: "create" as const,
        }
        const plan = buildPlan(planOptions)
        const applied = applyPlan(planOptions, plan, dryRun)
        outputs.push(...applied.applied.map(file => file.path), MANIFEST_FILE)
      }
      this.reset()
      return result(EXIT.success, {
        config: "raiton-trust.config.json",
        capabilities: resolved.capabilities,
        adapter: options.adapter ?? "memory",
        orm: orm ?? null,
        dialect,
        files: outputs,
        dryRun,
      }, `Initialisation terminée. Capacités actives: ${resolved.capabilities.join(", ")}.`)
    } catch (error) {
      return cliErrorResult(error)
    }
  }

  async verify(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const ctx = this.ctxOf(options)
      const credentialId = options.credential ?? options.credentialId
      if (credentialId) {
        if (boolean(options.dryRun)) {
          return result(EXIT.success, {dryRun: true, action: "verify-credential", credentialId}, "Simulation : vérification de credential.")
        }
        const verification = await kernel.verifiableCredentials.verifyCredential(String(credentialId), ctx)
        return result(EXIT.success, {verification}, `Credential ${credentialId} valide.`)
      }
      const presentationId = options.presentation ?? options.presentationId
      if (presentationId || options.token) {
        if (boolean(options.dryRun)) {
          return result(EXIT.success, {dryRun: true, action: "verify-presentation", presentationId: presentationId ?? null}, "Simulation : vérification de présentation.")
        }
        const presentation = await kernel.verifiableCredentials.verifyPresentation({
          ...(presentationId ? {presentationId: String(presentationId)} : {}),
          ...(options.token ? {token: String(options.token)} : {}),
          ...(options.verifier ? {verifier: String(options.verifier)} : {}),
        }, ctx)
        return result(EXIT.success, {presentation}, `Présentation ${presentation.presentationId} valide.`)
      }
      const id = options.id ?? options.verificationId
      if (id) {
        if (options.decision) {
          const decisionInput = {
            decision: mapDecision(options.decision),
            ...(options.reason ? {reason: String(options.reason)} : {}),
            ...(options.score !== undefined ? {score: Number(options.score)} : {}),
          }
          if (boolean(options.dryRun)) {
            return result(EXIT.success, {dryRun: true, action: "decide", id, decision: decisionInput}, "Simulation : décision KYC.")
          }
          const verification = await kernel.kyc.decide(String(id), decisionInput as any, ctx)
          return result(EXIT.success, {verification}, `Vérification ${verification.id}: ${verification.status}.`)
        }
        if (boolean(options.dryRun)) {
          return result(EXIT.success, {dryRun: true, action: "get-identity", id}, "Simulation : lecture KYC.")
        }
        const verification = await kernel.kyc.get(String(id), ctx)
        const evidence = boolean(options.evidence) ? await kernel.kyc.evidence(String(id), ctx) : undefined
        return result(EXIT.success, {verification, ...(evidence ? {evidence} : {})}, `Vérification ${verification.id}: ${verification.status}.`)
      }
      const subjectId = options.subjectId ?? options.subject
      if (!subjectId) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
          field: "subjectId",
          hint: "Indiquez --subject <id>, --id <vérification> ou --credential <id>.",
        })
      }
      if (boolean(options.dryRun)) {
        return result(EXIT.success, {
          dryRun: true,
          action: "create-identity",
          subjectId: String(subjectId),
          documents: parseDocuments(this.workdir, options.documents ?? options.document)?.length ?? 0,
        }, "Simulation : création de vérification KYC.")
      }
      let subject: any
      if (options.subject && typeof options.subject === "object") subject = options.subject
      else {
        const loaded = loadJsonInput(this.workdir, options.subject)
        subject = loaded && typeof loaded === "object" && !Array.isArray(loaded)
          ? loaded
          : {fullName: String(options.name ?? subjectId), ...(options.email ? {email: String(options.email)} : {})}
      }
      let consent: any
      if (options.consent && typeof options.consent === "object") consent = options.consent
      else if (typeof options.consent === "string" && options.consent.trim().startsWith("{")) consent = parseInput(options.consent)
      else consent = {granted: boolean(options.consent), version: "1.0"}
      const documents = parseDocuments(this.workdir, options.documents ?? options.document)
      const liveness = options.liveness ? loadJsonInput(this.workdir, options.liveness) as any : undefined
      const verification = await kernel.kyc.createRequest({
        subjectId: String(subjectId),
        subject,
        consent,
        ...(options.assuranceLevel ? {assuranceLevel: options.assuranceLevel} : {}),
        ...(documents ? {documents} : {}),
        ...(liveness ? {liveness} : {}),
      }, ctx)
      if (options.decision) {
        const decided = await kernel.kyc.decide(verification.id, {
          decision: mapDecision(options.decision),
          ...(options.reason ? {reason: String(options.reason)} : {}),
          ...(options.score !== undefined ? {score: Number(options.score)} : {}),
        } as any, ctx)
        return result(EXIT.success, {verification: decided}, `Vérification ${decided.id}: ${decided.status}.`)
      }
      return result(EXIT.success, {verification}, `Vérification ${verification.id} créée (statut: ${verification.status}).`)
    } catch (error) {
      return cliErrorResult(error)
    }
  }

  async issue(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const ctx = this.ctxOf(options)
      const kind = String(options.kind ?? options.action ?? "credential")
      if (kind === "signature" || kind === "e-signature") {
        let document: any
        if (options.document && typeof options.document === "object") {
          document = options.document
        } else if (typeof options.document === "string") {
          const candidate = path.isAbsolute(options.document) ? options.document : path.resolve(this.workdir, options.document)
          if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
            document = {name: path.basename(candidate), content: fs.readFileSync(candidate, "utf-8"), contentRef: options.document}
          } else if (/^[0-9a-f]{64}$/i.test(options.document) || options.document.startsWith("sha256:")) {
            document = {name: options.documentName ?? "document", hash: options.document}
          } else {
            const parsed = loadJsonInput(this.workdir, options.document)
            document = parsed && typeof parsed === "object" ? parsed : {name: options.documentName ?? "document", content: String(options.document)}
          }
        } else if (options.hash) {
          document = {name: options.documentName ?? "document", hash: String(options.hash)}
        } else {
          throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
            field: "document",
            hint: "Indiquez --document <fichier|hash|json> ou --hash <sha256>.",
          })
        }
        const signers = parseSigners(this.workdir, options.signers ?? options.signer)
        const input = {
          document,
          signers,
          ...(options.level ? {level: String(options.level)} : {}),
          ...(options.ordered !== undefined ? {ordered: boolean(options.ordered, true)} : {}),
          ...(options.deadlineAt ? {deadlineAt: String(options.deadlineAt)} : {}),
          ...(options.deadlineSeconds !== undefined ? {deadlineSeconds: Number(options.deadlineSeconds)} : {}),
          ...(options.notifications ? {notifications: list(options.notifications)} : {}),
        }
        if (boolean(options.dryRun)) {
          return result(EXIT.success, {dryRun: true, kind: "signature", documentName: document.name, signers: signers.length}, "Simulation : demande de signature.")
        }
        const request = await kernel.eSignature.createRequest(input as any, ctx)
        return result(EXIT.success, {request}, `Demande de signature ${request.id} créée (statut: ${request.status}).`)
      }
      const subjectId = options.subjectId ?? options.subject
      if (!subjectId) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "subjectId", hint: "Indiquez --subject <id>."})
      }
      const schema = String(options.schema ?? "VerificationCredential")
      const claimsRaw = options.claims === undefined ? {} : loadJsonInput(this.workdir, options.claims)
      if (!claimsRaw || typeof claimsRaw !== "object" || Array.isArray(claimsRaw)) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "claims", hint: "Fournissez un objet JSON d'attributs."})
      }
      const format = options.format ? String(options.format) : undefined
      if (boolean(options.dryRun)) {
        return result(EXIT.success, {
          dryRun: true,
          kind: "credential",
          subjectId: String(subjectId),
          schema,
          format: format ?? kernel.config.verifiableCredentials.defaultFormat,
          claimCount: Object.keys(claimsRaw as Record<string, unknown>).length,
        }, "Simulation : émission de credential.")
      }
      const credential = await kernel.verifiableCredentials.issue({
        subjectId: String(subjectId),
        claims: claimsRaw as Record<string, unknown>,
        schema,
        ...(format ? {format: format as any} : {}),
        ...(options.issuer ? {issuer: String(options.issuer)} : {}),
        ...(options.expiresAt ? {expiresAt: String(options.expiresAt)} : {}),
        ...(options.expiresInSeconds !== undefined ? {expiresInSeconds: Number(options.expiresInSeconds)} : {}),
      }, ctx)
      return result(EXIT.success, {credential}, `Credential ${credential.id} émise (${credential.format}).`)
    } catch (error) {
      return cliErrorResult(error)
    }
  }

  async wallet(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const walletId = options.wallet ?? options.walletId
      const action = String(options.action ?? (walletId ? "get" : options.ownerId || options.owner ? "create" : "list"))
      if (["revoke", "revoke-credential"].includes(action) && !boolean(options.confirm) && !boolean(options.yes)) {
        return result(EXIT.error, {
          error: true,
          code: TRUST_ERRORS.CONFIRMATION_REQUIRED.code,
          action,
          hint: "Ajoutez --confirm ou --yes pour confirmer l'opération destructive.",
        }, "Confirmation requise pour une opération destructive.")
      }
      if (boolean(options.dryRun) && action !== "get" && action !== "list" && action !== "verify") {
        return result(EXIT.success, {
          dryRun: true,
          action,
          walletId: walletId ? String(walletId) : null,
          credentialId: options.credential ? String(options.credential) : null,
        }, `Simulation : wallet ${action}.`)
      }
      const kernel = await this.kernel()
      const ctx = this.ctxOf(options)
      switch (action) {
        case "create": {
          const ownerId = options.ownerId ?? options.owner
          if (!ownerId) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "ownerId", hint: "Indiquez --owner <id>."})
          const keyReferences = options.keyReferences ? loadJsonInput(this.workdir, options.keyReferences) : undefined
          const wallet = await kernel.wallet.create({
            ownerId: String(ownerId),
            ...(options.label ? {label: String(options.label)} : {}),
            ...(keyReferences ? {keyReferences: keyReferences as any} : {}),
          }, ctx)
          return result(EXIT.success, {wallet}, `Wallet ${wallet.id} créé.`)
        }
        case "get": {
          if (!walletId) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "walletId", hint: "Indiquez --wallet <id>."})
          const wallet = await kernel.wallet.get(String(walletId), ctx)
          return result(EXIT.success, {wallet}, `Wallet ${wallet.id}: ${wallet.status}.`)
        }
        case "list": {
          const wallets = await kernel.wallet.list({
            ...(options.owner || options.ownerId ? {ownerId: String(options.owner ?? options.ownerId)} : {}),
          }, ctx)
          return result(EXIT.success, {wallets}, `${wallets.length} wallet(s).`)
        }
        case "add": {
          const credentialId = options.credential ?? options.credentialId
          if (!walletId || !credentialId) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "walletId|credentialId"})
          const wallet = await kernel.wallet.addCredential(String(walletId), {
            credentialId: String(credentialId),
            ...(options.format ? {format: String(options.format) as any} : {}),
          }, ctx)
          return result(EXIT.success, {wallet}, `Credential ${credentialId} ajoutée au wallet ${wallet.id}.`)
        }
        case "present": {
          const credentialId = options.credential ?? options.credentialId
          const verifier = options.verifier
          if (!walletId || !credentialId || !verifier) {
            throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "walletId|credentialId|verifier"})
          }
          const presentation = await kernel.wallet.present(String(walletId), {
            credentialId: String(credentialId),
            verifier: String(verifier),
            ...(options.disclosedClaims ? {disclosedClaims: list(options.disclosedClaims)} : {}),
            ...(options.challenge ? {challenge: String(options.challenge)} : {}),
          }, ctx)
          return result(EXIT.success, {presentation}, `Présentation ${presentation.id} créée.`)
        }
        case "verify": {
          if (!walletId) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "walletId"})
          const verification = await kernel.wallet.verifyPresentation(String(walletId), {
            ...(options.presentation || options.presentationId ? {presentationId: String(options.presentation ?? options.presentationId)} : {}),
            ...(options.token ? {token: String(options.token)} : {}),
            ...(options.verifier ? {verifier: String(options.verifier)} : {}),
          }, ctx)
          return result(EXIT.success, {verification}, `Présentation valide: ${verification.valid}.`)
        }
        case "revoke-credential": {
          const credentialId = options.credential ?? options.credentialId
          const reason = options.reason
          if (!walletId || !credentialId || !reason) {
            throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "walletId|credentialId|reason"})
          }
          const revoked = await kernel.wallet.revokeCredential(String(walletId), String(credentialId), String(reason), ctx)
          return result(EXIT.success, {wallet: revoked, revocation: revoked.revocation}, `Credential ${credentialId} révoquée.`)
        }
        case "revoke": {
          const reason = options.reason
          if (!walletId || !reason) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "walletId|reason"})
          const wallet = await kernel.wallet.revoke(String(walletId), {
            reason: String(reason),
            ...(options.revokeCredentials !== undefined ? {revokeCredentials: boolean(options.revokeCredentials, true)} : {}),
          }, ctx)
          return result(EXIT.success, {wallet}, `Wallet ${wallet.id} révoqué.`)
        }
        default:
          throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
            field: "action",
            allowed: ["create", "get", "list", "add", "present", "verify", "revoke-credential", "revoke"],
          })
      }
    } catch (error) {
      return cliErrorResult(error)
    }
  }

  async doctor(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = await loadResolvedConfig(this.workdir)
      if (options.orm) config.persistence.orm = String(options.orm) as any
      if (options.dialect) config.persistence.dialect = String(options.dialect) as any
      const kernel = createTrustKernel(config, {
        adapter: new MemoryTrustAdapter(),
        validateSecrets: false,
      })
      TrustRuntime.use(kernel)
      this.kernels.set(this.workdir, kernel)
      const health = await kernel.health({workdir: this.workdir})
      const code = health.status === "healthy" ? EXIT.success : EXIT.failure
      return result(code, health, `Diagnostic @raiton/trust: ${health.status}.`)
    } catch (error) {
      return cliErrorResult(error)
    }
  }

  async capabilities(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const input = (await loadModuleConfig(this.workdir)) ?? {}
      const config = resolveTrustConfig(input)
      const enabled = new Set(config.capabilities)
      const data = CAPABILITY_DEFINITIONS.map(definition => ({
        ...definition,
        enabled: enabled.has(definition.id),
        implemented: true,
      }))
      return result(EXIT.success, data, `${enabled.size} capacité(s) active(s).`)
    } catch (error) {
      return cliErrorResult(error)
    }
  }

  async generate(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = await loadResolvedConfig(this.workdir)
      const orm = (options.orm ?? config.persistence.orm ?? "generic") as any
      const dialect = (options.dialect ?? config.persistence.dialect ?? "postgres") as any
      checkAgainstManifest(this.workdir, orm)
      const planOptions = {
        workdir: this.workdir,
        orm,
        dialect,
        capabilities: config.capabilities,
        entities: options.entity ? list(options.entity) : undefined,
        artifacts: options.artifact ? list(options.artifact) as any : undefined,
        tablePrefix: config.persistence.tablePrefix,
        tenantStrategy: config.persistence.strategy,
        mode: (options.patch ? "patch" : "create") as "create" | "patch",
      }
      const plan = buildPlan(planOptions)
      const applied = applyPlan(planOptions, plan, boolean(options.dryRun))
      if (applied.conflicts.length) {
        return result(EXIT.failure, {conflicts: applied.conflicts, applied: applied.applied}, "Conflits de génération détectés.")
      }
      return result(EXIT.success, {
        orm,
        dialect,
        files: applied.applied.map(file => file.path),
        entities: plan.entities,
        manifest: MANIFEST_FILE,
        dryRun: boolean(options.dryRun),
      }, `${applied.applied.length} fichier(s) généré(s).`)
    } catch (error) {
      return cliErrorResult(error)
    }
  }
}

function mapDecision(value: unknown): string {
  const raw = String(value).toLowerCase()
  if (raw === "approved" || raw === "approve") return "approve"
  if (raw === "rejected" || raw === "reject") return "reject"
  if (raw === "review" || raw === "manual-review") return "review"
  return raw
}
