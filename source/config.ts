import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {
  CAPABILITIES,
  CAPABILITY_BY_CODE,
  CAPABILITY_BY_ID,
  CAPABILITY_CODES,
  CAPABILITY_DEFINITIONS,
  type CapabilityCode,
  type CapabilityId,
  type CapabilityInput,
  type CredentialFormat,
  type EidasLevel,
  type TrustModuleConfig,
  type TrustModuleConfigInput,
  type TrustModuleConfigInput as TrustInput,
} from "./types.ts"
import {TRUST_ERRORS, TrustError} from "./errors.ts"

export const CONFIG_VERSION = 1
export const CONFIG_FILE = "raiton-trust.config.json"
export const MODULE_CONFIG_STEMS = [CONFIG_FILE, "raiton-trust.config.mjs", "raiton-trust.config.js"]
export const MANIFEST_FILE = "raiton-trust.persistence.json"

const SUPPORTED_FORMATS: CredentialFormat[] = ["w3c-vc", "sd-jwt", "mdl"]
const EIDAS_LEVELS: EidasLevel[] = ["simple", "advanced", "qualified"]
const DIALECTS = ["postgres", "mysql", "sqlite"] as const
const STRATEGIES = ["row", "schema", "database"] as const
const ORMS = ["prisma", "drizzle", "typeorm", "kysely", "sequelize", "generic"] as const
const LOG_LEVELS = ["debug", "info", "warn", "error", "silent"] as const

export const DEFAULT_AML_ENTRIES = [
  {id: "sanctions-1", list: "sanctions", name: "Ivan Petrov", aliases: ["Ivan Petrovich"], country: "RU", type: "person" as const},
  {id: "pep-1", list: "pep", name: "Elena Marchand", aliases: ["E. Marchand"], country: "FR", type: "person" as const},
  {id: "watchlist-1", list: "watchlists", name: "Acme Shell Ltd", aliases: ["Acme Shell"], country: "CY", type: "organization" as const},
]

export const DEFAULT_TRUST_CONFIG: TrustModuleConfig = {
  capabilities: ["foundation"],
  multiTenant: false,
  kyc: {
    requireConsent: true,
    requireDocuments: true,
    requireLiveness: true,
    approveThreshold: 70,
    acceptedDocuments: ["passport", "national-id", "driver-license", "residence-permit"],
    biometricRetentionDays: 365,
  },
  kyb: {
    requireLinkedKyc: false,
    requireBeneficialOwners: true,
    requireRepresentation: true,
  },
  aml: {
    lists: ["sanctions", "pep", "watchlists"],
    reviewThreshold: 60,
    blockThreshold: 85,
    entries: DEFAULT_AML_ENTRIES,
  },
  identityProofing: {
    livenessThreshold: 0.8,
    biometricThreshold: 0.85,
    requireDocument: true,
    requireLiveness: true,
  },
  verifiableCredentials: {
    defaultFormat: "w3c-vc",
    formats: ["w3c-vc", "sd-jwt", "mdl"],
    schemas: ["KycCredential", "VerificationCredential", "BusinessCredential", "PersonhoodCredential"],
    defaultValiditySeconds: 60 * 60 * 24 * 365,
    issuer: "did:web:trust.raiton.local",
  },
  eSignature: {
    defaultLevel: "advanced",
    defaultDeadlineSeconds: 60 * 60 * 24 * 7,
    requireOrder: true,
    certificatePolicy: "reject",
  },
  timestamping: {
    authority: "Raiton TSA",
    policyOid: "1.2.3.4.1",
  },
  proofOfPersonhood: {
    difficulty: 2,
    challengeTtlSeconds: 300,
    proofTtlSeconds: null,
  },
  wallet: {maxCredentialsPerWallet: 100},
  persistence: {
    orm: undefined,
    dialect: "postgres",
    directory: "source/database",
    tablePrefix: "trust_",
    strategy: "row",
    manifest: MANIFEST_FILE,
  },
  secrets: {
    signingKeyEnv: "TRUST_SIGNING_KEY",
    encryptionKeyEnv: "TRUST_ENCRYPTION_KEY",
  },
  observability: {logLevel: "info", metrics: false, traces: false},
  quotas: {maxRecordsPerTenant: null},
}

const DEPENDENCIES: Record<CapabilityId, CapabilityId[]> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.id, [...definition.requires]]),
) as Record<CapabilityId, CapabilityId[]>

const CAPABILITY_ALIASES: Record<string, CapabilityId> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.flatMap(definition => [
    [definition.id, definition.id],
    ...definition.aliases.map(alias => [alias, definition.id]),
  ]),
) as Record<string, CapabilityId>

function clone<T>(value: T): T {
  return structuredClone(value)
}

function isPlainObject(value: unknown): value is Record<string, any> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value)
}

function mergeDefined<T extends Record<string, any>>(base: T, patch?: Record<string, any>): T {
  const result: Record<string, any> = isPlainObject(base) ? clone(base) : {...(base as Record<string, any>)}
  if (!patch) return result as T
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue
    if (isPlainObject(value) && isPlainObject(base[key])) {
      result[key] = mergeDefined(base[key], value)
    } else {
      result[key] = clone(value)
    }
  }
  return result as T
}

/** Normalize a capability spelling (canonical name, numeric code or alias). */
export function normalizeCapability(value: CapabilityInput): CapabilityId {
  const raw = String(value ?? "").trim().toLowerCase().replace(/[\s_]+/g, "-")
  if (!raw) {
    throw new TrustError(TRUST_ERRORS.CAPABILITY_UNKNOWN, {
      capability: value,
      available: CAPABILITIES,
      hint: `Utilisez un nom canonique: ${CAPABILITIES.join(", ")}.`,
    })
  }
  const canonical = CAPABILITY_ALIASES[raw]
  if (canonical) return canonical
  const padded = /^[0-9]{1,3}$/.test(raw) ? raw.padStart(3, "0") : raw
  const legacy = CAPABILITY_BY_CODE[padded]
  if (legacy) return legacy.id as CapabilityId
  throw new TrustError(TRUST_ERRORS.CAPABILITY_UNKNOWN, {
    capability: value,
    available: CAPABILITIES,
    hint: `Utilisez un nom canonique: ${CAPABILITIES.join(", ")}.`,
  })
}

export function capabilityCode(capability: CapabilityInput): CapabilityCode {
  return CAPABILITY_CODES[normalizeCapability(capability)]
}

export function capabilityDefinition(capability: CapabilityInput) {
  return CAPABILITY_BY_ID[normalizeCapability(capability)]
}

/**
 * Resolve a capability list to canonical names in declaration order.
 * `foundation` is always included; missing dependencies are a configuration
 * error, never silently inferred.
 */
export function resolveCapabilities(input?: CapabilityInput[] | string): CapabilityId[] {
  const values = Array.isArray(input)
    ? input
    : typeof input === "string"
      ? input.split(",")
      : []
  const selected = new Set<CapabilityId>(["foundation"])
  for (const value of values) {
    if (value === undefined || value === null || String(value).trim() === "") continue
    selected.add(normalizeCapability(value))
  }
  for (const capability of selected) {
    for (const dependency of DEPENDENCIES[capability]) {
      if (!selected.has(dependency)) {
        throw new TrustError(TRUST_ERRORS.CAPABILITY_DEPENDENCY, {
          capability,
          dependency,
          hint: `Activez "${dependency}" ou retirez "${capability}".`,
        })
      }
    }
  }
  return CAPABILITIES.filter(capability => selected.has(capability))
}

export function validateCapabilityComposition(config: TrustModuleConfig): void {
  const active = new Set<CapabilityId>()
  for (const capability of config.capabilities) {
    if (!CAPABILITY_BY_ID[capability]) {
      throw new TrustError(TRUST_ERRORS.CAPABILITY_UNKNOWN, {capability, available: CAPABILITIES})
    }
    active.add(capability)
  }
  for (const capability of active) {
    for (const dependency of DEPENDENCIES[capability]) {
      if (!active.has(dependency)) {
        throw new TrustError(TRUST_ERRORS.CAPABILITY_DEPENDENCY, {
          capability,
          dependency,
          hint: `Activez "${dependency}" ou retirez "${capability}".`,
        })
      }
    }
  }
  // Detect cycles explicitly, even though the static graph is acyclic.
  const visiting = new Set<CapabilityId>()
  const visited = new Set<CapabilityId>()
  const visit = (capability: CapabilityId): void => {
    if (visited.has(capability)) return
    if (visiting.has(capability)) {
      throw new TrustError(TRUST_ERRORS.CAPABILITY_DEPENDENCY, {
        capability,
        cycle: [...visiting, capability],
        hint: "Supprimez la dépendance circulaire entre capacités.",
      })
    }
    visiting.add(capability)
    for (const dependency of DEPENDENCIES[capability]) if (active.has(dependency)) visit(dependency)
    visiting.delete(capability)
    visited.add(capability)
  }
  for (const capability of active) visit(capability)
}

function validateConfigValues(config: TrustModuleConfig): void {
  const issues: Array<{field: string; message: string}> = []
  const range = (field: string, value: number, min: number, max: number) => {
    if (!Number.isFinite(value) || value < min || value > max) {
      issues.push({field, message: `Doit être un nombre entre ${min} et ${max}.`})
    }
  }
  const positiveInt = (field: string, value: unknown) => {
    if (!Number.isInteger(value) || (value as number) < 1) {
      issues.push({field, message: "Doit être un entier positif."})
    }
  }
  const nonEmptyString = (field: string, value: unknown) => {
    if (typeof value !== "string" || !value.trim()) {
      issues.push({field, message: "Doit être une chaîne non vide."})
    }
  }
  const nonEmptyStringList = (field: string, value: unknown) => {
    if (!Array.isArray(value) || value.length === 0 || value.some(item => typeof item !== "string" || !item.trim())) {
      issues.push({field, message: "Doit être une liste non vide de chaînes."})
    }
  }

  if (typeof config.multiTenant !== "boolean") issues.push({field: "multiTenant", message: "Doit être un booléen."})
  range("kyc.approveThreshold", config.kyc.approveThreshold, 0, 100)
  positiveInt("kyc.biometricRetentionDays", config.kyc.biometricRetentionDays)
  nonEmptyStringList("kyc.acceptedDocuments", config.kyc.acceptedDocuments)

  nonEmptyStringList("aml.lists", config.aml.lists)
  range("aml.reviewThreshold", config.aml.reviewThreshold, 0, 100)
  range("aml.blockThreshold", config.aml.blockThreshold, 0, 100)
  if (config.aml.blockThreshold < config.aml.reviewThreshold) {
    issues.push({field: "aml.blockThreshold", message: "Doit être supérieur ou égal à reviewThreshold."})
  }
  if (!Array.isArray(config.aml.entries)) {
    issues.push({field: "aml.entries", message: "Doit être une liste."})
  } else {
    for (const [index, entry] of config.aml.entries.entries()) {
      if (!entry || typeof entry.id !== "string" || typeof entry.list !== "string" || typeof entry.name !== "string") {
        issues.push({field: `aml.entries.${index}`, message: "Chaque entrée exige id, list et name."})
      }
    }
  }

  range("identityProofing.livenessThreshold", config.identityProofing.livenessThreshold, 0, 1)
  range("identityProofing.biometricThreshold", config.identityProofing.biometricThreshold, 0, 1)

  if (!SUPPORTED_FORMATS.includes(config.verifiableCredentials.defaultFormat)) {
    issues.push({field: "verifiableCredentials.defaultFormat", message: `Valeur attendue: ${SUPPORTED_FORMATS.join(", ")}.`})
  }
  nonEmptyStringList("verifiableCredentials.formats", config.verifiableCredentials.formats)
  if (config.verifiableCredentials.formats.some(format => !SUPPORTED_FORMATS.includes(format))) {
    issues.push({field: "verifiableCredentials.formats", message: `Valeurs attendues: ${SUPPORTED_FORMATS.join(", ")}.`})
  }
  nonEmptyStringList("verifiableCredentials.schemas", config.verifiableCredentials.schemas)
  positiveInt("verifiableCredentials.defaultValiditySeconds", config.verifiableCredentials.defaultValiditySeconds)
  nonEmptyString("verifiableCredentials.issuer", config.verifiableCredentials.issuer)

  if (!EIDAS_LEVELS.includes(config.eSignature.defaultLevel)) {
    issues.push({field: "eSignature.defaultLevel", message: `Valeur attendue: ${EIDAS_LEVELS.join(", ")}.`})
  }
  positiveInt("eSignature.defaultDeadlineSeconds", config.eSignature.defaultDeadlineSeconds)
  if (!["reject", "degrade"].includes(config.eSignature.certificatePolicy)) {
    issues.push({field: "eSignature.certificatePolicy", message: "Valeur attendue: reject ou degrade."})
  }
  nonEmptyString("timestamping.authority", config.timestamping.authority)
  nonEmptyString("timestamping.policyOid", config.timestamping.policyOid)

  if (!Number.isInteger(config.proofOfPersonhood.difficulty) || config.proofOfPersonhood.difficulty < 0 || config.proofOfPersonhood.difficulty > 6) {
    issues.push({field: "proofOfPersonhood.difficulty", message: "Doit être un entier entre 0 et 6."})
  }
  positiveInt("proofOfPersonhood.challengeTtlSeconds", config.proofOfPersonhood.challengeTtlSeconds)
  if (config.proofOfPersonhood.proofTtlSeconds !== null) {
    positiveInt("proofOfPersonhood.proofTtlSeconds", config.proofOfPersonhood.proofTtlSeconds)
  }
  positiveInt("wallet.maxCredentialsPerWallet", config.wallet.maxCredentialsPerWallet)

  if (config.persistence.orm !== undefined && !ORMS.includes(config.persistence.orm)) {
    issues.push({field: "persistence.orm", message: `Valeur attendue: ${ORMS.join(", ")}.`})
  }
  if (!DIALECTS.includes(config.persistence.dialect)) {
    issues.push({field: "persistence.dialect", message: `Valeur attendue: ${DIALECTS.join(", ")}.`})
  }
  if (!STRATEGIES.includes(config.persistence.strategy)) {
    issues.push({field: "persistence.strategy", message: `Valeur attendue: ${STRATEGIES.join(", ")}.`})
  }
  nonEmptyString("persistence.directory", config.persistence.directory)
  nonEmptyString("persistence.tablePrefix", config.persistence.tablePrefix)
  nonEmptyString("persistence.manifest", config.persistence.manifest)
  nonEmptyString("secrets.signingKeyEnv", config.secrets.signingKeyEnv)
  nonEmptyString("secrets.encryptionKeyEnv", config.secrets.encryptionKeyEnv)
  if (!LOG_LEVELS.includes(config.observability.logLevel)) {
    issues.push({field: "observability.logLevel", message: `Valeur attendue: ${LOG_LEVELS.join(", ")}.`})
  }
  if (config.quotas.maxRecordsPerTenant !== null) {
    positiveInt("quotas.maxRecordsPerTenant", config.quotas.maxRecordsPerTenant)
  }

  if (issues.length) {
    throw new TrustError(TRUST_ERRORS.CONFIG_INVALID, {
      issues,
      hint: `Corrigez les champs signalés dans ${CONFIG_FILE}.`,
    })
  }
}

export function resolveTrustConfig(input: TrustModuleConfigInput = {}): TrustModuleConfig {
  if (input.configVersion !== undefined && input.configVersion !== CONFIG_VERSION) {
    throw new TrustError(TRUST_ERRORS.CONFIG_INVALID, {
      field: "configVersion",
      configured: input.configVersion,
      supported: CONFIG_VERSION,
      hint: "Consultez le guide de migration de @raiton/trust.",
    })
  }
  const base = clone(DEFAULT_TRUST_CONFIG)
  const capabilities = resolveCapabilities(input.capabilities ?? DEFAULT_TRUST_CONFIG.capabilities)
  // Shallow top-level merge keeps unknown fields out of the resolved config.
  const merged: TrustModuleConfig = {
    capabilities,
    multiTenant: input.multiTenant ?? base.multiTenant,
    kyc: mergeDefined(base.kyc, input.kyc),
    kyb: mergeDefined(base.kyb, input.kyb),
    aml: mergeDefined(base.aml, input.aml),
    identityProofing: mergeDefined(base.identityProofing, input.identityProofing),
    verifiableCredentials: mergeDefined(base.verifiableCredentials, input.verifiableCredentials),
    eSignature: mergeDefined(base.eSignature, input.eSignature),
    timestamping: mergeDefined(base.timestamping, input.timestamping),
    proofOfPersonhood: mergeDefined(base.proofOfPersonhood, input.proofOfPersonhood),
    wallet: mergeDefined(base.wallet, input.wallet),
    persistence: mergeDefined(base.persistence, input.persistence),
    secrets: mergeDefined(base.secrets, input.secrets),
    observability: mergeDefined(base.observability, input.observability),
    quotas: mergeDefined(base.quotas, input.quotas),
  }
  validateConfigValues(merged)
  validateCapabilityComposition(merged)
  return merged
}

export function validateTrustSecrets(config: TrustModuleConfig, env: NodeJS.ProcessEnv = process.env): void {
  const missing: Array<{name: string; description: string}> = []
  if (!env[config.secrets.signingKeyEnv]) {
    missing.push({name: config.secrets.signingKeyEnv, description: "Clé de signature des preuves et credentials."})
  }
  if (!env[config.secrets.encryptionKeyEnv]) {
    missing.push({name: config.secrets.encryptionKeyEnv, description: "Clé de chiffrement des données sensibles."})
  }
  if (missing.length) {
    throw new TrustError(TRUST_ERRORS.SECRET_MISSING, {
      missing: missing.map(entry => entry.name),
      issues: missing,
      hint: `Définissez ${missing.map(entry => entry.name).join(" et ")} dans l'environnement.`,
    })
  }
}

export function configPath(workdir: string): string | null {
  for (const stem of MODULE_CONFIG_STEMS) {
    const target = path.join(workdir, stem)
    if (fs.existsSync(target)) return target
  }
  return null
}

export async function loadModuleConfig(workdir: string): Promise<TrustModuleConfigInput | null> {
  const file = configPath(workdir)
  if (!file) return null
  try {
    if (file.endsWith(".json")) {
      const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as unknown
      if (!isPlainObject(parsed)) {
        throw new Error("La configuration doit être un objet JSON.")
      }
      if (parsed.configVersion !== undefined && parsed.configVersion !== CONFIG_VERSION) {
        throw new TrustError(TRUST_ERRORS.CONFIG_INVALID, {
          field: "configVersion",
          configured: parsed.configVersion,
          supported: CONFIG_VERSION,
          hint: "Consultez le guide de migration de @raiton/trust.",
        })
      }
      return parsed as TrustModuleConfigInput
    }
    const module = await import(pathToFileURL(file).href)
    const value = module?.default ?? module
    return isPlainObject(value) ? value as TrustModuleConfigInput : null
  } catch (error) {
    if (error instanceof TrustError) throw error
    throw new TrustError(TRUST_ERRORS.CONFIG_INVALID, {
      file: path.relative(workdir, file),
      message: error instanceof Error ? error.message : String(error),
      hint: `Corrigez ${path.relative(workdir, file)}.`,
    })
  }
}

export function writeModuleConfig(workdir: string, config: TrustModuleConfigInput, force = false): string {
  const existing = configPath(workdir)
  if (existing && !force) {
    throw new TrustError(TRUST_ERRORS.CONFIRMATION_REQUIRED, {
      file: path.relative(workdir, existing),
      hint: "Utilisez --force ou --yes pour remplacer la configuration existante.",
    })
  }
  const target = path.join(workdir, CONFIG_FILE)
  const payload = {configVersion: CONFIG_VERSION, ...config}
  fs.mkdirSync(path.dirname(target), {recursive: true})
  fs.writeFileSync(target, JSON.stringify(payload, null, 2) + "\n", "utf-8")
  return target
}

export function capabilitySummary(input?: TrustInput): Array<{
  id: CapabilityId
  code: CapabilityCode
  label: string
  enabled: boolean
  requires: readonly CapabilityId[]
}> {
  const enabled = new Set(resolveCapabilities(input?.capabilities ?? DEFAULT_TRUST_CONFIG.capabilities))
  return CAPABILITY_DEFINITIONS.map(definition => ({
    id: definition.id,
    code: definition.code,
    label: definition.label,
    enabled: enabled.has(definition.id),
    requires: definition.requires,
  }))
}
