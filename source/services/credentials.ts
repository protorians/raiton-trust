import {randomUUID} from "node:crypto"
import type {TrustKernel} from "../kernel.ts"
import {
  type ClaimDisclosure,
  type CredentialFormat,
  type CredentialProof,
  type Presentation,
  type PresentationCheckResult,
  type PresentationResult,
  type Revocation,
  type TrustOperationContext,
  type VerifiableCredential,
} from "../types.ts"
import {TRUST_ERRORS, TrustError, trustErrorFor} from "../errors.ts"
import {
  TrustCredentialIssued,
  TrustCredentialPresented,
  TrustCredentialVerified,
  TrustCredentialRevoked,
} from "../events.ts"
import {base64UrlDecode, base64UrlEncode, canonicalize, jwtLike, sha256Hex} from "./shared.ts"

export interface IssueCredentialInput {
  subjectId: string
  claims: Record<string, unknown>
  schema: string
  format?: CredentialFormat
  issuer?: string
  type?: string[]
  expiresAt?: string | null
  expiresInSeconds?: number
  metadata?: Record<string, unknown>
}

export interface PresentCredentialInput {
  credentialId: string
  verifier: string
  disclosedClaims?: string[]
  challenge?: string
  holder?: string
}

export interface RevokeCredentialInput {
  reason: string
}

export interface CredentialVerificationResult {
  valid: boolean
  credentialId: string
  checkedAt: string
  checks: {
    signature: boolean
    issuer: boolean
    expiry: boolean
    revocation: boolean
    schema: boolean
    format: boolean
    structure: boolean
  }
  errors: Array<{code: string; message: string}>
}

export interface PresentationVerification extends PresentationResult {
  presentationId: string
}

export type RevocationResult = VerifiableCredential & {revocation: Revocation}

export interface CredentialFilter {
  subjectId?: string
  schema?: string
  format?: CredentialFormat
  status?: VerifiableCredential["status"]
}

const SUPPORTED_FORMATS: CredentialFormat[] = ["w3c-vc", "sd-jwt", "mdl"]

function claimSalt(credentialId: string, name: string): string {
  return sha256Hex(`${credentialId}:${name}:salt`).slice(0, 16)
}

function claimHash(salt: string, name: string, value: unknown): string {
  return sha256Hex(`${salt}:${name}:${canonicalize(value)}`)
}

function credentialCore(credential: Pick<
  VerifiableCredential,
  "id" | "format" | "schema" | "issuer" | "type" | "subjectId" | "claimCommitments" | "disclosureRoot" | "issuedAt" | "expiresAt"
>) {
  return {
    id: credential.id,
    format: credential.format,
    schema: credential.schema,
    issuer: credential.issuer,
    type: credential.type,
    subjectId: credential.subjectId,
    claimCommitments: credential.claimCommitments,
    disclosureRoot: credential.disclosureRoot,
    issuedAt: credential.issuedAt,
    expiresAt: credential.expiresAt ?? null,
  }
}

function presentationPayload(presentation: Pick<
  Presentation,
  "credentialId" | "format" | "verifier" | "holder" | "challenge" | "disclosedPaths" | "disclosures"
>) {
  return {
    credentialId: presentation.credentialId,
    format: presentation.format,
    verifier: presentation.verifier,
    holder: presentation.holder,
    challenge: presentation.challenge ?? null,
    disclosedPaths: presentation.disclosedPaths,
    disclosureHashes: presentation.disclosures.map(disclosure => disclosure.hash),
  }
}

function disclosureToken(disclosure: ClaimDisclosure): string {
  return base64UrlEncode(canonicalize({name: disclosure.name, salt: disclosure.salt, value: disclosure.value}))
}

export class VerifiableCredentialsService {
  constructor(private readonly kernel: TrustKernel) {}

  private assertSchema(schema: string): void {
    if (typeof schema !== "string" || !this.kernel.config.verifiableCredentials.schemas.includes(schema)) {
      throw new TrustError(TRUST_ERRORS.CREDENTIAL_SCHEMA_UNKNOWN, {
        schema,
        known: this.kernel.config.verifiableCredentials.schemas,
      })
    }
  }

  private assertFormat(format: string): asserts format is CredentialFormat {
    if (!SUPPORTED_FORMATS.includes(format as CredentialFormat)
      || !this.kernel.config.verifiableCredentials.formats.includes(format as CredentialFormat)) {
      throw new TrustError(TRUST_ERRORS.CREDENTIAL_FORMAT_UNSUPPORTED, {
        format,
        supported: this.kernel.config.verifiableCredentials.formats,
      })
    }
  }

  private serialize(
    format: CredentialFormat,
    core: ReturnType<typeof credentialCore>,
    claims: Record<string, unknown>,
    proof: CredentialProof,
  ): string {
    if (format === "w3c-vc") {
      return JSON.stringify({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        id: core.id,
        type: core.type,
        issuer: core.issuer,
        issuanceDate: core.issuedAt,
        ...(core.expiresAt ? {expirationDate: core.expiresAt} : {}),
        credentialSubject: {id: core.subjectId, ...claims},
        credentialSchema: {id: core.schema, type: "JsonSchema"},
        proof: {...proof, proofPurpose: "assertionMethod"},
      })
    }
    if (format === "sd-jwt") {
      const header = {alg: proof.algorithm, typ: "vc+sd-jwt"}
      const disclosures = Object.entries(core.claimCommitments)
        .map(([name]) => {
          const salt = claimSalt(core.id, name)
          return base64UrlEncode(canonicalize({name, salt, value: claims[name]}))
        })
        .join("~")
      return `${jwtLike(header, core, proof.signature)}${disclosures ? `~${disclosures}` : ""}`
    }
    const mdl = {
      docType: core.schema,
      version: "1.0",
      issuer: core.issuer,
      validity: {from: core.issuedAt, until: core.expiresAt},
      core,
      proof,
    }
    return `mdl.${base64UrlEncode(canonicalize(mdl))}`
  }

  async issue(input: IssueCredentialInput, ctx: TrustOperationContext = {}): Promise<VerifiableCredential> {
    this.kernel.assertCapability("verifiable-credentials")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.subjectId || !String(input.subjectId).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "subjectId"})
    }
    if (!input.claims || typeof input.claims !== "object" || Array.isArray(input.claims)) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "claims", hint: "Les attributs doivent être un objet."})
    }
    this.assertSchema(String(input.schema ?? ""))
    const format = (input.format ?? this.kernel.config.verifiableCredentials.defaultFormat) as CredentialFormat
    this.assertFormat(format)
    const id = randomUUID()
    const issuer = input.issuer ?? this.kernel.config.verifiableCredentials.issuer
    if (!issuer || typeof issuer !== "string") {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "issuer"})
    }
    const issuedAtMs = this.kernel.now()
    const issuedAt = new Date(issuedAtMs).toISOString()
    let expiresAt: string | null
    if (input.expiresAt === null) {
      expiresAt = null
    } else if (input.expiresAt !== undefined) {
      const parsed = Date.parse(input.expiresAt)
      if (!Number.isFinite(parsed)) {
        throw new TrustError(TRUST_ERRORS.CREDENTIAL_INVALID, {field: "expiresAt", value: input.expiresAt})
      }
      if (parsed <= issuedAtMs) {
        throw new TrustError(TRUST_ERRORS.CREDENTIAL_INVALID, {field: "expiresAt", hint: "L'expiration doit être postérieure à l'émission."})
      }
      expiresAt = new Date(parsed).toISOString()
    } else {
      const seconds = input.expiresInSeconds ?? this.kernel.config.verifiableCredentials.defaultValiditySeconds
      if (!Number.isFinite(seconds) || seconds <= 0) {
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "expiresInSeconds", value: seconds})
      }
      expiresAt = new Date(issuedAtMs + seconds * 1000).toISOString()
    }
    const claims = structuredClone(input.claims)
    const claimCommitments: Record<string, string> = {}
    for (const [name, value] of Object.entries(claims)) {
      claimCommitments[name] = claimHash(claimSalt(id, name), name, value)
    }
    const disclosureRoot = sha256Hex(canonicalize(claimCommitments))
    const type = [...new Set(["VerifiableCredential", ...(input.type ?? [String(input.schema)])])]
    const core = {
      id,
      format,
      schema: String(input.schema),
      issuer,
      type,
      subjectId: String(input.subjectId),
      claimCommitments,
      disclosureRoot,
      issuedAt,
      expiresAt,
    }
    const signed = await this.kernel.sign(core, "credential", ctx)
    const proof: CredentialProof = {
      type: format === "w3c-vc" ? "DataIntegrityProof" : format === "sd-jwt" ? "SD-JWT" : "mDL",
      created: issuedAt,
      verificationMethod: signed.verificationMethod,
      signature: signed.signature,
      algorithm: signed.algorithm,
    }
    const serialized = this.serialize(format, core, claims, proof)
    const record = await this.kernel.adapter.credentials.create({
      id,
      format,
      schema: core.schema,
      issuer,
      type,
      subjectId: core.subjectId,
      claims,
      claimCommitments,
      disclosureRoot,
      issuedAt,
      expiresAt,
      status: "active",
      proof,
      serialized,
      metadata: input.metadata,
      tenantId,
    })
    await this.kernel.recordAudit("credential", record.id, "credential.issue", "issued", ctx, {
      format,
      schema: record.schema,
      issuer,
      subjectId: record.subjectId,
      expiresAt,
    })
    await this.kernel.publish(TrustCredentialIssued, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      credentialId: record.id,
      format,
      schema: record.schema,
      issuer,
      subjectId: record.subjectId,
      ...(expiresAt ? {expiresAt} : {}),
    }, ctx)
    return record
  }

  async get(id: string, ctx: TrustOperationContext = {}): Promise<VerifiableCredential> {
    this.kernel.assertCapability("verifiable-credentials")
    return this.kernel.scopedFind(this.kernel.adapter.credentials, id, ctx, TRUST_ERRORS.CREDENTIAL_NOT_FOUND)
  }

  async list(filter: CredentialFilter = {}, ctx: TrustOperationContext = {}): Promise<VerifiableCredential[]> {
    this.kernel.assertCapability("verifiable-credentials")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<VerifiableCredential> = {tenantId}
    if (filter.subjectId) where.subjectId = filter.subjectId
    if (filter.schema) where.schema = filter.schema
    if (filter.format) where.format = filter.format
    if (filter.status) where.status = filter.status
    return this.kernel.adapter.credentials.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async checkCredential(id: string, ctx: TrustOperationContext = {}): Promise<CredentialVerificationResult> {
    const credential = await this.get(id, ctx)
    const checks = {
      signature: true,
      issuer: Boolean(credential.issuer),
      expiry: true,
      revocation: credential.status !== "revoked",
      schema: this.kernel.config.verifiableCredentials.schemas.includes(credential.schema),
      format: SUPPORTED_FORMATS.includes(credential.format) && this.kernel.config.verifiableCredentials.formats.includes(credential.format),
      structure: true,
    }
    const errors: Array<{code: string; message: string}> = []
    const add = (code: string, message: string) => errors.push({code, message})
    if (!checks.schema) add(TRUST_ERRORS.CREDENTIAL_SCHEMA_UNKNOWN.code, `Schéma inconnu: ${credential.schema}`)
    if (!checks.format) add(TRUST_ERRORS.CREDENTIAL_FORMAT_UNSUPPORTED.code, `Format non supporté: ${credential.format}`)
    if (credential.expiresAt && Date.parse(credential.expiresAt) <= this.kernel.now()) {
      checks.expiry = false
      add(TRUST_ERRORS.CREDENTIAL_EXPIRED.code, "La credential a expiré.")
    }
    if (!checks.revocation) add(TRUST_ERRORS.CREDENTIAL_REVOKED.code, "La credential a été révoquée.")
    try {
      if (credential.format === "w3c-vc") {
        const parsed = JSON.parse(credential.serialized)
        if (!Array.isArray(parsed?.type) || !parsed.type.includes("VerifiableCredential") || !parsed?.proof) {
          checks.structure = false
        }
      } else if (credential.format === "sd-jwt") {
        if (credential.serialized.split("~")[0].split(".").length !== 3) checks.structure = false
      } else if (credential.format === "mdl") {
        if (!credential.serialized.startsWith("mdl.")) checks.structure = false
        else JSON.parse(base64UrlDecode(credential.serialized.slice(4)))
      }
    } catch {
      checks.structure = false
    }
    if (!checks.structure) add(TRUST_ERRORS.CREDENTIAL_INVALID.code, "La structure sérialisée de la credential est invalide.")
    const signatureValid = await this.kernel.verify(
      credentialCore(credential),
      credential.proof.signature,
      "credential",
      ctx,
      credential.proof.verificationMethod,
    )
    if (!signatureValid) {
      checks.signature = false
      add(TRUST_ERRORS.PROOF_INVALID.code, "La preuve de la credential est invalide.")
    }
    return {
      valid: errors.length === 0,
      credentialId: credential.id,
      checkedAt: this.kernel.iso(),
      checks,
      errors,
    }
  }

  async verifyCredential(id: string, ctx: TrustOperationContext = {}): Promise<CredentialVerificationResult> {
    this.kernel.assertCapability("verifiable-credentials")
    const result = await this.checkCredential(id, ctx)
    if (!result.valid) {
      const first = result.errors[0]
      throw new TrustError(trustErrorFor(first.code), {credentialId: id, errors: result.errors})
    }
    const credential = await this.get(id, ctx)
    await this.kernel.recordAudit("credential", credential.id, "credential.verify", "valid", ctx, {
      format: credential.format,
      schema: credential.schema,
    })
    return result
  }

  async present(input: PresentCredentialInput, ctx: TrustOperationContext = {}): Promise<Presentation> {
    this.kernel.assertCapability("verifiable-credentials")
    const tenantId = this.kernel.tenantOf(ctx)
    if (!input?.credentialId) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "credentialId"})
    }
    if (!input.verifier || !String(input.verifier).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "verifier"})
    }
    const credential = await this.get(input.credentialId, ctx)
    if (credential.status === "revoked") {
      throw new TrustError(TRUST_ERRORS.CREDENTIAL_REVOKED, {credentialId: credential.id})
    }
    if (credential.expiresAt && Date.parse(credential.expiresAt) <= this.kernel.now()) {
      throw new TrustError(TRUST_ERRORS.CREDENTIAL_EXPIRED, {credentialId: credential.id})
    }
    this.assertSchema(credential.schema)
    this.assertFormat(credential.format)
    const allClaims = Object.keys(credential.claims)
    const selected = input.disclosedClaims === undefined ? allClaims : input.disclosedClaims.map(String)
    const unknown = selected.filter(name => !allClaims.includes(name))
    if (unknown.length) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
        field: "disclosedClaims",
        unknown,
        available: allClaims,
      })
    }
    const uniqueSelected = [...new Set(selected)]
    const disclosures: ClaimDisclosure[] = uniqueSelected.map(name => {
      const salt = claimSalt(credential.id, name)
      const value = credential.claims[name]
      return {name, salt, value, hash: claimHash(salt, name, value)}
    })
    for (const disclosure of disclosures) {
      if (disclosure.hash !== credential.claimCommitments[disclosure.name]) {
        throw new TrustError(TRUST_ERRORS.PROOF_INVALID, {field: "claimCommitments", claim: disclosure.name})
      }
    }
    const disclosedClaims = Object.fromEntries(disclosures.map(disclosure => [disclosure.name, disclosure.value]))
    const holder = input.holder ?? credential.subjectId
    const challenge = input.challenge ?? null
    const versionId = randomUUID()
    const payload = {
      credentialId: credential.id,
      format: credential.format,
      verifier: input.verifier,
      holder,
      challenge,
      disclosedPaths: uniqueSelected,
      disclosureHashes: disclosures.map(disclosure => disclosure.hash),
    }
    const signed = await this.kernel.sign(payload, "presentation", ctx)
    const proof = {
      signature: signed.signature,
      algorithm: signed.algorithm,
      verificationMethod: signed.verificationMethod,
      created: this.kernel.iso(),
    }
    const core = credentialCore(credential)
    let presentation: string
    if (credential.format === "w3c-vc") {
      presentation = JSON.stringify({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        type: ["VerifiablePresentation"],
        holder,
        verifier: input.verifier,
        ...(challenge ? {challenge} : {}),
        verifiableCredential: {...core, proof: credential.proof},
        disclosures,
        proof,
      })
    } else if (credential.format === "sd-jwt") {
      const header = {alg: proof.algorithm, typ: "vp+sd-jwt"}
      const sdPayload = {
        core,
        credentialProof: credential.proof,
        verifier: input.verifier,
        holder,
        challenge,
      }
      const tokens = disclosures.map(disclosureToken)
      presentation = `${jwtLike(header, sdPayload, proof.signature)}${tokens.length ? `~${tokens.join("~")}` : ""}`
    } else {
      const mdl = {
        docType: credential.schema,
        version: "1.0",
        core,
        credentialProof: credential.proof,
        verifier: input.verifier,
        holder,
        challenge,
        disclosures,
        proof,
      }
      presentation = `mdl.${base64UrlEncode(canonicalize(mdl))}`
    }
    const record = await this.kernel.adapter.presentations.create({
      id: versionId,
      credentialId: credential.id,
      format: credential.format,
      holder,
      verifier: input.verifier,
      disclosedClaims,
      disclosedPaths: uniqueSelected,
      hiddenCount: allClaims.length - uniqueSelected.length,
      disclosures,
      presentation,
      challenge,
      proof,
      verified: false,
      result: null,
      tenantId,
    })
    await this.kernel.recordAudit("presentation", record.id, "credential.present", "presented", ctx, {
      credentialId: credential.id,
      verifier: input.verifier,
      format: credential.format,
      disclosedCount: uniqueSelected.length,
      hiddenCount: record.hiddenCount,
    })
    await this.kernel.publish(TrustCredentialPresented, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      presentationId: record.id,
      credentialId: credential.id,
      verifier: input.verifier,
      format: credential.format,
      disclosedCount: uniqueSelected.length,
      hiddenCount: record.hiddenCount,
    }, ctx)
    return record
  }

  async getPresentation(id: string, ctx: TrustOperationContext = {}): Promise<Presentation> {
    this.kernel.assertCapability("verifiable-credentials")
    return this.kernel.scopedFind(this.kernel.adapter.presentations, id, ctx, TRUST_ERRORS.PRESENTATION_NOT_FOUND)
  }

  async listPresentations(
    filter: {credentialId?: string; verifier?: string} = {},
    ctx: TrustOperationContext = {},
  ): Promise<Presentation[]> {
    this.kernel.assertCapability("verifiable-credentials")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<Presentation> = {tenantId}
    if (filter.credentialId) where.credentialId = filter.credentialId
    if (filter.verifier) where.verifier = filter.verifier
    return this.kernel.adapter.presentations.findMany(where, {orderBy: "createdAt", order: "desc"})
  }

  async verifyPresentation(
    input: string | {presentationId?: string; token?: string; verifier?: string},
    ctx: TrustOperationContext = {},
  ): Promise<PresentationVerification> {
    this.kernel.assertCapability("verifiable-credentials")
    const tenantId = this.kernel.tenantOf(ctx)
    let presentation: Presentation | null
    if (typeof input === "string") {
      const byId = await this.kernel.adapter.presentations.findById(input)
      if (byId && (!this.kernel.config.multiTenant || (byId.tenantId ?? null) === tenantId)) {
        presentation = byId
      } else {
        presentation = await this.kernel.adapter.presentations.findOne({presentation: input, tenantId})
      }
    } else if (input?.presentationId) {
      presentation = await this.kernel.scopedFind(
        this.kernel.adapter.presentations,
        input.presentationId,
        ctx,
        TRUST_ERRORS.PRESENTATION_NOT_FOUND,
      )
    } else if (input?.token) {
      presentation = await this.kernel.adapter.presentations.findOne({presentation: input.token, tenantId})
    } else {
      presentation = null
    }
    if (!presentation) {
      throw new TrustError(TRUST_ERRORS.PRESENTATION_NOT_FOUND, {hint: "Fournissez un identifiant ou un jeton de présentation."})
    }
    const checks: PresentationCheckResult = {
      signature: true,
      issuer: true,
      expiry: true,
      revocation: true,
      schema: true,
      attributes: true,
    }
    const errors: Array<{code: string; message: string}> = []
    const add = (code: string, message: string) => errors.push({code, message})

    if (typeof input === "object" && input?.verifier && input.verifier !== presentation.verifier) {
      add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Le vérificateur ne correspond pas à la présentation.")
    }
    const credential = await this.kernel.adapter.credentials.findById(presentation.credentialId)
    if (!credential || (this.kernel.config.multiTenant && credential.tenantId !== tenantId) || credential.tenantId !== presentation.tenantId) {
      add(TRUST_ERRORS.CREDENTIAL_NOT_FOUND.code, "Credential sous-jacente introuvable.")
      checks.issuer = false
    }
    if (credential) {
      if (credential.status === "revoked") {
        checks.revocation = false
        add(TRUST_ERRORS.CREDENTIAL_REVOKED.code, "La credential a été révoquée.")
      }
      if (credential.expiresAt && Date.parse(credential.expiresAt) <= this.kernel.now()) {
        checks.expiry = false
        add(TRUST_ERRORS.CREDENTIAL_EXPIRED.code, "La credential a expiré.")
      }
      if (!this.kernel.config.verifiableCredentials.schemas.includes(credential.schema)) {
        checks.schema = false
        add(TRUST_ERRORS.CREDENTIAL_SCHEMA_UNKNOWN.code, `Schéma inconnu: ${credential.schema}`)
      }
      if (!SUPPORTED_FORMATS.includes(credential.format)
        || !this.kernel.config.verifiableCredentials.formats.includes(credential.format)
        || credential.format !== presentation.format) {
        add(TRUST_ERRORS.CREDENTIAL_FORMAT_UNSUPPORTED.code, "Format de présentation incompatible.")
      }
      const coreValid = await this.kernel.verify(
        credentialCore(credential),
        credential.proof.signature,
        "credential",
        ctx,
        credential.proof.verificationMethod,
      )
      if (!coreValid) {
        checks.signature = false
        add(TRUST_ERRORS.PROOF_INVALID.code, "La preuve d'émission de la credential est invalide.")
      }
      if (!credential.issuer) {
        checks.issuer = false
        add(TRUST_ERRORS.PROOF_INVALID.code, "L'émetteur de la credential est absent.")
      }
    }
    const presentationSignature = await this.kernel.verify(
      presentationPayload(presentation),
      presentation.proof.signature,
      "presentation",
      ctx,
      presentation.proof.verificationMethod,
    )
    if (!presentationSignature) {
      checks.signature = false
      add(TRUST_ERRORS.PROOF_INVALID.code, "La preuve de présentation est invalide.")
    }
    // Structural verification of the serialized presentation token.
    try {
      if (presentation.format === "w3c-vc") {
        const parsed = JSON.parse(presentation.presentation)
        if (parsed?.type?.includes?.("VerifiablePresentation") !== true || parsed?.verifiableCredential?.id !== presentation.credentialId) {
          checks.attributes = false
          add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Structure W3C VC invalide.")
        }
      } else if (presentation.format === "sd-jwt") {
        const [jwt] = presentation.presentation.split("~")
        if (jwt.split(".").length !== 3) {
          checks.attributes = false
          add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Jeton SD-JWT malformé.")
        }
      } else {
        if (!presentation.presentation.startsWith("mdl.")) {
          checks.attributes = false
          add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Jeton mDL malformé.")
        } else {
          const parsed = JSON.parse(base64UrlDecode(presentation.presentation.slice(4)))
          if (!parsed?.core || parsed.core.id !== presentation.credentialId
            || (credential && parsed?.docType !== credential.schema)) {
            checks.attributes = false
            add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Structure mDL invalide.")
          }
        }
      }
    } catch {
      checks.attributes = false
      add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Présentation sérialisée malformée.")
    }
    if (credential) {
      for (const disclosure of presentation.disclosures) {
        const expected = credential.claimCommitments[disclosure.name]
        const recomputed = claimHash(disclosure.salt, disclosure.name, disclosure.value)
        const matchesValue = canonicalize(credential.claims[disclosure.name]) === canonicalize(disclosure.value)
        if (!expected || expected !== recomputed || expected !== disclosure.hash || !matchesValue) {
          checks.attributes = false
          add(TRUST_ERRORS.PRESENTATION_INVALID.code, `Divulgation invalide pour l'attribut ${disclosure.name}.`)
        }
        if (!Object.prototype.hasOwnProperty.call(presentation.disclosedClaims, disclosure.name)
          || canonicalize(presentation.disclosedClaims[disclosure.name]) !== canonicalize(disclosure.value)) {
          checks.attributes = false
          add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Attribut divulgué incohérent.")
        }
      }
      if (presentation.disclosures.length !== presentation.disclosedPaths.length) {
        checks.attributes = false
        add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Nombre de divulgations incohérent.")
      }
      const expectedHidden = Object.keys(credential.claims).length - presentation.disclosures.length
      if (presentation.hiddenCount !== expectedHidden) {
        checks.attributes = false
        add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Compteur d'attributs masqués incohérent.")
      }
      if (!presentation.holder || !String(presentation.holder).trim()) {
        checks.attributes = false
        add(TRUST_ERRORS.PRESENTATION_INVALID.code, "Titulaire de la présentation absent.")
      }
    }
    const result: PresentationVerification = {
      valid: errors.length === 0,
      checkedAt: this.kernel.iso(),
      credentialId: presentation.credentialId,
      verifier: presentation.verifier,
      checks,
      disclosedClaims: presentation.disclosedClaims,
      errors,
      presentationId: presentation.id,
    }
    const updated = await this.kernel.adapter.presentations.update(presentation.id, {
      verified: result.valid,
      result,
    })
    await this.kernel.recordAudit("presentation", presentation.id, "credential.verify", result.valid ? "valid" : "invalid", ctx, {
      credentialId: presentation.credentialId,
      verifier: presentation.verifier,
      errors: errors.map(error => error.code),
      format: presentation.format,
    })
    await this.kernel.publish(TrustCredentialVerified, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      presentationId: presentation.id,
      credentialId: presentation.credentialId,
      verifier: presentation.verifier,
      valid: result.valid,
    }, ctx)
    if (!result.valid) {
      const first = errors[0]
      throw new TrustError(trustErrorFor(first.code), {
        presentationId: presentation.id,
        credentialId: presentation.credentialId,
        errors,
      })
    }
    return {...result, presentationId: updated?.id ?? presentation.id}
  }

  async revoke(id: string, input: RevokeCredentialInput, ctx: TrustOperationContext = {}): Promise<RevocationResult> {
    this.kernel.assertCapability("verifiable-credentials")
    const credential = await this.get(id, ctx)
    if (credential.status === "revoked") {
      throw new TrustError(TRUST_ERRORS.CREDENTIAL_ALREADY_REVOKED, {credentialId: id})
    }
    if (!input?.reason || !String(input.reason).trim()) {
      throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "reason", hint: "Indiquez le motif de révocation."})
    }
    const revokedAt = this.kernel.iso()
    const reason = String(input.reason).trim()
    const proof = await this.kernel.sign({credentialId: credential.id, reason, revokedAt}, "revocation", ctx)
    const revocation = await this.kernel.adapter.revocations.create({
      targetType: "credential",
      targetId: credential.id,
      credentialId: credential.id,
      reason,
      revokedAt,
      revokedBy: ctx.actorId ?? null,
      proof: {signature: proof.signature, algorithm: proof.algorithm, issuedAt: revokedAt},
      evidence: {
        credentialProof: credential.proof.signature,
        schema: credential.schema,
        issuer: credential.issuer,
        subjectId: credential.subjectId,
      },
      tenantId: credential.tenantId ?? null,
    })
    const updated = await this.kernel.adapter.credentials.update(credential.id, {
      status: "revoked",
      revokedAt,
      revocationReason: reason,
    })
    if (this.kernel.hooks.vault?.revoke) {
      try {
        await this.kernel.hooks.vault.revoke({
          resourceType: "credential",
          resourceId: credential.id,
          reason,
          tenantId: credential.tenantId ?? null,
        })
      } catch {
        // The revocation is authoritative in trust storage; the vault hook is best-effort.
      }
    }
    await this.kernel.recordAudit("credential", credential.id, "credential.revoke", "revoked", ctx, {
      reason,
      revocationId: revocation.id,
    })
    await this.kernel.publish(TrustCredentialRevoked, {
      eventId: randomUUID(),
      occurredAt: this.kernel.iso(),
      credentialId: credential.id,
      revocationId: revocation.id,
      reason,
    }, ctx)
    return {...updated!, revocation}
  }

  async listRevocations(
    filter: {targetId?: string; credentialId?: string} = {},
    ctx: TrustOperationContext = {},
  ): Promise<Revocation[]> {
    this.kernel.assertCapability("verifiable-credentials")
    const tenantId = this.kernel.tenantOf(ctx)
    const where: Partial<Revocation> = {tenantId}
    if (filter.targetId) where.targetId = filter.targetId
    if (filter.credentialId) where.credentialId = filter.credentialId
    return this.kernel.adapter.revocations.findMany(where, {orderBy: "revokedAt", order: "desc"})
  }
}
