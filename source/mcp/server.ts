import "reflect-metadata"
import {Hookable, McpArg, McpServer, McpTool} from "raiton/framework"
import {TrustRuntime} from "../kernel.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"
import type {TrustOperationContext} from "../types.ts"

function trust() {
  return TrustRuntime.require()
}

function ctxOf(actorId?: string, tenantId?: string, correlationId?: string): TrustOperationContext {
  return {actorId: actorId ?? "mcp", tenantId: tenantId ?? null, correlationId: correlationId ?? null}
}

function extractId(id: string | undefined, payload: any): string | undefined {
  if (id) return id
  if (typeof payload === "string") return payload
  if (payload && typeof payload === "object") {
    return payload.id ?? payload.credentialId ?? payload.presentationId ?? payload.businessId
      ?? payload.screeningId ?? payload.requestId ?? payload.proofId ?? payload.walletId ?? payload.tokenId
  }
  return undefined
}

/**
 * MCP surface of @raiton/trust. Every tool delegates to the exact same service
 * as REST, GraphQL and the CLI. Scopes, audit and rate limiting are enforced by
 * the Raiton runtime before the method runs.
 */
@Hookable()
@McpServer({
  name: "trust",
  version: "0.1.0-beta.2",
  description: "Confiance numérique : KYC/KYB, AML, preuves d'identité, credentials vérifiables, e-signature, horodatage, personhood et wallet.",
  path: "/mcp/trust",
  rateLimitPerMinute: 60,
})
export class TrustMcpServer {
  @McpTool({
    name: "trust.verify",
    description: "Vérifier une identité, une entreprise, un screening, une credential, une présentation, un horodatage ou une preuve de personhood.",
    scopes: ["trust:verify"],
    annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true},
  })
  async verify(
    @McpArg("kind", "identity, business, screening, credential, presentation, identity-proofing, signature, timestamp, personhood") kind: string,
    @McpArg({name: "id", description: "Identifiant de la ressource", required: false}) id?: string,
    @McpArg({name: "payload", description: "Charge utile complémentaire", required: false}) payload?: any,
    @McpArg({name: "actorId", description: "Acteur", required: false}) actorId?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
    @McpArg({name: "correlationId", description: "Corrélation", required: false}) correlationId?: string,
  ) {
    const ctx = ctxOf(actorId, tenantId, correlationId)
    const target = extractId(id, payload)
    const k = trust()
    switch (kind) {
      case "identity":
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "id"})
        return k.kyc.get(target, ctx)
      case "business":
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "id"})
        return k.kyb.get(target, ctx)
      case "screening":
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "id"})
        return k.aml.get(target, ctx)
      case "identity-proofing":
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "id"})
        return k.identityProofing.get(target, ctx)
      case "credential":
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "credentialId"})
        return k.verifiableCredentials.verifyCredential(target, ctx)
      case "presentation":
        return k.verifiableCredentials.verifyPresentation(target ? {presentationId: target} : (payload ?? {}), ctx)
      case "signature":
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "requestId"})
        return k.eSignature.verifyRequest(target, ctx)
      case "timestamp":
        return k.timestamping.verify(target ? {tokenId: target} : (payload ?? {}), ctx)
      case "personhood":
        if (!target && payload?.subjectHash) return k.personhood.verifyProof({subjectHash: payload.subjectHash}, ctx)
        if (!target) throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "proofId"})
        return k.personhood.verifyProof(target, ctx)
      default:
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
          field: "kind",
          allowed: ["identity", "business", "screening", "credential", "presentation", "identity-proofing", "signature", "timestamp", "personhood"],
        })
    }
  }

  @McpTool({
    name: "trust.issue",
    description: "Émettre une credential, une demande de signature, un horodatage ou une preuve de personhood.",
    scopes: ["trust:issue"],
    annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false},
  })
  async issue(
    @McpArg("kind", "credential, signature, timestamp, personhood, challenge, identity, business, screening, wallet") kind: string,
    @McpArg({name: "payload", description: "Charge utile de l'émission", required: false}) payload?: any,
    @McpArg({name: "actorId", description: "Acteur", required: false}) actorId?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
    @McpArg({name: "correlationId", description: "Corrélation", required: false}) correlationId?: string,
  ) {
    const ctx = ctxOf(actorId, tenantId, correlationId)
    const input = payload ?? {}
    const k = trust()
    switch (kind) {
      case "credential": return k.verifiableCredentials.issue(input, ctx)
      case "signature": return k.eSignature.createRequest(input, ctx)
      case "timestamp": return k.timestamping.issue(input, ctx)
      case "personhood": return k.personhood.issueProof(input, ctx)
      case "challenge": return k.personhood.createChallenge(input, ctx)
      case "identity": return k.kyc.createRequest(input, ctx)
      case "business": return k.kyb.createRequest(input, ctx)
      case "screening": return k.aml.screen(input, ctx)
      case "wallet": return k.wallet.create(input, ctx)
      default:
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
          field: "kind",
          allowed: ["credential", "signature", "timestamp", "personhood", "challenge", "identity", "business", "screening", "wallet"],
        })
    }
  }

  @McpTool({
    name: "trust.present",
    description: "Présenter une credential à un vérificateur, avec divulgation sélective.",
    scopes: ["trust:present"],
    annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: false},
  })
  async present(
    @McpArg("credentialId", "Credential à présenter") credentialId: string,
    @McpArg("verifier", "Vérificateur destinataire") verifier: string,
    @McpArg({name: "disclosedClaims", description: "Attributs divulgués", required: false}) disclosedClaims?: string[],
    @McpArg({name: "challenge", description: "Challenge vérificateur", required: false}) challenge?: string,
    @McpArg({name: "walletId", description: "Wallet émetteur de la présentation", required: false}) walletId?: string,
    @McpArg({name: "actorId", description: "Acteur", required: false}) actorId?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
    @McpArg({name: "correlationId", description: "Corrélation", required: false}) correlationId?: string,
  ) {
    const ctx = ctxOf(actorId, tenantId, correlationId)
    if (walletId) {
      return trust().wallet.present(walletId, {credentialId, verifier, disclosedClaims, challenge}, ctx)
    }
    return trust().verifiableCredentials.present({credentialId, verifier, disclosedClaims, challenge}, ctx)
  }

  @McpTool({
    name: "trust.revoke",
    description: "Révoquer une credential, un wallet ou une preuve de personhood avec preuve auditable.",
    scopes: ["trust:revoke"],
    annotations: {readOnlyHint: false, destructiveHint: true, idempotentHint: false},
  })
  async revoke(
    @McpArg("kind", "credential, wallet, personhood") kind: string,
    @McpArg("id", "Identifiant de la ressource") id: string,
    @McpArg("reason", "Motif de révocation") reason: string,
    @McpArg({name: "actorId", description: "Acteur", required: false}) actorId?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
    @McpArg({name: "correlationId", description: "Corrélation", required: false}) correlationId?: string,
  ) {
    const ctx = ctxOf(actorId, tenantId, correlationId)
    switch (kind) {
      case "credential": return trust().verifiableCredentials.revoke(id, {reason}, ctx)
      case "wallet": return trust().wallet.revoke(id, {reason}, ctx)
      case "personhood": return trust().personhood.revokeProof(id, reason, ctx)
      default:
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
          field: "kind",
          allowed: ["credential", "wallet", "personhood"],
        })
    }
  }
}

export const TRUST_MCP_TOOLS = [
  {name: "trust.verify", scope: "trust:verify", scopes: ["trust:verify"], destructive: false},
  {name: "trust.issue", scope: "trust:issue", scopes: ["trust:issue"], destructive: false},
  {name: "trust.present", scope: "trust:present", scopes: ["trust:present"], destructive: false},
  {name: "trust.revoke", scope: "trust:revoke", scopes: ["trust:revoke"], destructive: true},
] as const
