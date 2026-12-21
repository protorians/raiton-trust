import {defineTool} from "raiton/framework"
import {TrustRuntime} from "../kernel.ts"
import type {TrustOperationContext} from "../types.ts"
import {TRUST_ERRORS, TrustError} from "../errors.ts"

function kernel() {
  return TrustRuntime.require()
}

function ctxOf(input: Record<string, unknown>): TrustOperationContext {
  return {
    actorId: typeof input.actorId === "string" ? input.actorId : "agent",
    tenantId: typeof input.tenantId === "string" ? input.tenantId : null,
    correlationId: typeof input.correlationId === "string" ? input.correlationId : null,
  }
}

/**
 * Agent tools exposed when @raiton/agents or @raiton/ai is active.
 *
 * They are thin adapters over the same kernel services as REST/MCP/CLI and
 * never delegate an authorization or scoring decision to a model.
 */
export const trustVerifyTool = defineTool({
  name: "trust.verify",
  description: "Vérifier une identité, une entreprise, une credential, une présentation ou un horodatage.",
  scopes: ["trust:verify"],
  inputSchema: {
    type: "object",
    required: ["kind", "id"],
    properties: {
      kind: {type: "string"},
      id: {type: "string"},
      payload: {type: "object"},
      actorId: {type: "string"},
      tenantId: {type: "string"},
      correlationId: {type: "string"},
    },
  },
  async execute(input) {
    const ctx = ctxOf(input)
    const kind = String(input.kind)
    const id = String(input.id)
    const k = kernel()
    switch (kind) {
      case "identity": return k.kyc.get(id, ctx)
      case "business": return k.kyb.get(id, ctx)
      case "screening": return k.aml.get(id, ctx)
      case "credential": return k.verifiableCredentials.verifyCredential(id, ctx)
      case "presentation": return k.verifiableCredentials.verifyPresentation({presentationId: id}, ctx)
      case "signature": return k.eSignature.verifyRequest(id, ctx)
      case "timestamp": return k.timestamping.verify({tokenId: id}, ctx)
      case "personhood": return k.personhood.verifyProof(id, ctx)
      default:
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {
          field: "kind",
          allowed: ["identity", "business", "screening", "credential", "presentation", "signature", "timestamp", "personhood"],
        })
    }
  },
})

export const trustIssueTool = defineTool({
  name: "trust.issue",
  description: "Émettre une credential, une demande de signature, un horodatage ou une preuve de personhood.",
  scopes: ["trust:issue"],
  inputSchema: {
    type: "object",
    required: ["kind", "payload"],
    properties: {
      kind: {type: "string"},
      payload: {type: "object"},
      actorId: {type: "string"},
      tenantId: {type: "string"},
      correlationId: {type: "string"},
    },
  },
  async execute(input) {
    const ctx = ctxOf(input)
    const payload = (input.payload ?? {}) as any
    const kind = String(input.kind)
    const k = kernel()
    switch (kind) {
      case "credential": return k.verifiableCredentials.issue(payload, ctx)
      case "signature": return k.eSignature.createRequest(payload, ctx)
      case "timestamp": return k.timestamping.issue(payload, ctx)
      case "personhood": return k.personhood.issueProof(payload, ctx)
      case "challenge": return k.personhood.createChallenge(payload, ctx)
      case "identity": return k.kyc.createRequest(payload, ctx)
      case "business": return k.kyb.createRequest(payload, ctx)
      case "screening": return k.aml.screen(payload, ctx)
      case "wallet": return k.wallet.create(payload, ctx)
      default:
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "kind"})
    }
  },
})

export const trustPresentTool = defineTool({
  name: "trust.present",
  description: "Créer une présentation sélective d'une credential.",
  scopes: ["trust:present"],
  inputSchema: {
    type: "object",
    required: ["credentialId", "verifier"],
    properties: {
      credentialId: {type: "string"},
      verifier: {type: "string"},
      disclosedClaims: {type: "array", items: {type: "string"}},
      challenge: {type: "string"},
      walletId: {type: "string"},
      actorId: {type: "string"},
      tenantId: {type: "string"},
      correlationId: {type: "string"},
    },
  },
  async execute(input) {
    const ctx = ctxOf(input)
    const credentialId = String(input.credentialId)
    const verifier = String(input.verifier)
    const disclosedClaims = Array.isArray(input.disclosedClaims) ? input.disclosedClaims.map(String) : undefined
    if (typeof input.walletId === "string" && input.walletId) {
      return kernel().wallet.present(input.walletId, {
        credentialId,
        verifier,
        disclosedClaims,
        challenge: input.challenge as string | undefined,
      }, ctx)
    }
    return kernel().verifiableCredentials.present({
      credentialId,
      verifier,
      disclosedClaims,
      challenge: input.challenge as string | undefined,
    }, ctx)
  },
})

export const trustRevokeTool = defineTool({
  name: "trust.revoke",
  description: "Révoquer une credential, un wallet ou une preuve de personhood.",
  scopes: ["trust:revoke"],
  destructive: true,
  inputSchema: {
    type: "object",
    required: ["kind", "id", "reason"],
    properties: {
      kind: {type: "string"},
      id: {type: "string"},
      reason: {type: "string"},
      actorId: {type: "string"},
      tenantId: {type: "string"},
      correlationId: {type: "string"},
    },
  },
  async execute(input) {
    const ctx = ctxOf(input)
    const kind = String(input.kind)
    const id = String(input.id)
    const reason = String(input.reason)
    switch (kind) {
      case "credential": return kernel().verifiableCredentials.revoke(id, {reason}, ctx)
      case "wallet": return kernel().wallet.revoke(id, {reason}, ctx)
      case "personhood": return kernel().personhood.revokeProof(id, reason, ctx)
      default:
        throw new TrustError(TRUST_ERRORS.VALIDATION_FAILED, {field: "kind", allowed: ["credential", "wallet", "personhood"]})
    }
  },
})

export const TRUST_AGENT_TOOLS = [
  trustVerifyTool,
  trustIssueTool,
  trustPresentTool,
  trustRevokeTool,
] as const
