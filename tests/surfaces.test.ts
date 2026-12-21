import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {CommandBus, QueryBus} from "raiton/core"
import {validateContract} from "raiton/contracts"
import {
  CreateIdentityVerificationCommand,
  DecideIdentityVerificationCommand,
  IssueCredentialCommand,
  RequestSignatureCommand,
  ScreenSubjectCommand,
  TrustHealthQuery,
  VerifyTimestampCommand,
} from "../source/cqrs/contracts.ts"
import "../source/cqrs/handlers.ts"
import {
  CreateIdentityBody,
  CreateWalletBody,
  IssueCredentialBody,
  RequestSignatureBody,
  TRUST_HTTP_CONTRACTS,
} from "../source/http/contracts.ts"
import {TrustController} from "../source/controllers/trust.controller.ts"
import {TrustMcpServer, TRUST_MCP_TOOLS} from "../source/mcp/server.ts"
import {TRUST_AGENT_TOOLS} from "../source/agents/tools.ts"
import {TrustGraphQLResolver} from "../source/graphql/resolvers.ts"
import {TRUST_STUDIO_RESOURCES} from "../source/studio/resources.ts"
import {planTrustJobs, TRUST_JOBS} from "../source/jobs.ts"
import {TRUST_ERRORS} from "../source/errors.ts"
import {ALL_CAPABILITIES, context, setupKernel} from "./helpers.ts"

const docs = [{type: "passport", number: "S-123456", fileRef: "storage://doc/s"}]
const liveness = {performed: true, score: 0.98}

describe("schema-first contracts", () => {
  it("validates CQRS command and query payloads", () => {
    expect(CreateIdentityVerificationCommand.validate({
      subjectId: "u1",
      subject: {fullName: "Ada"},
      consent: {granted: true},
    }).success).toBe(true)
    expect(CreateIdentityVerificationCommand.validate({subject: {fullName: "Ada"}}).success).toBe(false)
    expect(DecideIdentityVerificationCommand.validate({id: "v1", decision: "approve", score: 90}).success).toBe(true)
    expect(ScreenSubjectCommand.validate({subject: {name: "Ivan Petrov"}}).success).toBe(true)
    expect(IssueCredentialCommand.validate({subjectId: "u1", schema: "KycCredential", claims: {}}).success).toBe(true)
    expect(RequestSignatureCommand.validate({document: {name: "a"}, signers: []}).success).toBe(true)
    expect(VerifyTimestampCommand.validate({hash: "a".repeat(64)}).success).toBe(true)
    expect(TrustHealthQuery.validate({tenantId: "t1"}).success).toBe(true)
  })

  it("validates REST bodies from the same schema-first contracts", async () => {
    expect((await validateContract(CreateIdentityBody, {
      subjectId: "u1",
      subject: {fullName: "Ada"},
      consent: {granted: true},
    })).success).toBe(true)
    expect((await validateContract(CreateIdentityBody, {subjectId: "u1"})).success).toBe(false)
    expect((await validateContract(IssueCredentialBody, {
      subjectId: "u1",
      schema: "KycCredential",
      claims: {level: "high"},
    })).success).toBe(true)
    expect((await validateContract(IssueCredentialBody, {subjectId: "u1", claims: {}})).success).toBe(false)
    expect((await validateContract(RequestSignatureBody, {
      document: {name: "a.pdf", hash: "a".repeat(64)},
      signers: [{name: "Alice"}],
    })).success).toBe(true)
    expect((await validateContract(CreateWalletBody, {ownerId: "u1"})).success).toBe(true)
    expect((await validateContract(CreateWalletBody, {})).success).toBe(false)
  })

  it("runs the same handlers through the Raiton CQRS buses", async () => {
    const {kernel} = setupKernel()
    const created: any = await CommandBus.current.execute(CreateIdentityVerificationCommand, {
      subjectId: "cqrs-1",
      subject: {fullName: "CQRS User"},
      consent: {granted: true},
      documents: docs,
      liveness,
      actorId: "bus-actor",
      correlationId: "bus-corr",
    })
    expect(created.subjectId).toBe("cqrs-1")
    const health: any = await QueryBus.current.execute(TrustHealthQuery, {})
    expect(health.status).toBe("healthy")
    const cred: any = await CommandBus.current.execute(IssueCredentialCommand, {
      subjectId: "cqrs-1",
      schema: "KycCredential",
      claims: {level: "high"},
    })
    expect(cred.status).toBe("active")
    expect((await kernel.verifiableCredentials.get(cred.id, context())).id).toBe(cred.id)
  })
})

describe("REST, GraphQL, MCP, agents, Studio and jobs surfaces", () => {
  it("exposes a public health route and guarded controller routes", async () => {
    const {kernel, adapter} = setupKernel()
    const controller = new TrustController()
    const health = await controller.health() as any
    expect(health.status).toBe("healthy")
    const principal = {id: "operator-1", attributes: {}} as any
    const created = await controller.createIdentity(principal, {
      subjectId: "rest-1",
      subject: {fullName: "REST User"},
      consent: {granted: true},
      documents: docs,
      liveness,
    }, {headers: {}, state: {requestId: "req-rest-1"}}) as any
    expect(created.id).toBeTruthy()
    expect(created.status).toBe("documents-submitted")
    const audits = await adapter.audits.findMany({resourceId: created.id})
    expect(audits[0].actorId).toBe("operator-1")
    expect(audits[0].correlationId).toBe("req-rest-1")

    const error = (() => {
      try {
        controller.createIdentity(null, {}, {})
      } catch (caught) {
        return caught as any
      }
      return null
    })()
    expect(error?.code).toBe(TRUST_ERRORS.PERMISSION_DENIED.code)
    expect(error?.status).toBe(401)

    expect(Object.values(TRUST_HTTP_CONTRACTS).every(contract => contract.scopes.length > 0)).toBe(true)
    expect(Object.values(TRUST_HTTP_CONTRACTS).every(contract => contract.path.startsWith("/trust/"))).toBe(true)
    for (const method of [
      "health", "createIdentity", "decideIdentity", "createBusiness", "screenSubject",
      "verifyIdentityProofing", "issueCredential", "presentCredential", "verifyPresentation",
      "requestSignature", "signSignature", "completeSignature", "issueTimestamp", "verifyTimestamp",
      "createPersonhoodChallenge", "issuePersonhoodProof", "createWallet", "presentFromWallet", "revokeWallet",
    ]) {
      expect(typeof (TrustController.prototype as any)[method]).toBe("function")
    }
    expect(kernel).toBeTruthy()
  })

  it("exposes GraphQL fields delegating to the same services", async () => {
    const {kernel} = setupKernel()
    const principal = {id: "gql-user", attributes: {}} as any
    const resolver = new TrustGraphQLResolver()
    const verification = await resolver.createIdentityVerification(
      principal,
      "gql-1",
      {fullName: "Grace Hopper"},
      {granted: true},
      docs,
      "substantial",
      liveness,
      {req: {headers: {"x-correlation-id": "gql-corr"}}},
    ) as any
    expect(verification.subjectId).toBe("gql-1")
    const fetched = await resolver.identityVerification(principal, verification.id, {req: {headers: {}}}) as any
    expect(fetched.id).toBe(verification.id)
    expect((await kernel.kyc.get(verification.id, context())).id).toBe(verification.id)

    const decided = await resolver.decideIdentityVerification(principal, verification.id, "approve", "OK", 90, {req: {headers: {}}}) as any
    expect(decided.status).toBe("approved")
    const credential = await resolver.issueCredential(principal, "gql-1", "KycCredential", {level: "high"}, "sd-jwt", 3600, {req: {headers: {}}}) as any
    expect(credential.format).toBe("sd-jwt")
    const presentation = await resolver.presentCredential(principal, credential.id, "did:web:rp.test", ["level"], "challenge-1", {req: {headers: {}}}) as any
    const verificationResult = await resolver.verifyPresentation(principal, presentation.id, "did:web:rp.test", {req: {headers: {}}}) as any
    expect(verificationResult.valid).toBe(true)
    const wallet = await resolver.createWallet(principal, "gql-1", "GQL wallet", {req: {headers: {}}}) as any
    expect(wallet.ownerId).toBe("gql-1")
    expect(() => resolver.health(null)).toThrow()
  })

  it("declares MCP tools with scopes and delegates to the kernel", async () => {
    expect(TRUST_MCP_TOOLS.map(tool => tool.name)).toEqual([
      "trust.verify", "trust.issue", "trust.present", "trust.revoke",
    ])
    expect(TRUST_MCP_TOOLS.map(tool => tool.scope)).toEqual([
      "trust:verify", "trust:issue", "trust:present", "trust:revoke",
    ])
    const {kernel} = setupKernel()
    const server = new TrustMcpServer()
    const verification = await server.issue("identity", {
      subjectId: "mcp-1",
      subject: {fullName: "MCP User"},
      consent: {granted: true},
      documents: docs,
      liveness,
    }, "agent-mcp", undefined, "corr-mcp") as any
    const fetched = await server.verify("identity", verification.id, undefined, "agent-mcp", undefined, "corr-mcp") as any
    expect(fetched.id).toBe(verification.id)
    expect((await kernel.kyc.get(fetched.id, context())).id).toBe(fetched.id)
    const credential = await server.issue("credential", {
      subjectId: "mcp-1",
      schema: "KycCredential",
      claims: {level: "high"},
    }, "agent-mcp") as any
    const presentation = await server.present(credential.id, "did:web:rp.test", ["level"], "challenge", undefined, "agent-mcp") as any
    const verified = await server.verify("presentation", presentation.id, undefined, "agent-mcp") as any
    expect(verified.valid).toBe(true)
    const revoked = await server.revoke("credential", credential.id, "compromised", "agent-mcp") as any
    expect(revoked.status).toBe("revoked")
    expect((await kernel.verifiableCredentials.get(credential.id, context())).status).toBe("revoked")
  })

  it("exports agent tools and Studio resources generated from contracts", () => {
    expect(TRUST_AGENT_TOOLS.map(tool => tool.name)).toEqual([
      "trust.verify", "trust.issue", "trust.present", "trust.revoke",
    ])
    for (const tool of TRUST_AGENT_TOOLS) {
      expect((tool.scopes?.length ?? 0)).toBeGreaterThan(0)
    }
    const ids = TRUST_STUDIO_RESOURCES.map(resource => resource.id)
    expect(ids).toContain("identity-verifications")
    expect(ids).toContain("credentials")
    expect(ids).toContain("signature-requests")
    expect(ids).toContain("wallets")
    for (const resource of TRUST_STUDIO_RESOURCES) {
      expect(resource.capability).toBeTruthy()
      expect(resource.name).toBe(resource.id)
      const hasEntry = Boolean(resource.list || resource.detail || resource.inspect)
      expect(hasEntry || resource.actions.length > 0).toBe(true)
    }
  })

  it("plans jobs filtered by capability with retry, deduplication and DLQ", () => {
    expect(TRUST_JOBS.length).toBe(7)
    const kycOnly = planTrustJobs({capabilities: ["foundation", "kyc"]})
    expect(kycOnly.jobs.map(job => job.name)).toEqual(["trust.identity.expire", "trust.audit.archive"])
    expect(kycOnly.queues).toEqual(["trust"])
    expect(kycOnly.outbox).toBe(true)
    const all = planTrustJobs({capabilities: [...ALL_CAPABILITIES]})
    expect(all.jobs).toHaveLength(7)
    for (const job of all.jobs) {
      expect(job.deduplicationKey.length).toBeGreaterThan(0)
      expect(job.retry.attempts).toBeGreaterThan(0)
      expect(typeof job.dlq).toBe("boolean")
    }
    const noAml = planTrustJobs({capabilities: ["foundation", "kc" as any]})
    expect(noAml.jobs.map(job => job.name)).toEqual(["trust.audit.archive"])
  })
})
