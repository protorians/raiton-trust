import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {TRUST_ERRORS} from "../source/errors.ts"
import {context, setupKernel} from "./helpers.ts"

const subject = {fullName: "Tenant User"}
const consent = {granted: true, version: "1.0"}
const docs = [{type: "passport", number: "T-1234", fileRef: "storage://doc/a"}]
const liveness = {performed: true, score: 0.99}

describe("multi-tenant security", () => {
  it("requires a resolved tenant and never leaks foreign resources", async () => {
    const {kernel, adapter} = setupKernel({config: {multiTenant: true}})
    await expect(kernel.kyc.createRequest({
      subjectId: "u1",
      subject,
      consent,
    }, context({tenantId: null}))).rejects.toMatchObject({code: TRUST_ERRORS.TENANT_REQUIRED.code})
    await expect(kernel.kyc.list({}, context({tenantId: null}))).rejects.toMatchObject({
      code: TRUST_ERRORS.TENANT_REQUIRED.code,
    })

    const alphaCtx = context({tenantId: "tenant-a", actorId: "alpha-actor"})
    const betaCtx = context({tenantId: "tenant-b", actorId: "beta-actor"})
    const verification = await kernel.kyc.createRequest({
      subjectId: "u1",
      subject,
      consent,
      documents: docs,
      liveness,
    }, alphaCtx)
    expect(verification.tenantId).toBe("tenant-a")

    const foreign = await kernel.kyc.get(verification.id, betaCtx).catch(error => error)
    const absent = await kernel.kyc.get("missing-id", betaCtx).catch(error => error)
    expect(foreign.code).toBe(TRUST_ERRORS.IDENTITY_NOT_FOUND.code)
    expect(absent.code).toBe(TRUST_ERRORS.IDENTITY_NOT_FOUND.code)
    expect(foreign.status).toBe(absent.status)
    expect(foreign.message).toBe(absent.message)

    expect(await kernel.kyc.list({}, betaCtx)).toEqual([])
    expect(await kernel.kyc.list({}, alphaCtx)).toHaveLength(1)
    await expect(kernel.kyc.decide(verification.id, {decision: "approve"}, betaCtx)).rejects.toMatchObject({
      code: TRUST_ERRORS.IDENTITY_NOT_FOUND.code,
    })
    const auditsB = await adapter.audits.findMany({tenantId: "tenant-b"})
    expect(auditsB).toHaveLength(0)

    const credential = await kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims: {level: "high"},
    }, alphaCtx)
    const presentation = await kernel.verifiableCredentials.present({
      credentialId: credential.id,
      verifier: "rp",
      disclosedClaims: ["level"],
    }, alphaCtx)
    await expect(kernel.verifiableCredentials.get(credential.id, betaCtx)).rejects.toMatchObject({
      code: TRUST_ERRORS.CREDENTIAL_NOT_FOUND.code,
    })
    await expect(kernel.verifiableCredentials.verifyPresentation(presentation.id, betaCtx)).rejects.toMatchObject({
      code: TRUST_ERRORS.PRESENTATION_NOT_FOUND.code,
    })
    const signature = await kernel.eSignature.createRequest({
      document: {name: "contract.pdf", hash: "a".repeat(64)},
      signers: [{name: "Alice", email: "alice@example.test"}],
    }, alphaCtx)
    await expect(kernel.eSignature.sign(signature.id, {signerEmail: "alice@example.test"}, betaCtx)).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_NOT_FOUND.code,
    })
    const wallet = await kernel.wallet.create({ownerId: "owner-a"}, alphaCtx)
    await expect(kernel.wallet.get(wallet.id, betaCtx)).rejects.toMatchObject({
      code: TRUST_ERRORS.WALLET_NOT_FOUND.code,
    })
    const screening = await kernel.aml.screen({subject: {name: "Ivan Petrov"}}, alphaCtx)
    await expect(kernel.aml.review(screening.id, {resolution: "false-positive", reason: "test"}, betaCtx)).rejects.toMatchObject({
      code: TRUST_ERRORS.SCREENING_NOT_FOUND.code,
    })
  })
})
