import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {TRUST_ERRORS} from "../source/errors.ts"
import {context, setupKernel} from "./helpers.ts"

const claims = {name: "Ada Lovelace", level: "high", country: "FR"}

describe("verifiable credentials", () => {
  it("issues, selectively presents and verifies W3C VC, SD-JWT and mDL", async () => {
    const {kernel} = setupKernel()
    for (const format of ["w3c-vc", "sd-jwt", "mdl"] as const) {
      const credential = await kernel.verifiableCredentials.issue({
        subjectId: "user-1",
        schema: "KycCredential",
        format,
        claims,
      }, context())
      expect(credential.format).toBe(format)
      expect(credential.status).toBe("active")
      expect(credential.proof.signature).toBeTruthy()
      expect(credential.serialized).toBeTruthy()
      const verified = await kernel.verifiableCredentials.verifyCredential(credential.id, context())
      expect(verified.valid).toBe(true)
      expect(verified.checks.signature).toBe(true)

      const presentation = await kernel.verifiableCredentials.present({
        credentialId: credential.id,
        verifier: "did:web:relying-party.test",
        disclosedClaims: ["level"],
      }, context())
      expect(presentation.disclosedClaims).toEqual({level: "high"})
      expect(presentation.hiddenCount).toBe(2)
      expect(presentation.presentation).not.toContain("Ada Lovelace")
      expect(presentation.presentation).toBeTruthy()

      const result = await kernel.verifiableCredentials.verifyPresentation(presentation.presentation, context())
      expect(result.valid).toBe(true)
      expect(result.disclosedClaims).toEqual({level: "high"})
      expect(result.checks).toEqual({
        signature: true,
        issuer: true,
        expiry: true,
        revocation: true,
        schema: true,
        attributes: true,
      })
      expect(kernel.events.published().some(event => event.name === "trust.credential.issued")).toBe(true)
      expect(kernel.events.published().some(event => event.name === "trust.credential.verified" && event.payload.valid === true)).toBe(true)
    }
  })

  it("refuses unknown schemas, unsupported formats and invalid inputs", async () => {
    const {kernel} = setupKernel()
    await expect(kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "UnknownSchema",
      claims,
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CREDENTIAL_SCHEMA_UNKNOWN.code})
    await expect(kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      format: "pdf" as any,
      claims,
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CREDENTIAL_FORMAT_UNSUPPORTED.code})
    await expect(kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims: [] as any,
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.VALIDATION_FAILED.code})
    const credential = await kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims,
    }, context())
    await expect(kernel.verifiableCredentials.present({
      credentialId: credential.id,
      verifier: "rp",
      disclosedClaims: ["secret"],
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.VALIDATION_FAILED.code})
  })

  it("refuses expired and tampered credentials and presentations", async () => {
    const {kernel, adapter, clock} = setupKernel()
    const short = await kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims,
      expiresInSeconds: 5,
    }, context())
    await expect(kernel.verifiableCredentials.present({
      credentialId: short.id,
      verifier: "rp",
    }, context())).resolves.toBeDefined()
    const presentation = await kernel.verifiableCredentials.present({
      credentialId: short.id,
      verifier: "rp",
      disclosedClaims: ["level"],
    }, context())
    clock.advance(10)
    await expect(kernel.verifiableCredentials.present({
      credentialId: short.id,
      verifier: "rp",
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CREDENTIAL_EXPIRED.code})
    await expect(kernel.verifiableCredentials.verifyCredential(short.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CREDENTIAL_EXPIRED.code,
    })
    await expect(kernel.verifiableCredentials.verifyPresentation(presentation.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CREDENTIAL_EXPIRED.code,
    })

    const tamperable = await kernel.verifiableCredentials.issue({
      subjectId: "u2",
      schema: "KycCredential",
      claims,
    }, context())
    const tamperedPresentation = await kernel.verifiableCredentials.present({
      credentialId: tamperable.id,
      verifier: "rp",
      disclosedClaims: ["level"],
    }, context())
    await adapter.presentations.update(tamperedPresentation.id, {
      disclosedClaims: {level: "low"},
    })
    await expect(kernel.verifiableCredentials.verifyPresentation(tamperedPresentation.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.PRESENTATION_INVALID.code,
    })
    const validPresentation = await kernel.verifiableCredentials.present({
      credentialId: tamperable.id,
      verifier: "rp",
      disclosedClaims: ["level"],
    }, context())
    await expect(kernel.verifiableCredentials.verifyPresentation({
      presentationId: validPresentation.id,
      verifier: "did:web:other.test",
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.PRESENTATION_INVALID.code})

    const forged = await kernel.verifiableCredentials.issue({
      subjectId: "u3",
      schema: "KycCredential",
      claims,
    }, context())
    await adapter.credentials.update(forged.id, {
      proof: {...forged.proof, signature: "0".repeat(64)},
    })
    await expect(kernel.verifiableCredentials.verifyCredential(forged.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.PROOF_INVALID.code,
    })
  })

  it("revokes credentials with auditable proofs and refuses revoked presentations", async () => {
    const {kernel} = setupKernel()
    const credential = await kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims,
    }, context())
    const presentation = await kernel.verifiableCredentials.present({
      credentialId: credential.id,
      verifier: "rp",
      disclosedClaims: ["name"],
    }, context())
    await expect(kernel.verifiableCredentials.verifyPresentation(presentation.id, context())).resolves.toMatchObject({valid: true})
    const revoked = await kernel.verifiableCredentials.revoke(credential.id, {reason: "Clé compromise"}, context({actorId: "issuer-1"}))
    expect(revoked.status).toBe("revoked")
    expect(revoked.revocationReason).toBe("Clé compromise")
    expect(revoked.revocation.reason).toBe("Clé compromise")
    expect(revoked.revocation.revokedBy).toBe("issuer-1")
    expect(revoked.revocation.proof.signature).toBeTruthy()
    await expect(kernel.verifiableCredentials.revoke(credential.id, {reason: "Encore"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CREDENTIAL_ALREADY_REVOKED.code,
    })
    await expect(kernel.verifiableCredentials.present({
      credentialId: credential.id,
      verifier: "rp",
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CREDENTIAL_REVOKED.code})
    await expect(kernel.verifiableCredentials.verifyPresentation(presentation.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CREDENTIAL_REVOKED.code,
    })
    await expect(kernel.verifiableCredentials.verifyCredential(credential.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CREDENTIAL_REVOKED.code,
    })
    const revocations = await kernel.verifiableCredentials.listRevocations({credentialId: credential.id}, context())
    expect(revocations).toHaveLength(1)
  })
})

describe("wallet", () => {
  it("stores key references only and presents/revokes credentials", async () => {
    const {kernel, adapter} = setupKernel()
    const credential = await kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims,
    }, context())
    const wallet = await kernel.wallet.create({
      ownerId: "u1",
      label: "Primary",
      keyReferences: [{alias: "sign-1", purpose: "signing", provider: "vault", reference: "vault://keys/sign-1"}],
    }, context())
    expect(wallet.status).toBe("active")
    expect(wallet.keyReferences[0].reference).toBe("vault://keys/sign-1")
    await expect(kernel.wallet.create({
      ownerId: "u2",
      keyReferences: [{alias: "bad", purpose: "signing", provider: "vault", reference: "k", privateKey: "raw"} as any],
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.WALLET_KEY_MATERIAL_FORBIDDEN.code})
    await expect(kernel.wallet.create({
      ownerId: "u3",
      keyReferences: [{alias: "bad", purpose: "signing", provider: "vault", reference: "-----BEGIN PRIVATE KEY-----"}],
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.WALLET_KEY_MATERIAL_FORBIDDEN.code})

    const withCredential = await kernel.wallet.addCredential(wallet.id, {credentialId: credential.id}, context())
    expect(withCredential.credentials).toHaveLength(1)
    expect(withCredential.credentials[0].status).toBe("active")
    await expect(kernel.wallet.addCredential(wallet.id, {credentialId: credential.id}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.WALLET_CREDENTIAL_ALREADY_ADDED.code,
    })
    const presentation = await kernel.wallet.present(wallet.id, {
      credentialId: credential.id,
      verifier: "did:web:rp.test",
      disclosedClaims: ["level"],
    }, context())
    expect(presentation.holder).toBe("u1")
    const verification = await kernel.wallet.verifyPresentation(wallet.id, {presentationId: presentation.id, verifier: "did:web:rp.test"}, context())
    expect(verification.valid).toBe(true)
    expect(verification.disclosedClaims).toEqual({level: "high"})

    const revokedCredential = await kernel.wallet.revokeCredential(wallet.id, credential.id, "Perte", context())
    expect(revokedCredential.credentials[0].status).toBe("revoked")
    expect(revokedCredential.revocation.reason).toBe("Perte")
    expect((await kernel.verifiableCredentials.get(credential.id, context())).status).toBe("revoked")

    const second = await kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims,
    }, context())
    await kernel.wallet.addCredential(wallet.id, {credentialId: second.id}, context())
    const revokedWallet = await kernel.wallet.revoke(wallet.id, {reason: "Wallet compromis"}, context())
    expect(revokedWallet.status).toBe("revoked")
    expect(revokedWallet.metadata?.revocationProof).toBeTruthy()
    expect((await kernel.verifiableCredentials.get(second.id, context())).status).toBe("revoked")
    await expect(kernel.wallet.present(wallet.id, {credentialId: second.id, verifier: "rp"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.WALLET_REVOKED.code,
    })
    expect(await adapter.wallets.count()).toBe(1)
  })

  it("enforces the configured credential limit", async () => {
    const {kernel} = setupKernel({config: {wallet: {maxCredentialsPerWallet: 1}}})
    const first = await kernel.verifiableCredentials.issue({subjectId: "u1", schema: "KycCredential", claims}, context())
    const second = await kernel.verifiableCredentials.issue({subjectId: "u1", schema: "KycCredential", claims}, context())
    const wallet = await kernel.wallet.create({ownerId: "u1"}, context())
    await kernel.wallet.addCredential(wallet.id, {credentialId: first.id}, context())
    await expect(kernel.wallet.addCredential(wallet.id, {credentialId: second.id}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.WALLET_LIMIT.code,
    })
  })
})
