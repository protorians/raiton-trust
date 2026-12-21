import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {TRUST_ERRORS} from "../source/errors.ts"
import {context, setupKernel} from "./helpers.ts"

const signers = [
  {name: "Bob Martin", email: "bob@example.test", order: 2},
  {name: "Alice Durand", email: "alice@example.test", order: 1},
]

describe("e-signature", () => {
  it("enforces signer order and produces a sealed verifiable evidence dossier", async () => {
    const {kernel} = setupKernel()
    const request = await kernel.eSignature.createRequest({
      document: {name: "contract.pdf", content: "Contrat de test"},
      signers,
      level: "qualified",
      notifications: ["email"],
    }, context())
    expect(request.document.hash).toHaveLength(64)
    expect(request.signers.map(signer => signer.order)).toEqual([1, 2])
    expect(request.status).toBe("pending")

    await expect(kernel.eSignature.sign(request.id, {signerEmail: "bob@example.test"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_ORDER_VIOLATION.code,
    })
    const first = await kernel.eSignature.sign(request.id, {signerEmail: "alice@example.test", method: "oidc"}, context({actorId: "alice"}))
    expect(first.status).toBe("in-progress")
    expect(first.signature.certificate.subject).toBe("Alice Durand")
    expect(first.signature.timestampTokenId).toBeTruthy()
    expect(first.envelope.signatures).toHaveLength(1)
    expect(first.envelope.complete).toBe(false)

    await expect(kernel.eSignature.sign(request.id, {signerEmail: "alice@example.test"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_ALREADY_SIGNED.code,
    })
    const second = await kernel.eSignature.sign(request.id, {signerEmail: "bob@example.test"}, context({actorId: "bob"}))
    expect(second.status).toBe("completed")
    expect(second.envelope.complete).toBe(true)
    expect(second.envelope.sealed).toBe(true)
    expect(second.envelope.seal).toBeTruthy()
    expect(second.envelope.evidence.complete).toBe(true)
    expect(second.envelope.signatures).toHaveLength(2)
    expect(second.envelope.timestamps).toHaveLength(2)

    const verification = await kernel.eSignature.verifyRequest(request.id, context())
    expect(verification.valid).toBe(true)
    expect(verification.level).toBe("qualified")
    expect(verification.degraded).toBe(false)
    expect(verification.checks.every(check => check.passed)).toBe(true)

    const dossier = await kernel.eSignature.dossier(request.id, context())
    expect(dossier.complete).toBe(true)
    expect(dossier.verifiable).toBe(true)
    expect(dossier.seal).toBe(second.envelope.seal)
    expect(dossier.document.hash).toBe(request.document.hash)
    expect(dossier.signatures).toHaveLength(2)
    expect(dossier.certificates).toHaveLength(2)
    expect(dossier.auditTrail.length).toBeGreaterThan(0)

    const completedAgain = await kernel.eSignature.complete(request.id, context())
    expect(completedAgain.status).toBe("completed")
    expect(kernel.events.published().some(event => event.name === "trust.signature.completed")).toBe(true)
    expect(kernel.events.published().some(event => event.name === "trust.signature.requested")).toBe(true)
  })

  it("allows unordered signing, declines and cancellations", async () => {
    const {kernel} = setupKernel()
    const unordered = await kernel.eSignature.createRequest({
      document: {name: "nda.pdf", hash: "a".repeat(64)},
      signers,
      ordered: false,
      level: "advanced",
    }, context())
    const bySecond = await kernel.eSignature.sign(unordered.id, {signerEmail: "bob@example.test"}, context())
    expect(bySecond.status).toBe("in-progress")
    const declined = await kernel.eSignature.decline(unordered.id, {
      signerEmail: "alice@example.test",
      reason: "Clause refusée",
    }, context({actorId: "alice"}))
    expect(declined.status).toBe("declined")
    expect(declined.declineReason).toBe("Clause refusée")
    await expect(kernel.eSignature.sign(unordered.id, {signerEmail: "alice@example.test"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED.code,
    })

    const cancellable = await kernel.eSignature.createRequest({
      document: {name: "other.pdf", hash: "b".repeat(64)},
      signers,
    }, context())
    const cancelled = await kernel.eSignature.cancel(cancellable.id, {reason: "Erreur de document"}, context())
    expect(cancelled.status).toBe("cancelled")
    await expect(kernel.eSignature.sign(cancellable.id, {signerEmail: "alice@example.test"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_REQUEST_FINALIZED.code,
    })
  })

  it("refuses expired deadlines and handles certificate policies", async () => {
    const {kernel, clock} = setupKernel()
    const expiring = await kernel.eSignature.createRequest({
      document: {name: "late.pdf", hash: "c".repeat(64)},
      signers,
      deadlineSeconds: 10,
    }, context())
    clock.advance(20)
    await expect(kernel.eSignature.sign(expiring.id, {signerEmail: "alice@example.test"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_DEADLINE_EXPIRED.code,
    })

    const strict = await kernel.eSignature.createRequest({
      document: {name: "strict.pdf", hash: "d".repeat(64)},
      signers: [{name: "Alice", email: "a@example.test"}],
    }, context())
    await expect(kernel.eSignature.sign(strict.id, {
      signerEmail: "a@example.test",
      certificate: {
        serialNumber: "CERT-1",
        subject: "Alice",
        issuer: "Test CA",
        validFrom: "2025-01-01T00:00:00.000Z",
        validTo: "2025-12-31T00:00:00.000Z",
        status: "valid",
      },
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.SIGNATURE_CERTIFICATE_INVALID.code})

    const {kernel: degrading} = setupKernel({config: {eSignature: {certificatePolicy: "degrade"}}})
    const request = await degrading.eSignature.createRequest({
      document: {name: "degraded.pdf", hash: "e".repeat(64)},
      signers: [{name: "Alice", email: "a@example.test"}],
      level: "qualified",
    }, context())
    const signed = await degrading.eSignature.sign(request.id, {
      signerEmail: "a@example.test",
      certificate: {
        serialNumber: "CERT-2",
        subject: "Alice",
        issuer: "Test CA",
        validFrom: "2026-01-01T00:00:00.000Z",
        validTo: "2027-01-01T00:00:00.000Z",
        status: "revoked",
      },
    }, context())
    expect(signed.signature.degraded).toBe(true)
    expect(signed.signature.level).toBe("simple")
    const verification = await degrading.eSignature.verifyRequest(request.id, context())
    expect(verification.valid).toBe(true)
    expect(verification.degraded).toBe(true)
    expect(verification.level).toBe("simple")
  })

  it("keeps signatures pending when timestamping is unavailable", async () => {
    const {kernel} = setupKernel({
      hooks: {
        timestamping: {
          issue() {
            throw new Error("TSA down")
          },
        },
      },
    })
    const request = await kernel.eSignature.createRequest({
      document: {name: "pending.pdf", hash: "f".repeat(64)},
      signers: [{name: "Alice", email: "a@example.test"}],
    }, context())
    const signed = await kernel.eSignature.sign(request.id, {signerEmail: "a@example.test"}, context())
    expect(signed.signature.timestampTokenId).toBeNull()
    expect(signed.signature.timestampError).toBe(TRUST_ERRORS.TIMESTAMP_AUTHORITY_UNAVAILABLE.code)
    expect(signed.status).toBe("in-progress")
    expect(signed.envelope.complete).toBe(false)
    expect(signed.envelope.evidence.missing).toContain("timestamp")
    const dossier = await kernel.eSignature.dossier(request.id, context())
    expect(dossier.complete).toBe(false)
    expect(dossier.verifiable).toBe(false)
    await expect(kernel.eSignature.complete(request.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SIGNATURE_INCOMPLETE.code,
    })
    await expect(kernel.timestamping.issue({hash: "a".repeat(64)}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.TIMESTAMP_AUTHORITY_UNAVAILABLE.code,
    })
  })
})

describe("timestamping", () => {
  it("issues, verifies and proves existence of a document hash", async () => {
    const {kernel, adapter} = setupKernel()
    const hash = "a".repeat(64)
    const token = await kernel.timestamping.issue({hash: `sha256:${hash}`, nonce: "n-1"}, context())
    expect(token.hash).toBe(hash)
    expect(token.authority).toBe("Raiton TSA")
    expect(token.token.startsWith("rfc3161.")).toBe(true)
    expect(token.proof.signature).toBeTruthy()
    const verified = await kernel.timestamping.verify({tokenId: token.id}, context())
    expect(verified.verification.valid).toBe(true)
    expect(verified.token.verification?.valid).toBe(true)
    const existence = await kernel.timestamping.proofOfExistence(hash, context())
    expect(existence.exists).toBe(true)
    expect(existence.verified).toBe(true)
    expect(existence.timestampId).toBe(token.id)
    expect(kernel.events.published().some(event => event.name === "trust.timestamp.issued")).toBe(true)

    await expect(kernel.timestamping.verify({tokenId: token.id, hash: "b".repeat(64)}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.TIMESTAMP_TAMPERED.code,
    })
    await expect(kernel.timestamping.issue({hash: "not-a-hash"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.TIMESTAMP_INVALID.code,
    })
    const second = await kernel.timestamping.issue({hash: "c".repeat(64)}, context())
    await adapter.timestamps.update(second.id, {signature: "0".repeat(64)})
    await expect(kernel.timestamping.verify({tokenId: second.id}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.TIMESTAMP_INVALID.code,
    })
    await expect(kernel.timestamping.proofOfExistence("d".repeat(64), context())).rejects.toMatchObject({
      code: TRUST_ERRORS.TIMESTAMP_NOT_FOUND.code,
    })
  })
})
