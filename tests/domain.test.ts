import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {TRUST_ERRORS} from "../source/errors.ts"
import {solvePersonhoodChallenge} from "../source/services/personhood.ts"
import {context, setupKernel} from "./helpers.ts"

const baseSubject = {fullName: "Ada Lovelace", email: "ada@example.test"}
const baseConsent = {granted: true, version: "1.0"}
const baseDocuments = [{type: "passport", number: "X1234567", fileRef: "storage://doc/1"}]
const baseLiveness = {performed: true, score: 0.98, method: "passive"}

describe("KYC", () => {
  it("enforces consent, masks and signs documents, decides and produces evidence", async () => {
    const {kernel, clock} = setupKernel()
    await expect(kernel.kyc.createRequest({
      subjectId: "user-no-consent",
      subject: baseSubject,
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CONSENT_REQUIRED.code})

    const verification = await kernel.kyc.createRequest({
      subjectId: "user-1",
      subject: baseSubject,
      consent: baseConsent,
      documents: baseDocuments,
      liveness: baseLiveness,
    }, context())
    expect(verification.status).toBe("documents-submitted")
    expect(verification.documents[0].numberMasked).toBe("****4567")
    expect(verification.documents[0].hash).toHaveLength(64)
    expect(verification.documents[0].signature).toBeTruthy()
    expect(verification.liveness?.performed).toBe(true)

    const events = kernel.events.published()
    const createdEvent = events.find(event => event.name === "trust.identity.verification.created")
    expect(createdEvent).toBeTruthy()
    expect(JSON.stringify(events)).not.toContain("X1234567")
    expect(JSON.stringify(events)).not.toContain("Ada Lovelace")

    const decided = await kernel.kyc.decide(verification.id, {
      decision: "approve",
      reason: "Documents conformes",
      score: 92,
    }, context({actorId: "operator-1"}))
    expect(decided.status).toBe("approved")
    expect(decided.verifiedAt).toBeTruthy()
    expect(decided.decision?.outcome).toBe("approved")
    expect(decided.decision?.decidedBy).toBe("operator-1")
    expect(decided.decision?.documentsReviewed).toEqual([verification.documents[0].id])

    await expect(kernel.kyc.decide(verification.id, {decision: "reject"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.IDENTITY_ALREADY_DECIDED.code,
    })

    const evidence = await kernel.kyc.evidence(verification.id, context())
    expect(evidence.documents[0].numberMasked).toBe("****4567")
    expect(JSON.stringify(evidence)).not.toContain("X1234567")
    expect(evidence.audits.some(audit => audit.action === "kyc.create")).toBe(true)
    expect(evidence.audits.some(audit => audit.action === "kyc.decide" && audit.decision === "approved")).toBe(true)
    expect(evidence.decision?.reason).toBe("Documents conformes")
  })

  it("keeps ambiguous scores in manual review and requires documents and liveness", async () => {
    const reviews: any[] = []
    const {kernel, clock} = setupKernel({
      hooks: {
        workflow: {
          startReview(input) {
            reviews.push(input)
          },
        },
      },
    })
    const empty = await kernel.kyc.createRequest({
      subjectId: "user-empty",
      subject: baseSubject,
      consent: baseConsent,
    }, context())
    await expect(kernel.kyc.decide(empty.id, {decision: "approve"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.DOCUMENT_MISSING.code,
    })
    const withDoc = await kernel.kyc.submitDocuments(empty.id, {documents: baseDocuments}, context())
    expect(withDoc.status).toBe("documents-submitted")
    await expect(kernel.kyc.decide(empty.id, {decision: "approve"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.LIVENESS_REQUIRED.code,
    })

    const ambiguous = await kernel.kyc.createRequest({
      subjectId: "user-2",
      subject: baseSubject,
      consent: baseConsent,
      documents: baseDocuments,
      liveness: baseLiveness,
    }, context())
    const review = await kernel.kyc.decide(ambiguous.id, {
      decision: "approve",
      score: 55,
      reason: "Score limite",
    }, context())
    expect(review.status).toBe("in-review")
    expect(review.decision?.outcome).toBe("review")
    expect(review.riskLevel).toBe("medium")
    expect(reviews).toHaveLength(1)
    expect(reviews[0].resourceId).toBe(ambiguous.id)

    const rejected = await kernel.kyc.decide(ambiguous.id, {
      decision: "reject",
      reason: "Fraude suspectée",
    }, context({actorId: "reviewer-1"}))
    expect(rejected.status).toBe("rejected")
    expect(rejected.decision?.reason).toBe("Fraude suspectée")
    expect(clock.now()).toBeGreaterThan(0)
  })

  it("uses optional vault hooks for encryption and signing", async () => {
    const {kernel} = setupKernel({
      hooks: {
        vault: {
          encrypt(value) {
            return {cipher: "encrypted", original: value !== undefined}
          },
          sign() {
            return "vault-signature"
          },
          verify(_value, signature) {
            return signature === "vault-signature"
          },
        },
      },
    })
    const verification = await kernel.kyc.createRequest({
      subjectId: "vault-user",
      subject: baseSubject,
      consent: baseConsent,
      documents: baseDocuments,
      liveness: baseLiveness,
    }, context())
    expect(verification.documents[0].encrypted).toBe(true)
    expect(verification.documents[0].encryptedPayload).toEqual({cipher: "encrypted", original: true})
    expect(verification.documents[0].signature).toBe("vault-signature")

    const credential = await kernel.verifiableCredentials.issue({
      subjectId: "vault-user",
      schema: "KycCredential",
      claims: {level: "high"},
    }, context())
    expect(credential.proof.verificationMethod).toBe("vault")
    const result = await kernel.verifiableCredentials.verifyCredential(credential.id, context())
    expect(result.valid).toBe(true)
  })
})

describe("KYB", () => {
  it("verifies registry, beneficial owners and representation and links to KYC", async () => {
    const {kernel} = setupKernel()
    const kyc = await kernel.kyc.createRequest({
      subjectId: "owner-1",
      subject: baseSubject,
      consent: baseConsent,
      documents: baseDocuments,
      liveness: baseLiveness,
    }, context())
    const business = await kernel.kyb.createRequest({
      companyName: "Acme SAS",
      registrationNumber: "RCS-123",
      country: "FR",
      linkedVerificationId: kyc.id,
      beneficialOwners: [{name: "Ada Lovelace", ownershipPercent: 70, verified: true}],
      representatives: [{name: "Ada Lovelace", role: "CEO"}],
      representationVerified: true,
    }, context())
    expect(business.registry.status).toBe("pending")
    expect(business.linkedVerificationId).toBe(kyc.id)

    await expect(kernel.kyb.decide(business.id, {decision: "approve"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.REGISTRY_NOT_VERIFIED.code,
    })
    const checked = await kernel.kyb.verifyRegistry(business.id, {status: "verified", source: "INSEE"}, context())
    expect(checked.registry.checked).toBe(true)
    expect(checked.registry.status).toBe("verified")
    const updatedOwners = await kernel.kyb.setBeneficialOwners(business.id, [
      {name: "Ada Lovelace", ownershipPercent: 60, verified: true},
      {name: "Charles Babbage", ownershipPercent: 40, verified: true},
    ], context())
    expect(updatedOwners.beneficialOwners).toHaveLength(2)
    const updatedRepresentation = await kernel.kyb.setRepresentation(business.id, {
      representatives: [{name: "Ada Lovelace", role: "CEO"}],
      verified: true,
    }, context())
    expect(updatedRepresentation.representation.verified).toBe(true)
    const decided = await kernel.kyb.decide(business.id, {decision: "approve", reason: "Société vérifiée"}, context())
    expect(decided.status).toBe("approved")
    const evidence = await kernel.kyb.evidence(business.id, context())
    expect(evidence.audits.some(audit => audit.action === "kyb.decide")).toBe(true)
    expect(evidence.beneficialOwners).toHaveLength(2)

    await expect(kernel.kyb.createRequest({
      companyName: "Unlinked",
      registrationNumber: "RCS-999",
      country: "FR",
      linkedVerificationId: "missing",
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.IDENTITY_NOT_FOUND.code})
  })

  it("refuses approval without owners or representation", async () => {
    const {kernel} = setupKernel()
    const business = await kernel.kyb.createRequest({
      companyName: "Empty SAS",
      registrationNumber: "RCS-000",
      country: "FR",
    }, context())
    await kernel.kyb.verifyRegistry(business.id, {status: "verified"}, context())
    await expect(kernel.kyb.decide(business.id, {decision: "approve"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.BENEFICIAL_OWNERS_REQUIRED.code,
    })
    await kernel.kyb.setBeneficialOwners(business.id, [{name: "Owner", ownershipPercent: 100, verified: true}], context())
    await expect(kernel.kyb.decide(business.id, {decision: "approve"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.REPRESENTATION_REQUIRED.code,
    })
  })
})

describe("AML", () => {
  it("scores sanctions and PEP matches deterministically and reviews false positives", async () => {
    const {kernel} = setupKernel()
    const hit = await kernel.aml.screen({subject: {name: "Ivan Petrov", country: "RU", type: "person"}}, context())
    expect(hit.matches.length).toBeGreaterThan(0)
    expect(hit.matches[0].list).toBe("sanctions")
    expect(hit.score).toBe(100)
    expect(hit.riskLevel).toBe("high")
    expect(hit.decision).toBe("block")
    expect(hit.status).toBe("potential-match")
    expect(hit.lists).toEqual(["sanctions", "pep", "watchlists"])

    const reviewed = await kernel.aml.review(hit.id, {
      resolution: "false-positive",
      reason: "Homonymie vérifiée par pièce d'identité",
    }, context({actorId: "compliance-1"}))
    expect(reviewed.status).toBe("false-positive")
    expect(reviewed.decision).toBe("clear")
    expect(reviewed.review?.resolution).toBe("false-positive")
    expect(reviewed.review?.reviewedBy).toBe("compliance-1")
    expect(reviewed.review?.reason).toContain("Homonymie")
    await expect(kernel.aml.review(hit.id, {
      resolution: "confirmed",
      reason: "Doublon",
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.SCREENING_ALREADY_REVIEWED.code})

    const clear = await kernel.aml.screen({subject: {name: "Grace Hopper"}}, context())
    expect(clear.matches).toEqual([])
    expect(clear.score).toBe(0)
    expect(clear.riskLevel).toBe("low")
    expect(clear.decision).toBe("clear")
    const evidence = await kernel.aml.evidence(hit.id, context())
    expect(evidence.audits.some(audit => audit.action === "aml.review")).toBe(true)
  })

  it("supports provider hooks and refuses unavailable providers", async () => {
    const {kernel: hooked} = setupKernel({
      hooks: {
        aml: {
          screen({subject}) {
            if (subject.name === "Explode") throw new Error("provider down")
            return [{
              list: "watchlists",
              entryId: "custom-1",
              name: "Custom Match",
              score: 88,
              matchedFields: ["name"],
            }]
          },
        },
      },
    })
    const custom = await hooked.aml.screen({subject: {name: "Anyone"}}, context())
    expect(custom.provider).toBe("hook")
    expect(custom.matches[0].entryId).toBe("custom-1")
    expect(custom.score).toBe(88)
    await expect(hooked.aml.screen({subject: {name: "Explode"}}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SCREENING_PROVIDER_UNAVAILABLE.code,
    })
    const {kernel} = setupKernel()
    await expect(kernel.aml.screen({subject: {name: ""}}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.SCREENING_INVALID.code,
    })
  })
})

describe("identity proofing", () => {
  it("checks evidence and computes low/substantial/high assurance levels", async () => {
    const {kernel} = setupKernel()
    await expect(kernel.identityProofing.verify({
      subjectId: "u1",
      documents: [],
      liveness: {performed: true, score: 0.95},
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE.code})

    const substantial = await kernel.identityProofing.verify({
      subjectId: "u1",
      requestedLevel: "substantial",
      documents: [{type: "passport", hash: "abc"}],
      liveness: {performed: true, score: 0.95},
    }, context())
    expect(substantial.status).toBe("passed")
    expect(substantial.achievedLevel).toBe("substantial")
    expect(substantial.evidence.documentVerified).toBe(true)

    await expect(kernel.identityProofing.verify({
      subjectId: "u1",
      requestedLevel: "high",
      documents: [{type: "passport", hash: "abc"}],
      liveness: {performed: true, score: 0.95},
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.IDENTITY_PROOFING_INSUFFICIENT_EVIDENCE.code})

    const high = await kernel.identityProofing.verify({
      subjectId: "u2",
      requestedLevel: "high",
      documents: [{type: "passport", hash: "abc"}],
      liveness: {performed: true, score: 0.95},
      biometric: {matchScore: 0.92},
    }, context())
    expect(high.achievedLevel).toBe("high")

    await expect(kernel.identityProofing.verify({
      subjectId: "u3",
      requestedLevel: "substantial",
      documents: [{type: "passport", hash: "abc"}],
      liveness: {performed: true, score: 0.2},
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.IDENTITY_PROOFING_ASSURANCE_UNMET.code})

    const low = await kernel.identityProofing.verify({
      subjectId: "u-low",
      requestedLevel: "low",
      documents: [{type: "passport", hash: "abc"}],
    }, context())
    expect(low.achievedLevel).toBe("low")

    const listed = await kernel.identityProofing.list({subjectId: "u1"}, context())
    expect(listed).toHaveLength(1)
    expect(listed[0].id).toBe(substantial.id)
  })
})

describe("proof of personhood", () => {
  it("issues opaque unique proofs with anti-bot challenges and rejects duplicates", async () => {
    const {kernel, clock} = setupKernel({config: {proofOfPersonhood: {difficulty: 2, challengeTtlSeconds: 300, proofTtlSeconds: null}}})
    const challenge = await kernel.personhood.createChallenge({purpose: "onboarding"}, context())
    expect(challenge.difficulty).toBe(2)
    const nonce = solvePersonhoodChallenge(challenge)
    const proof = await kernel.personhood.issueProof({
      subjectId: "person-1",
      challengeId: challenge.id,
      nonce,
    }, context())
    expect(proof.subjectHash).toHaveLength(64)
    expect(proof.subjectHash).not.toContain("person-1")
    expect(JSON.stringify(proof)).not.toContain("person-1")
    const verified = await kernel.personhood.verifyProof(proof.id, context())
    expect(verified.valid).toBe(true)
    expect(verified.subjectHash).toBe(proof.subjectHash)

    const challenge2 = await kernel.personhood.createChallenge({}, context())
    await expect(kernel.personhood.issueProof({
      subjectId: "person-1",
      challengeId: challenge2.id,
      nonce: solvePersonhoodChallenge(challenge2),
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.PERSONHOOD_DUPLICATE.code})

    await expect(kernel.personhood.issueProof({
      subjectId: "person-other",
      challengeId: challenge.id,
      nonce,
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.PERSONHOOD_CHALLENGE_USED.code})

    const usedRetry = await kernel.personhood.createChallenge({}, context())
    await expect(kernel.personhood.issueProof({
      subjectId: "person-2",
      challengeId: usedRetry.id,
      nonce: "bad-nonce",
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.PERSONHOOD_CHALLENGE_INVALID.code})

    const expired = await kernel.personhood.createChallenge({}, context())
    clock.advance(400)
    await expect(kernel.personhood.issueProof({
      subjectId: "person-3",
      challengeId: expired.id,
      nonce: solvePersonhoodChallenge(expired),
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.PERSONHOOD_CHALLENGE_EXPIRED.code})

    await kernel.personhood.revokeProof(proof.id, "clé compromise", context())
    await expect(kernel.personhood.verifyProof(proof.id, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.PERSONHOOD_INVALID.code,
    })
    expect(kernel.events.published().some(event => event.name === "trust.personhood.issued")).toBe(true)
  })
})
