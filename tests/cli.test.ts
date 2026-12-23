import "reflect-metadata"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import {afterEach, beforeEach, describe, expect, it} from "bun:test"
import "./helpers.ts"
import {Command} from "commander"
import {TrustCliService} from "../source/cli/service.ts"
import TrustCommand from "../source/commands/definitions.ts"
import {CONFIG_FILE, MANIFEST_FILE} from "../source/config.ts"
import {TrustRuntime} from "../source/kernel.ts"
import {TRUST_ERRORS} from "../source/errors.ts"

let workdir: string

beforeEach(() => {
  workdir = fs.mkdtempSync(path.join(os.tmpdir(), "raiton-trust-cli-"))
  fs.writeFileSync(path.join(workdir, "package.json"), JSON.stringify({name: "fixture", dependencies: {}}))
  process.env.TRUST_SIGNING_KEY = "test-trust-signing-key"
  process.env.TRUST_ENCRYPTION_KEY = "test-trust-encryption-key"
})

afterEach(() => {
  TrustRuntime.reset()
  fs.rmSync(workdir, {recursive: true, force: true})
})

describe("trust CLI", () => {
  it("initializes versioned configuration, CLI manifest and persistence artifacts", async () => {
    const service = new TrustCliService(workdir)
    const dryRun = await service.init({dryRun: true, capabilities: "kyc"})
    expect(dryRun.code).toBe(0)
    expect((dryRun.data as any).dryRun).toBe(true)
    expect((dryRun.data as any).capabilities).toEqual(["foundation", "kyc"])
    expect(fs.existsSync(path.join(workdir, CONFIG_FILE))).toBe(false)

    const result = await service.init({
      yes: true,
      capabilities: "kyc,aml,verifiable-credentials,e-signature,timestamping,wallet",
      orm: "drizzle",
      withPersistence: true,
    })
    expect(result.code).toBe(0)
    expect(fs.existsSync(path.join(workdir, CONFIG_FILE))).toBe(true)
    const config = JSON.parse(fs.readFileSync(path.join(workdir, CONFIG_FILE), "utf-8"))
    expect(config.configVersion).toBe(1)
    expect(config.capabilities).toEqual([
      "foundation", "kyc", "aml", "verifiable-credentials", "e-signature", "timestamping", "wallet",
    ])
    expect(config.persistence.orm).toBe("drizzle")
    expect(fs.existsSync(path.join(workdir, "main.console.ts"))).toBe(true)
    expect(fs.existsSync(path.join(workdir, MANIFEST_FILE))).toBe(true)
    expect((result.data as any).files).toContain(MANIFEST_FILE)

    const second = await service.init({capabilities: "kyc"})
    expect(second.code).toBe(2)
    expect((second.data as any).error).toBe(true)
    expect((second.data as any).code).toBe(TRUST_ERRORS.CONFIRMATION_REQUIRED.code)
  })

  it("reports diagnostics, capabilities and stable exit codes", async () => {
    const service = new TrustCliService(workdir)
    await service.init({
      yes: true,
      capabilities: "kyc,aml,verifiable-credentials,e-signature,timestamping,wallet",
      orm: "drizzle",
      withPersistence: true,
    })
    const doctor = await service.doctor({json: true})
    expect(doctor.code).toBe(0)
    expect((doctor.data as any).status).toBe("healthy")
    expect((doctor.data as any).adapterVersion).toBe("0.1.0-beta.2")
    expect((doctor.data as any).pendingMigrations).toEqual([])
    const capabilities = await service.capabilities({json: true})
    expect(capabilities.code).toBe(0)
    expect((capabilities.data as any[]).length).toBe(10)
    expect((capabilities.data as any[]).find(item => item.id === "wallet").enabled).toBe(true)
    const unknown = await service.init({yes: true, force: true, capabilities: "nope"})
    expect(unknown.code).toBe(2)
    expect((unknown.data as any).code).toBe(TRUST_ERRORS.CAPABILITY_UNKNOWN.code)
  })

  it("runs verify and issue flows with JSON-shaped results and dry-run", async () => {
    const service = new TrustCliService(workdir)
    await service.init({yes: true, capabilities: "kyc,aml,verifiable-credentials,e-signature,timestamping,wallet"})
    const created = await service.verify({
      subjectId: "cli-user-1",
      name: "Ada Lovelace",
      consent: true,
      documents: JSON.stringify([{type: "passport", number: "CLI-123456", fileRef: "storage://doc/cli"}]),
      liveness: JSON.stringify({performed: true, score: 0.99}),
    })
    expect(created.code).toBe(0)
    const verification = (created.data as any).verification
    expect(verification.status).toBe("documents-submitted")
    expect(verification.documents[0].numberMasked).toBe("****3456")

    const decided = await service.verify({id: verification.id, decision: "approve", reason: "CLI OK", score: 95})
    expect(decided.code).toBe(0)
    expect((decided.data as any).verification.status).toBe("approved")
    const withEvidence = await service.verify({id: verification.id, evidence: true})
    expect(withEvidence.code).toBe(0)
    expect((withEvidence.data as any).evidence.audits.length).toBeGreaterThan(0)
    const refused = await service.verify({subjectId: "cli-user-2", consent: false})
    expect(refused.code).toBe(1)
    expect((refused.data as any).code).toBe(TRUST_ERRORS.CONSENT_REQUIRED.code)
    const dry = await service.verify({subjectId: "cli-user-3", consent: true, dryRun: true})
    expect(dry.code).toBe(0)
    expect((dry.data as any).dryRun).toBe(true)

    const dryIssue = await service.issue({
      subject: "cli-user-1",
      schema: "KycCredential",
      claims: JSON.stringify({level: "high"}),
      format: "sd-jwt",
      dryRun: true,
    })
    expect(dryIssue.code).toBe(0)
    expect((dryIssue.data as any).dryRun).toBe(true)

    const issued = await service.issue({
      subject: "cli-user-1",
      schema: "KycCredential",
      claims: JSON.stringify({level: "high", country: "FR"}),
      format: "sd-jwt",
    })
    expect(issued.code).toBe(0)
    const credential = (issued.data as any).credential
    expect(credential.format).toBe("sd-jwt")
    const verified = await service.verify({credential: credential.id})
    expect(verified.code).toBe(0)
    expect((verified.data as any).verification.valid).toBe(true)

    const signature = await service.issue({
      kind: "signature",
      hash: "a".repeat(64),
      signers: JSON.stringify([{name: "Alice", email: "alice@example.test"}]),
      level: "advanced",
    })
    expect(signature.code).toBe(0)
    expect((signature.data as any).request.status).toBe("pending")
  })

  it("manages wallet operations and refuses destructive actions without confirmation", async () => {
    const service = new TrustCliService(workdir)
    await service.init({yes: true, capabilities: "kyc,verifiable-credentials,wallet"})
    const issued = await service.issue({
      subject: "wallet-user",
      schema: "KycCredential",
      claims: JSON.stringify({level: "high"}),
    })
    const credentialId = (issued.data as any).credential.id

    const dryWallet = await service.wallet({action: "create", owner: "wallet-user", dryRun: true})
    expect(dryWallet.code).toBe(0)
    expect((dryWallet.data as any).dryRun).toBe(true)

    const created = await service.wallet({action: "create", owner: "wallet-user", label: "CLI wallet"})
    expect(created.code).toBe(0)
    const walletId = (created.data as any).wallet.id

    const added = await service.wallet({action: "add", wallet: walletId, credential: credentialId})
    expect(added.code).toBe(0)
    expect((added.data as any).wallet.credentials).toHaveLength(1)

    const presented = await service.wallet({
      action: "present",
      wallet: walletId,
      credential: credentialId,
      verifier: "did:web:rp.test",
      disclosedClaims: "level",
    })
    expect(presented.code).toBe(0)
    const presentationId = (presented.data as any).presentation.id
    const verified = await service.wallet({
      action: "verify",
      wallet: walletId,
      presentation: presentationId,
      verifier: "did:web:rp.test",
    })
    expect(verified.code).toBe(0)
    expect((verified.data as any).verification.valid).toBe(true)

    const refused = await service.wallet({
      action: "revoke-credential",
      wallet: walletId,
      credential: credentialId,
      reason: "Perte",
    })
    expect(refused.code).toBe(2)
    expect((refused.data as any).code).toBe(TRUST_ERRORS.CONFIRMATION_REQUIRED.code)
    const revokedCredential = await service.wallet({
      action: "revoke-credential",
      wallet: walletId,
      credential: credentialId,
      reason: "Perte",
      confirm: true,
    })
    expect(revokedCredential.code).toBe(0)
    expect((revokedCredential.data as any).revocation.reason).toBe("Perte")
    const refusedWallet = await service.wallet({action: "revoke", wallet: walletId, reason: "Compromis"})
    expect(refusedWallet.code).toBe(2)
    const revokedWallet = await service.wallet({
      action: "revoke",
      wallet: walletId,
      reason: "Compromis",
      confirm: true,
    })
    expect(revokedWallet.code).toBe(0)
    expect((revokedWallet.data as any).wallet.status).toBe("revoked")

    const listed = await service.wallet({action: "list", owner: "wallet-user"})
    expect(listed.code).toBe(0)
    expect((listed.data as any).wallets).toHaveLength(1)
  })

  it("registers the raiton trust command tree", () => {
    const cli = new Command()
    new TrustCommand(cli, workdir).register()
    const trust = cli.commands.find(command => command.name() === "trust")
    expect(trust).toBeDefined()
    expect(trust!.commands.map(command => command.name())).toEqual([
      "init", "verify", "issue", "wallet", "doctor", "capabilities", "generate",
    ])
  })

  it("generates persistence artifacts via CLI and checks manifest alignment", async () => {
    const service = new TrustCliService(workdir)
    await service.init({yes: true, capabilities: "kyc", orm: "drizzle"})
    const generated = await service.generate({orm: "kysely", dialect: "sqlite"})
    expect(generated.code).toBe(0)
    expect((generated.data as any).files.length).toBeGreaterThan(0)
    expect((generated.data as any).manifest).toBe(MANIFEST_FILE)
    const doctor = await service.doctor({orm: "kysely"})
    expect(doctor.code).toBe(0)
    expect((doctor.data as any).status).toBe("healthy")
    const mismatch = await service.generate({orm: "prisma"})
    expect(mismatch.code).toBe(2)
    expect((mismatch.data as any).code).toBe(TRUST_ERRORS.CONFIG_INVALID.code)
  })
})
