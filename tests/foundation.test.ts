import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import {
  DEFAULT_TRUST_CONFIG,
  normalizeCapability,
  resolveCapabilities,
  resolveTrustConfig,
  validateCapabilityComposition,
  validateTrustSecrets,
} from "../source/config.ts"
import {TRUST_ERRORS, TrustError} from "../source/errors.ts"
import {MemoryTrustAdapter, validateTrustAdapter} from "../source/adapters/memory.ts"
import {createTrustKernel, TrustRuntime} from "../source/kernel.ts"
import {sanitizeSecrets} from "../source/events.ts"
import {trustHealth} from "../source/plugin.ts"
import {ALL_CAPABILITIES, context, setupKernel} from "./helpers.ts"

function expectTrustError(fn: () => unknown, code: string): void {
  try {
    fn()
  } catch (error) {
    expect(error).toBeInstanceOf(TrustError)
    expect((error as TrustError).code).toBe(code)
    return
  }
  throw new Error(`Expected ${code}`)
}

describe("configuration and capabilities", () => {
  it("resolves safe defaults and every declared capability", () => {
    const resolved = resolveTrustConfig({})
    expect(resolved.capabilities).toEqual(["foundation"])
    expect(resolved.multiTenant).toBe(false)
    expect(resolved.kyc.requireConsent).toBe(true)
    expect(resolved.kyc.requireLiveness).toBe(true)
    expect(resolved.aml.blockThreshold).toBeGreaterThanOrEqual(resolved.aml.reviewThreshold)
    expect(resolved.verifiableCredentials.defaultFormat).toBe("w3c-vc")
    expect(resolved.eSignature.defaultLevel).toBe("advanced")
    expect(resolved.secrets.signingKeyEnv).toBe("TRUST_SIGNING_KEY")
    expect(resolved.secrets.encryptionKeyEnv).toBe("TRUST_ENCRYPTION_KEY")
    expect(DEFAULT_TRUST_CONFIG.persistence.dialect).toBe("postgres")
    expect(ALL_CAPABILITIES.length).toBe(10)
  })

  it("normalizes canonical names, numeric codes and aliases", () => {
    expect(normalizeCapability("002")).toBe("kyc")
    expect(normalizeCapability("vc")).toBe("verifiable-credentials")
    expect(resolveCapabilities(["002", "kyb", "screening", "005", "pop", "vc", "wallet"])).toEqual([
      "foundation", "kyc", "kyb", "aml", "identity-proofing", "verifiable-credentials", "proof-of-personhood", "wallet",
    ])
    expect(resolveCapabilities("006,007,008")).toEqual([
      "foundation", "verifiable-credentials", "e-signature", "timestamping",
    ])
  })

  it("refuses unknown capabilities and missing dependencies", () => {
    expectTrustError(() => resolveCapabilities(["unknown"]), TRUST_ERRORS.CAPABILITY_UNKNOWN.code)
    expectTrustError(() => resolveCapabilities(["kyb"]), TRUST_ERRORS.CAPABILITY_DEPENDENCY.code)
    expectTrustError(() => resolveCapabilities(["aml"]), TRUST_ERRORS.CAPABILITY_DEPENDENCY.code)
    expectTrustError(() => resolveCapabilities(["identity-proofing"]), TRUST_ERRORS.CAPABILITY_DEPENDENCY.code)
    expectTrustError(() => resolveCapabilities(["proof-of-personhood"]), TRUST_ERRORS.CAPABILITY_DEPENDENCY.code)
    expectTrustError(() => resolveCapabilities(["wallet"]), TRUST_ERRORS.CAPABILITY_DEPENDENCY.code)
    expect(() => resolveCapabilities(["wallet", "verifiable-credentials"])).not.toThrow()
  })

  it("validates configuration bounds and composition", () => {
    expectTrustError(
      () => resolveTrustConfig({kyc: {approveThreshold: 150}}),
      TRUST_ERRORS.CONFIG_INVALID.code,
    )
    expectTrustError(
      () => resolveTrustConfig({aml: {reviewThreshold: 90, blockThreshold: 50}}),
      TRUST_ERRORS.CONFIG_INVALID.code,
    )
    expectTrustError(
      () => resolveTrustConfig({verifiableCredentials: {formats: []}}),
      TRUST_ERRORS.CONFIG_INVALID.code,
    )
    expectTrustError(
      () => resolveTrustConfig({persistence: {dialect: "oracle" as any}}),
      TRUST_ERRORS.CONFIG_INVALID.code,
    )
    expectTrustError(
      () => resolveTrustConfig({configVersion: 2 as any}),
      TRUST_ERRORS.CONFIG_INVALID.code,
    )
    expectTrustError(
      () => validateCapabilityComposition({...DEFAULT_TRUST_CONFIG, capabilities: ["foundation", "kyb"]}),
      TRUST_ERRORS.CAPABILITY_DEPENDENCY.code,
    )
  })

  it("fails closed when required secrets are missing", () => {
    const config = resolveTrustConfig({})
    expectTrustError(() => validateTrustSecrets(config, {}), TRUST_ERRORS.SECRET_MISSING.code)
    expect(() => validateTrustSecrets(config, {
      TRUST_SIGNING_KEY: "test-signing",
      TRUST_ENCRYPTION_KEY: "test-encryption",
    })).not.toThrow()
  })

  it("refuses incomplete adapters and names every missing operation", () => {
    expect(() => validateTrustAdapter(new MemoryTrustAdapter())).not.toThrow()
    try {
      validateTrustAdapter({name: "broken", version: "1", capabilities: [], transaction: async () => undefined})
      throw new Error("expected failure")
    } catch (error) {
      expect((error as TrustError).code).toBe(TRUST_ERRORS.ADAPTER_INCOMPLETE.code)
      expect((error as TrustError).details?.missing).toContain("identityVerifications.findById")
      expect((error as TrustError).details?.missing).toContain("wallets.clear")
    }
  })

  it("rejects adapters that do not support active capabilities", () => {
    const adapter = new MemoryTrustAdapter()
    ;(adapter as any).capabilities = ["foundation", "kyc"]
    expect(() => createTrustKernel({capabilities: ["foundation", "kyc", "aml"]}, {
      adapter,
      validateSecrets: false,
    })).toThrow(expect.objectContaining({code: TRUST_ERRORS.ADAPTER_INCOMPLETE.code}))
    TrustRuntime.reset()
  })

  it("does not mount disabled capabilities", async () => {
    const {kernel} = setupKernel({config: {capabilities: ["foundation"]}})
    await expect(kernel.kyc.createRequest({
      subjectId: "u1",
      subject: {fullName: "Ada"},
      consent: {granted: true},
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CAPABILITY_DISABLED.code})
    await expect(kernel.aml.screen({subject: {name: "Ada"}}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CAPABILITY_DISABLED.code,
    })
    await expect(kernel.verifiableCredentials.issue({
      subjectId: "u1",
      schema: "KycCredential",
      claims: {},
    }, context())).rejects.toMatchObject({code: TRUST_ERRORS.CAPABILITY_DISABLED.code})
    await expect(kernel.wallet.create({ownerId: "u1"}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CAPABILITY_DISABLED.code,
    })
    await expect(kernel.timestamping.issue({hash: "0".repeat(64)}, context())).rejects.toMatchObject({
      code: TRUST_ERRORS.CAPABILITY_DISABLED.code,
    })
    expect(await kernel.adapter.identityVerifications.count()).toBe(0)
  })

  it("reports a healthy diagnostic and redacts secrets", async () => {
    const {kernel} = setupKernel()
    const health = await kernel.health()
    expect(health.status).toBe("healthy")
    expect(health.adapter).toBe("memory")
    expect(health.adapterVersion).toBe("0.1.0-beta.2")
    expect(health.capabilities).toEqual([...ALL_CAPABILITIES])
    expect(health.checks.every(check => check.status !== "fail")).toBe(true)
    const missing = await trustHealth(null)
    expect(missing.status).toBe("unhealthy")
    expect(missing.checks[0].remediation).toContain("TrustPlugin")
    expect(sanitizeSecrets({password: "p", signingKey: "s", nested: {apiKey: "k", ok: "yes"}})).toEqual({
      password: "[redacted]",
      signingKey: "[redacted]",
      nested: {apiKey: "[redacted]", ok: "yes"},
    })
  })

  it("supports transaction rollback on the memory adapter", async () => {
    const adapter = new MemoryTrustAdapter()
    await adapter.transaction(async current => {
      await current.audits.create({
        actorId: "a",
        resourceType: "test",
        resourceId: "r1",
        action: "tx",
        decision: "created",
        at: new Date().toISOString(),
      })
    })
    expect(await adapter.audits.count()).toBe(1)
    await expect(adapter.transaction(async current => {
      await current.audits.create({
        actorId: "a",
        resourceType: "test",
        resourceId: "r2",
        action: "tx",
        decision: "created",
        at: new Date().toISOString(),
      })
      throw new Error("rollback")
    })).rejects.toThrow("rollback")
    expect(await adapter.audits.count()).toBe(1)
  })
})
