import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import {PluginScope, RaitonConfig} from "raiton/core"
import {MemoryTrustAdapter} from "../source/adapters/memory.ts"
import {TrustPlugin, trustHealth} from "../source/plugin.ts"
import {setTrustAdapter, TrustRuntime} from "../source/kernel.ts"
import {ALL_CAPABILITIES, setupKernel} from "./helpers.ts"

beforeEach(() => {
  TrustRuntime.reset()
  setTrustAdapter(null)
  RaitonConfig.reset()
  process.env.TRUST_SIGNING_KEY = "test-trust-signing-key"
  process.env.TRUST_ENCRYPTION_KEY = "test-trust-encryption-key"
})

describe("TrustPlugin", () => {
  it("configures the runtime, adapter and emits installation lifecycle", async () => {
    const adapter = new MemoryTrustAdapter()
    ;(RaitonConfig.current as any).set("trust", {
      enabled: true,
      module: {capabilities: [...ALL_CAPABILITIES]},
    })
    setTrustAdapter(adapter)
    const scope = new PluginScope()
    await new TrustPlugin().setup(scope)
    const kernel = TrustRuntime.current!
    expect(kernel).toBeTruthy()
    expect(kernel.adapter.name).toBe("memory")
    const health = await trustHealth(kernel)
    expect(health.adapter).toBe("memory")
    expect(health.adapterVersion).toBe("0.1.0-beta.2")
    expect(health.capabilities).toEqual([...ALL_CAPABILITIES])
    expect(health.checks.some(check => check.name === "secret:TRUST_SIGNING_KEY")).toBe(true)
    expect(health.checks.find(check => check.name === "secret:TRUST_SIGNING_KEY")?.status).toBe("pass")
    expect(kernel.events.published().some(event => event.name === "trust.installation.completed")).toBe(true)
  })

  it("refuses missing secrets when the module is enabled (fail-closed)", async () => {
    const previous = process.env.TRUST_SIGNING_KEY
    delete process.env.TRUST_SIGNING_KEY
    try {
      ;(RaitonConfig.current as any).set("trust", {
        enabled: true,
        module: {capabilities: ["kyc"]},
      })
      await expect(new TrustPlugin().setup(new PluginScope())).rejects.toMatchObject({
        code: "TRUST_SECRET_MISSING",
      })
    } finally {
      process.env.TRUST_SIGNING_KEY = previous
    }
  })

  it("reports a success report on a healthy installation and degraded on pending migrations", async () => {
    const {kernel} = setupKernel()
    const health = await trustHealth(kernel)
    expect(health.status).toBe("healthy")
    expect(health.pendingMigrations).toEqual([])
    const {kernel: ormKernel} = setupKernel({
      config: {persistence: {orm: "drizzle", manifest: "missing-trust-manifest.json"}},
    })
    const degraded = await trustHealth(ormKernel)
    expect(degraded.status).toBe("degraded")
    expect(degraded.pendingMigrations).toContain("drizzle:initial")
  })
})
