import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import fs from "node:fs"
import path from "node:path"
import {resolveArtifacts} from "raiton/core"
import * as pkg from "../source/index.ts"
import * as artifacts from "../source/artifacts.ts"

const packageRoot = path.join(import.meta.dir, "..")

describe("@raiton/trust public surface", () => {
  it("exposes the package barrel", () => {
    expect(pkg.PACKAGE_NAME).toBe("@raiton/trust")
    expect(pkg.PACKAGE_VERSION).toBe("0.1.0-beta.2")
    expect(typeof pkg.createTrustKernel).toBe("function")
    expect(pkg.MemoryTrustAdapter).toBeDefined()
    expect(pkg.TrustPlugin).toBeDefined()
    expect(pkg.TrustError).toBeDefined()
    expect(pkg.TRUST_ERRORS.CAPABILITY_DISABLED.code).toBe("TRUST_CAPABILITY_DISABLED")
    expect(pkg.TRUST_EVENTS.Started.name).toBe("trust.started")
    expect(pkg.CANONICAL_ENTITIES.length).toBeGreaterThanOrEqual(14)
  })

  it("declares its manifest name, version, entry point, bridge and CLI", async () => {
    const manifest = await Bun.file(new URL("../package.json", import.meta.url)).json()
    expect(manifest.name).toBe("@raiton/trust")
    expect(manifest.version).toBe("0.1.0-beta.2")
    expect(manifest.main).toBe("./source/index.ts")
    expect(manifest.bin?.["raiton-trust"]).toBe("source/bin/index.ts")
    expect(manifest.raiton?.artifacts).toBe("./source/artifacts.ts")
    expect(manifest.raiton?.cli).toBe("./main.console.ts")
    expect(manifest.dependencies?.commander).toBe("^14.0.2")
    expect(manifest.peerDependencies?.raiton).toBe("^6.23.2-beta.51")
    expect(manifest.peerDependenciesMeta?.["@raiton/vault"]?.optional).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "source/artifacts.ts"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "main.console.ts"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "source/bin/index.ts"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "README.md"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "README.fr.md"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "README.en.md"))).toBe(false)
    expect(fs.existsSync(path.join(packageRoot, "docs/errors.md"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "docs/errors.fr.md"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "llms.txt"))).toBe(true)
    expect(fs.existsSync(path.join(packageRoot, "AGENTS.md"))).toBe(true)
  })

  it("exposes mountable artifacts through the Artifact Bridge", () => {
    expect(artifacts.TrustPlugin).toBeDefined()
    expect(typeof artifacts.trustHealth).toBe("function")
    expect(artifacts.TrustController).toBeDefined()
    expect(artifacts.TrustMcpServer).toBeDefined()
    expect(artifacts.TrustGraphQLResolver).toBeDefined()
    expect(artifacts.TrustMaintenanceScheduler).toBeDefined()
    expect(artifacts.TrustJobProcessor).toBeDefined()
    expect(artifacts.TRUST_EVENTS).toBeDefined()
    expect(artifacts.TRUST_HTTP_CONTRACTS.health.path).toBe("/trust/health")
    expect(artifacts.TRUST_MCP_TOOLS.length).toBe(4)
    expect(artifacts.TRUST_AGENT_TOOLS.map(tool => tool.name)).toEqual([
      "trust.verify", "trust.issue", "trust.present", "trust.revoke",
    ])
    expect(artifacts.TRUST_STUDIO_RESOURCES.length).toBeGreaterThan(8)
  })

  it("is mountable by the Raiton bridge classifier", () => {
    const resolved = resolveArtifacts(artifacts)
    expect(resolved.find(artifact => artifact.name === "TrustPlugin")?.kind).toBe("plugin")
    expect(resolved.find(artifact => artifact.name === "TrustController")?.kind).toBe("controller")
    expect(resolved.find(artifact => artifact.name === "TrustMcpServer")?.kind).toBe("mcp")
    expect(resolved.find(artifact => artifact.name === "TrustMaintenanceScheduler")?.kind).toBe("scheduler")
  })

  it("publishes export subpaths and files that resolve to files", async () => {
    const manifest = await Bun.file(new URL("../package.json", import.meta.url)).json()
    for (const target of Object.values(manifest.exports) as string[]) {
      if (target.includes("*")) continue
      expect(fs.existsSync(path.join(packageRoot, target))).toBe(true)
    }
    for (const file of manifest.files as string[]) {
      expect(fs.existsSync(path.join(packageRoot, file))).toBe(true)
    }
  })

  it("collects identity decorator metadata without transforming values", () => {
    class IdentityView {
      @pkg.Verified({resourceType: "identity_verification", requiredLevel: "high"})
      identityId!: string

      @pkg.SensitiveIdentity({classification: "biometric", retentionDays: 30})
      selfie!: string
    }
    expect(pkg.verifiedFields(IdentityView).identityId.requiredLevel).toBe("high")
    expect(pkg.sensitiveIdentityFields(IdentityView).selfie.classification).toBe("biometric")
    expect(pkg.sensitiveIdentityFields(IdentityView).selfie.mask).toBe(true)
  })

  it("matches the versioned contract snapshot", () => {
    const snapshotPath = path.join(import.meta.dir, "__snapshots__", "contracts.snapshot.json")
    const expected = JSON.parse(fs.readFileSync(snapshotPath, "utf-8"))
    const http = Object.fromEntries(
      Object.entries(pkg.TRUST_HTTP_CONTRACTS).map(([key, value]) => [
        key,
        {method: value.method, path: value.path},
      ]),
    )
    const cqrs = Object.values(pkg)
      .filter((value: any) =>
        value
        && typeof value === "object"
        && typeof value.name === "string"
        && (value.kind === "command" || value.kind === "query"))
      .map((value: any) => ({name: value.name, kind: value.kind, version: value.version}))
      .sort((left: any, right: any) => left.name.localeCompare(right.name))
    const events = Object.values(pkg.TRUST_EVENTS)
      .map((value: any) => ({name: value.name, version: value.version}))
      .sort((left: any, right: any) => left.name.localeCompare(right.name))
    const agents = pkg.TRUST_AGENT_TOOLS.map(tool => ({name: tool.name, scopes: tool.scopes}))
    const mcp = pkg.TRUST_MCP_TOOLS.map(tool => ({name: tool.name, scopes: tool.scopes}))
    const studio = pkg.TRUST_STUDIO_RESOURCES.map(resource => resource.id)
    expect({http, cqrs, events, agents, mcp, studio}).toEqual(expected)
  })
})
