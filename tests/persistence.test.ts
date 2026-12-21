import "reflect-metadata"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import {afterEach, beforeEach, describe, expect, it} from "bun:test"
import {
  applyPlan,
  buildPlan,
  checkAgainstManifest,
  generationCatalog,
  MANIFEST_FILE,
  readManifest,
} from "../source/persistence/generator.ts"
import {CANONICAL_ENTITIES} from "../source/persistence/model.ts"

let workdir: string

beforeEach(() => {
  workdir = fs.mkdtempSync(path.join(os.tmpdir(), "raiton-trust-persistence-"))
  fs.writeFileSync(path.join(workdir, "package.json"), JSON.stringify({name: "fixture", dependencies: {}}))
})

afterEach(() => {
  fs.rmSync(workdir, {recursive: true, force: true})
})

describe("persistence generation", () => {
  it("generates only entities of active capabilities", () => {
    const options = {
      workdir,
      orm: "drizzle" as const,
      dialect: "postgres" as const,
      capabilities: ["foundation", "kyc", "verifiable-credentials"],
      artifacts: ["schema", "model", "repository", "migration", "adapter"] as const,
    }
    const plan = buildPlan({...options, artifacts: [...options.artifacts]})
    expect(plan.entities).toContain("IdentityVerification")
    expect(plan.entities).toContain("VerifiableCredential")
    expect(plan.entities).toContain("Presentation")
    expect(plan.entities).toContain("TrustAudit")
    expect(plan.entities).not.toContain("BusinessVerification")
    const applied = applyPlan({...options, artifacts: [...options.artifacts]}, plan)
    expect(applied.conflicts).toEqual([])
    expect(applied.applied.length).toBeGreaterThan(0)
    for (const file of plan.files) expect(fs.existsSync(path.join(workdir, file.path))).toBe(true)
    const manifest = readManifest(workdir).manifest!
    expect(manifest.orm).toBe("drizzle")
    expect(manifest.capabilities).toEqual(["foundation", "kyc", "verifiable-credentials"])
    expect(manifest.entities.some(entity => entity.name === "IdentityVerification")).toBe(true)
    expect(fs.existsSync(path.join(workdir, MANIFEST_FILE))).toBe(true)
  })

  it("emits multi-dialect SQL and ORM skeletons without secrets", () => {
    for (const dialect of ["postgres", "mysql", "sqlite"] as const) {
      const plan = buildPlan({
        workdir,
        orm: "generic",
        dialect,
        capabilities: ["foundation", "kyc"],
        entities: ["IdentityVerification"],
        artifacts: ["migration"],
      })
      expect(plan.files).toHaveLength(1)
      const sql = plan.files[0].content
      expect(sql).toContain("CREATE TABLE IF NOT EXISTS trust_identity_verification")
      expect(sql).toContain("@raiton-trust-generated")
      if (dialect === "postgres") {
        expect(sql).toContain("uuid")
        expect(sql).toContain("jsonb")
        expect(sql).toContain("timestamptz")
      }
      if (dialect === "mysql") {
        expect(sql).toContain("char(36)")
        expect(sql).toContain("json")
        expect(sql).toContain("datetime(3)")
      }
      if (dialect === "sqlite") {
        expect(sql).toContain("text")
        expect(sql).toContain("numeric")
      }
    }
    for (const orm of ["prisma", "drizzle", "typeorm", "kysely", "sequelize", "generic"] as const) {
      const plan = buildPlan({
        workdir,
        orm,
        dialect: "postgres",
        capabilities: ["foundation", "kyc", "verifiable-credentials", "wallet"],
        artifacts: ["schema", "model", "repository", "migration", "adapter"],
      })
      expect(plan.files.length).toBeGreaterThan(0)
      expect(plan.files.every(file => file.content.includes("@raiton-trust-generated"))).toBe(true)
      expect(plan.files.some(file => /password\s*[:=]\s*["'][^"']+["']/i.test(file.content))).toBe(false)
      if (orm === "prisma") {
        expect(plan.files.some(file => file.content.includes("model IdentityVerification"))).toBe(true)
      }
      const adapter = plan.files.find(file => file.artifact === "adapter")
      expect(adapter?.content).toContain("createTrustAdapter")
      expect(adapter?.content).toContain("wallet")
    }
  })

  it("preserves the extension zone in patch mode and detects unmarked files", () => {
    const base = {
      workdir,
      orm: "drizzle" as const,
      dialect: "postgres" as const,
      capabilities: ["foundation", "kyc"],
      entities: ["IdentityVerification"],
      artifacts: ["repository" as const],
      mode: "patch" as const,
    }
    const plan = buildPlan(base)
    applyPlan(base, plan)
    const target = path.join(workdir, plan.files[0].path)
    const content = fs.readFileSync(target, "utf-8").replace(
      "// Zone d'extension conservée lors des régénérations.",
      "// CUSTOM ENRICHMENT",
    )
    fs.writeFileSync(target, content, "utf-8")
    const applied = applyPlan(base, buildPlan(base))
    expect(applied.conflicts).toEqual([])
    expect(fs.readFileSync(target, "utf-8")).toContain("// CUSTOM ENRICHMENT")

    const unmarked = path.join(workdir, plan.files[0].path)
    fs.writeFileSync(unmarked, "export const manual = true\n", "utf-8")
    const conflict = applyPlan(base, buildPlan(base))
    expect(conflict.conflicts.some(item => item.path === plan.files[0].path)).toBe(true)
  })

  it("exposes a catalog and checks manifest consistency", () => {
    const catalog = generationCatalog(["kyc"], "IdentityVerification")
    expect(catalog).toHaveLength(1)
    expect(catalog[0].capability).toBe("kyc")
    expect(catalog[0].entities[0].dependencies).toEqual([])
    expect(CANONICAL_ENTITIES.length).toBe(14)
    const base = {
      workdir,
      orm: "prisma" as const,
      dialect: "postgres" as const,
      capabilities: ["foundation", "kyc"],
      entities: ["IdentityVerification"],
      artifacts: ["model" as const],
      mode: "create" as const,
    }
    applyPlan(base, buildPlan(base))
    expect(() => checkAgainstManifest(workdir, "prisma")).not.toThrow()
    expect(() => checkAgainstManifest(workdir, "drizzle")).toThrow()
  })
})
