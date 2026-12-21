import "reflect-metadata"
import fs from "node:fs"
import path from "node:path"
import {randomUUID} from "node:crypto"
import {pathToFileURL} from "node:url"
import {Plugin} from "raiton/framework"
import {Application, EventBus, RaitonConfig, type PluginScope} from "raiton/core"
import {
  loadModuleConfig,
  normalizeCapability,
  resolveTrustConfig,
  validateCapabilityComposition,
  validateTrustSecrets,
} from "./config.ts"
import {MemoryTrustAdapter} from "./adapters/memory.ts"
import {TRUST_ERRORS, TrustError} from "./errors.ts"
import {getTrustAdapter, getTrustKernel, setTrustAdapter, TrustKernel, TrustRuntime, type TrustKernelOptions} from "./kernel.ts"
import {TrustInstallationCompleted, TrustStarted} from "./events.ts"
import type {
  CapabilityId,
  TrustAdapter,
  TrustHealthCheck,
  TrustHealthReport,
  TrustModuleConfigInput,
} from "./types.ts"

let lastKernel: TrustKernel | null = getTrustKernel()

async function generatedAdapter(
  config: ReturnType<typeof resolveTrustConfig>,
  project: Record<string, any>,
): Promise<TrustAdapter | undefined> {
  const orm = config.persistence.orm
  if (!orm) return undefined
  const candidates = [
    path.join("source", "trust", "persistence", orm, "adapter.ts"),
    path.join(config.persistence.directory, "trust", "persistence", orm, "adapter.ts"),
    path.join("source", "trust", "persistence", "adapter.ts"),
    path.join(config.persistence.directory, "adapter.ts"),
  ]
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue
    try {
      const module = await import(pathToFileURL(path.resolve(candidate)).href)
      const factoryName = Object.keys(module).find(key => /^create.*TrustAdapter$/.test(key))
      const token = (typeof project.orm === "string" ? project.orm : project.orm?.token) ?? orm
      const provider = Application.container.get(token) as any
      const db = provider?.db ?? provider?.client ?? provider?.connection ?? provider
      if (module.default && typeof module.default.transaction === "function") return module.default as TrustAdapter
      if (factoryName && typeof module[factoryName] === "function") {
        if (!db) {
          throw new Error(`Le provider ORM "${token}" est introuvable dans le conteneur.`)
        }
        const adapter = module[factoryName](db)
        if (adapter && typeof adapter.transaction === "function") return adapter as TrustAdapter
      }
      throw new Error(`Le fichier ${candidate} n'expose pas de fabrique d'adaptateur.`)
    } catch (error: any) {
      if (error instanceof TrustError) throw error
      throw new TrustError(TRUST_ERRORS.ADAPTER_INCOMPLETE, {
        file: candidate,
        message: error?.message ?? String(error),
        hint: "Générez l'adaptateur ORM et vérifiez le token du provider.",
      })
    }
  }
  return undefined
}

async function moduleConfig(project: Record<string, any>): Promise<TrustModuleConfigInput> {
  const trust = project.trust ?? {}
  const nested = trust.module ?? project.trustModule ?? {}
  const adapter = trust.adapter
  if (adapter && typeof adapter === "object" && typeof adapter.transaction === "function") {
    setTrustAdapter(adapter as TrustAdapter)
  }
  const fileConfig = await loadModuleConfig(process.cwd())
  return {...(fileConfig ?? {}), ...nested} as TrustModuleConfigInput
}

/**
 * Idempotent module plugin. It configures the trust runtime, exposes the health
 * report and publishes lifecycle events. It creates no second router, no
 * second event bus and no second scheduler.
 */
@Plugin({name: "raiton-trust"})
export class TrustPlugin {
  async setup(scope: PluginScope): Promise<void> {
    const project = RaitonConfig.toObject() as Record<string, any>
    const input = await moduleConfig(project)
    const config = resolveTrustConfig(input)
    validateCapabilityComposition(config)
    const enabled = Boolean(project.trust?.enabled)
    if (enabled) validateTrustSecrets(config)

    const configuredAdapter = await generatedAdapter(config, project)
    if (!configuredAdapter && config.persistence.orm && process.env.NODE_ENV === "production") {
      throw new TrustError(TRUST_ERRORS.ADAPTER_MISSING, {
        orm: config.persistence.orm,
        hint: "Générez l'adaptateur ou fournissez-le via trust.adapter / setTrustAdapter().",
      })
    }
    const adapter = configuredAdapter ?? getTrustAdapter()
    const kernel = new TrustKernel(config, adapter, undefined, project.trust?.hooks ?? {})
    try {
      kernel.events.setHost((definition, payload, metadata) => EventBus.current.publish(definition, payload, metadata) as any)
    } catch {
      // The host event bus may not be configured outside a full Raiton app.
    }
    lastKernel = kernel
    TrustRuntime.use(kernel)

    if (typeof (scope as any).use === "function") {
      scope.use(async ({context, next}: any) => {
        context.state.trustModule = {
          name: "@raiton/trust",
          capabilities: config.capabilities,
          adapter: kernel.adapter.name,
        }
        return next()
      })
    }
    await kernel.publish(TrustInstallationCompleted, {
      eventId: randomUUID(),
      occurredAt: kernel.iso(),
      capabilities: config.capabilities,
      adapter: kernel.adapter.name,
    }, {})
    scope.addHook("onStart", async () => {
      await kernel.publish(TrustStarted, {
        eventId: randomUUID(),
        occurredAt: kernel.iso(),
        capabilities: config.capabilities,
        adapter: kernel.adapter.name,
      }, {})
    })
  }
}

export async function trustHealth(
  kernel: TrustKernel | null = TrustRuntime.current ?? lastKernel,
): Promise<TrustHealthReport> {
  if (!kernel) {
    const checks: TrustHealthCheck[] = [{
      name: "kernel",
      status: "fail",
      message: "Kernel non configuré",
      remediation: "Montez TrustPlugin ou appelez TrustRuntime.configure().",
    }]
    return {
      status: "unhealthy",
      adapter: "none",
      adapterVersion: "none",
      capabilities: [],
      pendingMigrations: [],
      checks,
    }
  }
  return kernel.health()
}

export {MemoryTrustAdapter, setTrustAdapter, normalizeCapability, TrustRuntime}
export type {CapabilityId, TrustKernelOptions}
