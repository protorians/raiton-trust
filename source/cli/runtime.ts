import fs from "node:fs"
import path from "node:path"
import {loadModuleConfig, resolveTrustConfig, writeModuleConfig} from "../config.ts"
import type {TrustModuleConfig, TrustModuleConfigInput} from "../types.ts"

export function projectExists(workdir: string): boolean {
  return fs.existsSync(path.join(workdir, "package.json"))
}

export async function loadResolvedConfig(workdir: string): Promise<TrustModuleConfig> {
  return resolveTrustConfig((await loadModuleConfig(workdir)) ?? {})
}

export function parseInput(value: unknown): unknown {
  if (value === undefined || value === null || value === "") return undefined
  if (typeof value !== "string") return value
  const candidatePath = path.resolve(value)
  if (fs.existsSync(candidatePath) && fs.statSync(candidatePath).isFile()) {
    return JSON.parse(fs.readFileSync(candidatePath, "utf-8"))
  }
  try {
    return JSON.parse(value)
  } catch {
    return value
  }
}

export function loadJsonInput(workdir: string, value: unknown): unknown {
  if (value === undefined || value === null || value === "") return undefined
  if (typeof value !== "string") return value
  const candidate = path.isAbsolute(value) ? value : path.resolve(workdir, value)
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return JSON.parse(fs.readFileSync(candidate, "utf-8"))
  }
  try {
    return JSON.parse(value)
  } catch {
    return value
  }
}

export function parseValue(value: string): unknown {
  const trimmed = value.trim()
  if (trimmed === "true") return true
  if (trimmed === "false") return false
  if (trimmed === "null") return null
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed)
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      return JSON.parse(trimmed)
    } catch {
      return value
    }
  }
  return value
}

export function boolean(value: unknown, fallback = false): boolean {
  if (value === undefined) return fallback
  if (typeof value === "boolean") return value
  return String(value) === "true" || String(value) === "1"
}

export function list(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String).flatMap(item => item.split(",")).map(item => item.trim()).filter(Boolean)
  if (typeof value === "string") return value.split(",").map(item => item.trim()).filter(Boolean)
  return []
}

export {loadModuleConfig, resolveTrustConfig, writeModuleConfig}
export type {TrustModuleConfig, TrustModuleConfigInput}
