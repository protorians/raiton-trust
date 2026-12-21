import {createHash} from "node:crypto"

export function sha256Hex(value: string | Uint8Array): string {
  const hash = createHash("sha256")
  hash.update(value)
  return hash.digest("hex")
}

export function canonicalize(value: unknown): string {
  if (value === null || value === undefined) return "null"
  if (typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(item => canonicalize(item)).join(",")}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([left], [right]) => left.localeCompare(right))
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalize(entry)}`).join(",")}}`
}

export function base64UrlEncode(value: string | Uint8Array): string {
  const buffer = typeof value === "string" ? Buffer.from(value, "utf-8") : Buffer.from(value)
  return buffer.toString("base64url")
}

export function base64UrlDecode(value: string): string {
  return Buffer.from(value, "base64url").toString("utf-8")
}

export function maskNumber(value?: string | null): string {
  if (!value) return "****"
  const clean = String(value).replace(/\s+/g, "")
  if (clean.length <= 4) return `****${clean}`
  return `****${clean.slice(-4)}`
}

export function normalizeText(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
}

export function jwtLike(header: unknown, payload: unknown, signature: string): string {
  return `${base64UrlEncode(canonicalize(header))}.${base64UrlEncode(canonicalize(payload))}.${signature}`
}
