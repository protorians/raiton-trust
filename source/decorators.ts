import "reflect-metadata"
import type {AssuranceLevel} from "./types.ts"

const VERIFIED = Symbol.for("@raiton/trust:verified")
const SENSITIVE_IDENTITY = Symbol.for("@raiton/trust:sensitive-identity")

export interface VerifiedOptions {
  resourceType?: string
  requiredLevel?: AssuranceLevel
  description?: string
}

export interface VerifiedMetadata extends VerifiedOptions {
  property: string
}

/** Declare a property that must be backed by a verified trust resource. Metadata only. */
export function Verified(options: VerifiedOptions = {}): PropertyDecorator {
  return (target: object, propertyKey: string | symbol) => {
    if (typeof propertyKey !== "string") return
    const fields = verifiedFields(target.constructor)
    fields[propertyKey] = {...options, property: propertyKey}
    Reflect.defineMetadata(VERIFIED, fields, target.constructor)
  }
}

export function verifiedFields(target: Function): Record<string, VerifiedMetadata> {
  return {...(Reflect.getMetadata(VERIFIED, target) ?? {})}
}

export interface SensitiveIdentityOptions {
  classification?: "personal" | "biometric" | "document" | "secret"
  retentionDays?: number
  mask?: boolean
}

export interface SensitiveIdentityMetadata extends SensitiveIdentityOptions {
  property: string
}

/** Declare a property holding identity data that must be encrypted, retained and masked. */
export function SensitiveIdentity(options: SensitiveIdentityOptions = {}): PropertyDecorator {
  return (target: object, propertyKey: string | symbol) => {
    if (typeof propertyKey !== "string") return
    const fields = sensitiveIdentityFields(target.constructor)
    fields[propertyKey] = {classification: "personal", mask: true, ...options, property: propertyKey}
    Reflect.defineMetadata(SENSITIVE_IDENTITY, fields, target.constructor)
  }
}

export function sensitiveIdentityFields(target: Function): Record<string, SensitiveIdentityMetadata> {
  return {...(Reflect.getMetadata(SENSITIVE_IDENTITY, target) ?? {})}
}
