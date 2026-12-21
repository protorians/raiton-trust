import "reflect-metadata"
import {MemoryTrustAdapter} from "../source/adapters/memory.ts"
import {createTrustKernel, TrustKernel, TrustRuntime, type TrustKernelOptions} from "../source/kernel.ts"
import type {TrustModuleConfigInput, TrustOperationContext} from "../source/types.ts"

process.env.TRUST_SIGNING_KEY = "test-trust-signing-key"
process.env.TRUST_ENCRYPTION_KEY = "test-trust-encryption-key"

export const ALL_CAPABILITIES = [
  "foundation",
  "kyc",
  "kyb",
  "aml",
  "identity-proofing",
  "verifiable-credentials",
  "e-signature",
  "timestamping",
  "proof-of-personhood",
  "wallet",
] as const

export interface TestClock {
  value: number
  now: () => number
  advance: (seconds: number) => void
  advanceMs: (ms: number) => void
}

export function createClock(start = Date.parse("2026-01-01T00:00:00.000Z")): TestClock {
  const clock: TestClock = {
    value: start,
    now: () => clock.value,
    advance: (seconds: number) => {
      clock.value += seconds * 1000
    },
    advanceMs: (ms: number) => {
      clock.value += ms
    },
  }
  return clock
}

export function context(overrides: TrustOperationContext = {}): TrustOperationContext {
  return {
    actorId: "actor-1",
    tenantId: null,
    correlationId: "corr-1",
    ...overrides,
  }
}

export function setupKernel(options: {
  config?: TrustModuleConfigInput
  adapter?: MemoryTrustAdapter
  clock?: TestClock
  hooks?: TrustKernelOptions["hooks"]
} = {}): {kernel: TrustKernel; adapter: MemoryTrustAdapter; clock: TestClock} {
  TrustRuntime.reset()
  const adapter = options.adapter ?? new MemoryTrustAdapter()
  const clock = options.clock ?? createClock()
  const kernel = createTrustKernel({
    capabilities: [...ALL_CAPABILITIES],
    ...options.config,
  }, {
    adapter,
    now: clock.now,
    hooks: options.hooks,
    validateSecrets: false,
  })
  TrustRuntime.use(kernel)
  return {kernel, adapter, clock}
}
