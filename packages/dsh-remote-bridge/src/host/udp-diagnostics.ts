import type { ObservedNatMapping, UdpPunchCoordinator, UdpPunchCoordinatorOptions, UdpPunchOptions, UdpPunchResult, UdpPunchTarget, StunServerTarget } from './stun.ts'
import { UDP_PUNCH_CAPABILITIES, UdpPunchCoordinator as RealUdpPunchCoordinator } from './stun.ts'

export interface HostUdpDiagnosticsOptions {
  readonly enabled: boolean
  readonly stunServers?: readonly StunServerTarget[]
  readonly bindAddress?: string
  readonly bindPort?: number
  readonly probeIntervalMs?: number
  readonly probeTimeoutMs?: number
  readonly createCoordinator?: (options: UdpPunchCoordinatorOptions) => UdpPunchCoordinator
}

export interface UdpDiagnosticsSnapshot {
  readonly enabled: boolean
  readonly running: boolean
  readonly observedMapping?: ObservedNatMapping
  readonly lastProbeAt?: number
  readonly lastError?: string
  readonly verifiedCount: number
  readonly capabilities: readonly string[]
}

export function parseStunServerTarget(text: string): StunServerTarget | undefined {
  const trimmed = text.trim()
  if (trimmed === '' || /[\s/@]/.test(trimmed)) return undefined
  let host = trimmed
  let portText = '3478'
  if (trimmed.startsWith('[')) {
    const close = trimmed.indexOf(']')
    if (close === -1) return undefined
    host = trimmed.slice(1, close)
    const rest = trimmed.slice(close + 1)
    if (rest !== '') {
      if (!rest.startsWith(':')) return undefined
      portText = rest.slice(1)
    }
  } else {
    const colon = trimmed.lastIndexOf(':')
    if (colon !== -1) {
      if (trimmed.indexOf(':') !== colon) return undefined
      host = trimmed.slice(0, colon)
      portText = trimmed.slice(colon + 1)
    }
  }
  if (host === '' || !/^\d{1,5}$/.test(portText)) return undefined
  const port = Number(portText)
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return undefined
  return { address: host, port }
}

export function deriveStunServersFromBase(baseUrl: string | undefined): StunServerTarget[] {
  if (baseUrl === undefined || baseUrl.trim() === '') return []
  try {
    const url = new URL(baseUrl)
    if (url.hostname === '' || url.hostname === 'localhost') return []
    return [{ address: url.hostname.replace(/^\[|\]$/g, ''), port: 3478 }]
  } catch {
    return []
  }
}

export class UdpDiagnosticsRunner {
  readonly #options: HostUdpDiagnosticsOptions
  readonly #log: (message: string) => void
  #coordinator: UdpPunchCoordinator | undefined
  #observedMapping: ObservedNatMapping | undefined
  #lastProbeAt: number | undefined
  #lastError: string | undefined
  #inFlight: Promise<void> | undefined
  #timer: ReturnType<typeof setInterval> | undefined
  #started = false
  #closed = false

  constructor(options: HostUdpDiagnosticsOptions, log: (message: string) => void) {
    this.#options = options
    this.#log = log
  }

  get capabilities(): readonly string[] {
    return UDP_PUNCH_CAPABILITIES
  }

  start(): boolean {
    if (this.#started || this.#closed) return this.#started && !this.#closed
    if (!this.#options.enabled) return false
    const servers = [...(this.#options.stunServers ?? [])]
    if (servers.length === 0) {
      this.#log('udp diagnostics skipped: no STUN servers configured')
      return false
    }
    const factory = this.#options.createCoordinator ?? ((opts: UdpPunchCoordinatorOptions) => new RealUdpPunchCoordinator(opts))
    this.#coordinator = factory({
      bindAddress: this.#options.bindAddress ?? '0.0.0.0',
      bindPort: this.#options.bindPort ?? 0,
      respondToBindingRequests: true,
      autoEcho: true,
      onSocketError: error => { this.#log('udp diagnostics socket error: ' + error.message.slice(0, 80)) },
    })
    this.#started = true
    void this.probeNow().catch(() => undefined)
    const interval = this.#options.probeIntervalMs ?? 300_000
    if (interval > 0) {
      this.#timer = setInterval(() => {
        void this.probeNow().catch(() => undefined)
      }, interval)
      this.#timer.unref?.()
    }
    return true
  }

  probeNow(): Promise<void> {
    if (this.#closed || this.#coordinator === undefined) return Promise.resolve()
    if (this.#inFlight !== undefined) return this.#inFlight
    const pending = this.#runProbe(this.#coordinator).finally(() => {
      if (this.#inFlight === pending) this.#inFlight = undefined
    })
    this.#inFlight = pending
    return pending
  }

  async #runProbe(coordinator: UdpPunchCoordinator): Promise<void> {
    const servers = [...(this.#options.stunServers ?? [])].slice(0, 2)
    const timeoutMs = this.#options.probeTimeoutMs ?? 2_500
    let lastCode = 'stun-unavailable'
    for (const server of servers) {
      if (this.#closed || this.#coordinator !== coordinator) return
      try {
        const mapping = await coordinator.discoverMapping(server, { timeoutMs })
        if (this.#closed || this.#coordinator !== coordinator) return
        this.#observedMapping = mapping
        this.#lastProbeAt = Date.now()
        this.#lastError = undefined
        return
      } catch (error) {
        const code = error !== null && typeof error === 'object' && 'code' in error ? String((error as { code?: unknown }).code) : 'error'
        lastCode = code.slice(0, 40)
      }
    }
    if (this.#closed) return
    this.#lastProbeAt = Date.now()
    this.#lastError = lastCode
  }

  punch(target: UdpPunchTarget, options?: UdpPunchOptions): Promise<UdpPunchResult> | undefined {
    if (this.#closed || !this.#started || this.#coordinator === undefined) return undefined
    return this.#coordinator.punch(target, options)
  }

  snapshot(): UdpDiagnosticsSnapshot {
    return {
      enabled: this.#options.enabled,
      running: this.#started && !this.#closed,
      ...(this.#observedMapping !== undefined ? { observedMapping: { ...this.#observedMapping } } : {}),
      ...(this.#lastProbeAt !== undefined ? { lastProbeAt: this.#lastProbeAt } : {}),
      ...(this.#lastError !== undefined ? { lastError: this.#lastError } : {}),
      verifiedCount: this.#coordinator?.verifiedTargets().length ?? 0,
      capabilities: this.capabilities,
    }
  }

  stop(): void {
    if (this.#closed) return
    this.#closed = true
    if (this.#timer !== undefined) {
      clearInterval(this.#timer)
      this.#timer = undefined
    }
    const coordinator = this.#coordinator
    this.#coordinator = undefined
    if (coordinator !== undefined) void coordinator.close().catch(() => undefined)
  }
}
