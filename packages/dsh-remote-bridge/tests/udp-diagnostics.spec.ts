import { describe, expect, it, vi } from 'vitest'
import type { ObservedNatMapping, UdpPunchCoordinator, UdpPunchCoordinatorOptions, UdpPunchTarget } from '../src/host/stun.ts'
import {
  UdpDiagnosticsRunner,
  deriveStunServersFromBase,
  parseStunServerTarget,
  type HostUdpDiagnosticsOptions,
} from '../src/host/udp-diagnostics.ts'

function makeFakeCoordinator(overrides?: { mapping?: ObservedNatMapping; error?: unknown }) {
  const state = {
    discoverCalls: 0,
    closeCalls: 0,
    punchCalls: 0,
    options: undefined as UdpPunchCoordinatorOptions | undefined,
    coordinator: undefined as unknown as UdpPunchCoordinator,
  }
  const mapping: ObservedNatMapping = overrides?.mapping ?? {
    address: '203.0.113.40',
    port: 51000,
    family: 'ipv4',
    observedAt: Date.now(),
    stunServer: { address: 'stun.example.com', port: 3478 },
    rttMs: 12,
  }
  const impl = {
    async discoverMapping() {
      state.discoverCalls += 1
      if (overrides?.error !== undefined) throw overrides.error
      return mapping
    },
    verifiedTargets: () => [],
    async punch(_target: UdpPunchTarget) { state.punchCalls += 1; return { ok: true, verified: true } },
    async close() { state.closeCalls += 1 },
  }
  state.coordinator = impl as unknown as UdpPunchCoordinator
  return state
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('condition was not met before deadline')
    await new Promise<void>(resolve => setImmediate(resolve))
  }
}

describe('UDP diagnostics runner and STUN target parsing', () => {
  it('operator parses bracketed IPv6 and host:port targets and rejects malformed inputs', () => {
    // Given host names, bracketed IPv6 literals, and malformed endpoint strings
    // When targets and base URLs are parsed into STUN endpoints
    // Then valid forms normalize to host and port and malformed inputs return undefined
    expect(parseStunServerTarget('stun.example.com')).toEqual({ address: 'stun.example.com', port: 3478 })
    expect(parseStunServerTarget(' stun.example.com:13478 ')).toEqual({ address: 'stun.example.com', port: 13478 })
    expect(parseStunServerTarget('[2001:db8::1]:3479')).toEqual({ address: '2001:db8::1', port: 3479 })
    expect(parseStunServerTarget('[2001:db8::1]')).toEqual({ address: '2001:db8::1', port: 3478 })
    for (const bad of ['', 'a b', 'user@host', 'host/path', 'host:0', 'host:65536', 'host:abc', ':3478', '[2001:db8::1', '2001:db8::1:3478', 'host:12:3']) {
      expect(parseStunServerTarget(bad)).toBeUndefined()
    }
    expect(deriveStunServersFromBase('https://relay.example.com/v1/relay')).toEqual([{ address: 'relay.example.com', port: 3478 }])
    expect(deriveStunServersFromBase('https://localhost/v1/relay')).toEqual([])
    expect(deriveStunServersFromBase('not-a-url')).toEqual([])
    expect(deriveStunServersFromBase(undefined)).toEqual([])
  })

  it('operator keeps UDP diagnostics off when disabled or without STUN servers and announces no UDP capabilities', () => {
    // Given a coordinator factory and disabled or server-less runner options
    const factory = vi.fn(() => makeFakeCoordinator().coordinator)
    const off = new UdpDiagnosticsRunner({ enabled: false, stunServers: [{ address: 's.example', port: 3478 }], createCoordinator: factory }, () => {})
    // When the runners are started and a punch is requested
    expect(off.start()).toBe(false)
    expect(off.punch({ address: '203.0.113.9', port: 1234 } as unknown as UdpPunchTarget)).toBeUndefined()

    // Then neither runner starts nor creates a coordinator, and capabilities stay empty
    const logs: string[] = []
    const noServers = new UdpDiagnosticsRunner({ enabled: true, stunServers: [], createCoordinator: factory }, m => logs.push(m))
    expect(noServers.start()).toBe(false)
    expect(noServers.snapshot().running).toBe(false)
    expect(factory).not.toHaveBeenCalled()
    expect(noServers.snapshot().capabilities).toEqual([])
    expect(logs.some(l => l.includes('no STUN'))).toBe(true)
  })

  it('operator starts coordinator with binding/auto-echo enabled, records mapping and stops cleanly', async () => {
    // Given an enabled runner backed by a fake coordinator with interval probing disabled
    const fake = makeFakeCoordinator()
    let captured: UdpPunchCoordinatorOptions | undefined
    const runner = new UdpDiagnosticsRunner({
      enabled: true,
      stunServers: [{ address: 'stun.example.com', port: 3478 }],
      probeIntervalMs: 0,
      createCoordinator: (opts) => { captured = opts; return fake.coordinator },
    }, () => {})
    // When the runner starts, probes now, and punches a reachable target
    expect(runner.start()).toBe(true)
    expect(runner.start()).toBe(true)
    await runner.probeNow()
    await waitForCondition(() => runner.snapshot().observedMapping !== undefined)
    // Then the coordinator is configured for echo, records the mapping, and punch returns a verified result
    expect(captured).toMatchObject({ bindPort: 0, respondToBindingRequests: true, autoEcho: true })
    expect(fake.discoverCalls).toBeGreaterThanOrEqual(1)
    const snap = runner.snapshot()
    expect(snap.running).toBe(true)
    expect(snap.observedMapping?.address).toBe('203.0.113.40')
    expect(snap.lastError).toBeUndefined()
    expect(snap.capabilities).toEqual([])
    const punchResult = await runner.punch({ address: '203.0.113.9', port: 1234 } as unknown as UdpPunchTarget)
    expect(punchResult).toEqual({ ok: true, verified: true })
    expect(fake.punchCalls).toBe(1)

    // When the runner is stopped twice, it closes the coordinator once and refuses further punches
    runner.stop()
    await waitForCondition(() => fake.closeCalls === 1)
    expect(fake.closeCalls).toBe(1)
    expect(runner.snapshot().running).toBe(false)
    expect(runner.punch({ address: '203.0.113.9', port: 1234 } as unknown as UdpPunchTarget)).toBeUndefined()
    runner.stop()
    expect(fake.closeCalls).toBe(1)
  })

  it('operator records STUN failure codes without reporting an observed mapping', async () => {
    // Given an enabled runner whose fake coordinator rejects discovery with a STUN_TIMEOUT code
    const fake = makeFakeCoordinator({ error: Object.assign(new Error('timeout'), { code: 'STUN_TIMEOUT' }) })
    const opts: HostUdpDiagnosticsOptions = {
      enabled: true,
      stunServers: [{ address: 'stun1.example.com', port: 3478 }],
      probeIntervalMs: 0,
      probeTimeoutMs: 50,
      createCoordinator: () => fake.coordinator,
    }
    const runner = new UdpDiagnosticsRunner(opts, () => {})
    // When the runner starts and finishes a probe attempt
    expect(runner.start()).toBe(true)
    await runner.probeNow()
    // Then the snapshot reports the failure code and no observed mapping
    const snap = runner.snapshot()
    expect(snap.lastError).toBe('STUN_TIMEOUT')
    expect(snap.observedMapping).toBeUndefined()
    runner.stop()
  })
})
