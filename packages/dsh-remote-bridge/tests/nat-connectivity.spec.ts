import { describe, expect, it } from 'vitest'
import type { MappingLease, MappingRequest, NatMappingManager } from '../src/host/nat-mapping.ts'
import {
  GO_OBSERVED_PATH,
  NAT_PROBE_PATH_PREFIX,
  NatPortMappingController,
  goObservedUrlFromControlUrl,
  parseGoObservedPayload,
  requestGoObserved,
} from '../src/host/nat-connectivity.ts'

interface FakeNatManager {
  manager: NatMappingManager
  lease: MappingLease
  publishable: { host: string; port: number } | null
  verified: boolean
  mapCalls: number
  revokeCalls: number
  revokeAllCalls: number
  closeCalls: number
  beforeVerify?: () => Promise<void>
}

function makeFakeManager(overrides?: { externalPort?: number; externalAddress?: string; mapDelay?: Promise<void> }): FakeNatManager {
  const state: FakeNatManager = {
    lease: {
      protocol: 'upnp',
      internalPort: 0,
      externalPort: overrides?.externalPort ?? 8443,
      externalAddress: overrides?.externalAddress ?? '203.0.113.77',
      expiresAt: Date.now() + 600_000,
      provider: 'fake-gateway',
    },
    publishable: null,
    verified: false,
    mapCalls: 0,
    revokeCalls: 0,
    revokeAllCalls: 0,
    closeCalls: 0,
    manager: undefined as unknown as NatMappingManager,
  }
  const impl = {
    async mapAndVerify(request: MappingRequest, verifier?: (lease: MappingLease) => Promise<boolean>): Promise<MappingLease> {
      state.mapCalls += 1
      if (overrides?.mapDelay !== undefined) await overrides.mapDelay
      const lease: MappingLease = { ...state.lease, internalPort: request.internalPort ?? 0, expiresAt: Date.now() + 600_000 }
      state.lease = lease
      const ok = verifier === undefined ? false : await verifier(lease)
      if (!ok) { state.publishable = null; throw new Error('VERIFICATION_FAILED') }
      state.verified = true
      state.publishable = { host: lease.externalAddress, port: lease.externalPort }
      return lease
    },
    publishableEndpoint(): { host: string; port: number } | null { return state.publishable },
    async revoke(): Promise<void> { state.revokeCalls += 1; state.publishable = null },
    async revokeAll(): Promise<void> { state.revokeAllCalls += 1; state.publishable = null },
    close(): void { state.closeCalls += 1 },
  }
  state.manager = impl as unknown as NatMappingManager
  return state
}

async function waitForCondition(condition: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!condition()) {
    if (Date.now() >= deadline) throw new Error('condition was not met before deadline')
    await new Promise<void>(resolve => setImmediate(resolve))
  }
}

describe('NAT connectivity helpers and port mapping controller', () => {
  it('user NAT connectivity helper derives Go observed URL safely and parses bounded observed payloads', async () => {
    // Given relay control URLs, observed JSON payloads, and HTTP fetch outcomes
    // When observed URLs and payloads are derived or requested
    // Then HTTPS/loopback URLs resolve and untrusted, oversized, or failed responses return undefined
    expect(GO_OBSERVED_PATH).toBe('/v1/relay/observed')
    expect(goObservedUrlFromControlUrl('https://relay.example.com/v1/relay?token=x#h')).toBe('https://relay.example.com/v1/relay/observed')
    expect(goObservedUrlFromControlUrl('https://relay.example.com/prefix/')).toBe('https://relay.example.com/v1/relay/observed')
    expect(goObservedUrlFromControlUrl('http://relay.example.com/v1/relay')).toBeUndefined()
    expect(goObservedUrlFromControlUrl('http://127.0.0.1:18080/v1/relay/')).toBe('http://127.0.0.1:18080/v1/relay/observed')
    expect(goObservedUrlFromControlUrl('not a url')).toBeUndefined()
    expect(parseGoObservedPayload('{"observed":{"ip":"203.0.113.4","port":9000}}')).toEqual({ ip: '203.0.113.4', port: 9000 })
    expect(parseGoObservedPayload('{"observed":{"ip":"bad","port":9000}}')).toBeUndefined()
    expect(parseGoObservedPayload('{"observed":{"ip":"1.2.3.4","port":70000}}')).toBeUndefined()
    expect(parseGoObservedPayload(' '.repeat(20_000))).toBeUndefined()
    expect(await requestGoObserved('https://r.example.com/v1/relay/observed', 1000, async () => ({ statusCode: 403, body: '{}' }))).toBeUndefined()
    expect(await requestGoObserved('https://r.example.com/v1/relay/observed', 1000, async () => ({ statusCode: 200, body: '{"observed":{"ip":"203.0.113.4","port":9000}}' }))).toEqual({ ip: '203.0.113.4', port: 9000 })
    expect(await requestGoObserved('https://r.example.com/v1/relay/observed', 1000, async () => { throw new Error('down') })).toBeUndefined()
  })

  it('operator NAT controller never starts or maps when disabled or when the direct listener is not TLS', async () => {
    // Given a disabled controller and a plain-HTTP (non-TLS) listener
    const disabledFake = makeFakeManager()
    const disabled = new NatPortMappingController({ enabled: false, createManager: () => disabledFake.manager }, {
      isTls: () => true, getPort: () => 4430, issueProbeToken: () => 'tok', log: () => {},
    })
    // When both controllers start and refresh
    expect(disabled.start()).toBe(false)
    await disabled.refreshNow()
    // Then disabled controller maps nothing and publishes no candidates
    expect(disabledFake.mapCalls).toBe(0)
    expect(disabled.extraCandidates()).toEqual([])
    disabled.stop()

    const plainFake = makeFakeManager()
    const plain = new NatPortMappingController({ enabled: true, createManager: () => plainFake.manager, verifyExternal: async () => true }, {
      isTls: () => false, getPort: () => 4430, issueProbeToken: () => 'tok', log: () => {},
    })
    expect(plain.start()).toBe(false)
    await plain.refreshNow()
    // Then non-TLS controller likewise maps nothing and publishes no candidates
    expect(plainFake.mapCalls).toBe(0)
    expect(plain.extraCandidates()).toEqual([])
    plain.stop()
  })

  it('operator NAT controller publishes verified tier-1 wss candidates and withdraws them as soon as endpoint or TLS gate fails', async () => {
    // Given a TLS listener and a fake NAT manager with verified publishable endpoint 203.0.113.77:8443
    const fake = makeFakeManager()
    let tls = true
    let currentPort = 4520
    const probedPaths: string[] = []
    const controller = new NatPortMappingController({
      enabled: true,
      refreshIntervalMs: 0,
      createManager: () => fake.manager,
      probeHttpStatus: async (input) => { probedPaths.push(input.path); return 200 },
    }, {
      isTls: () => tls,
      getPort: () => currentPort,
      issueProbeToken: () => 'probe-token-1',
      log: () => {},
    })
    // When the controller starts and completes a verified refresh
    expect(controller.extraCandidates()).toEqual([])
    expect(controller.start()).toBe(true)
    await controller.refreshNow()
    expect(probedPaths).toContain(NAT_PROBE_PATH_PREFIX + 'probe-token-1')
    const candidates = controller.extraCandidates()
    expect(candidates).toHaveLength(1)
    expect(candidates[0]).toMatchObject({
      origin: 'wss://203.0.113.77:8443',
      tier: 1,
      candidateType: 'host',
      transport: 'tcp',
      carrier: 'websocket',
    })

    // When the manager loses its publishable endpoint, the candidate withdraws until re-verification completes
    fake.publishable = null
    expect(controller.extraCandidates()).toEqual([])
    await waitForCondition(() => fake.publishable !== null)
    await controller.refreshNow()
    // Then the refreshed mapping restores the verified candidate
    expect(controller.extraCandidates()).toHaveLength(1)

    // When TLS turns off or the listener port changes, the candidate is withheld again
    tls = false
    expect(controller.extraCandidates()).toEqual([])
    tls = true
    currentPort = 9999
    expect(controller.extraCandidates()).toEqual([])
    // When stopped, candidates clear and the manager is revoked and closed
    controller.stop()
    expect(controller.extraCandidates()).toEqual([])
    expect(fake.revokeAllCalls).toBe(1)
    expect(fake.closeCalls).toBe(1)
  })

  it('operator NAT controller does not publish candidates when HTTP reachability fails or Go-observed public IP conflicts', async () => {
    // Given a controller whose external HTTP probe returns 404
    const logs: string[] = []
    const rejectedFake = makeFakeManager()
    const rejected = new NatPortMappingController({
      enabled: true,
      refreshIntervalMs: 0,
      createManager: () => rejectedFake.manager,
      probeHttpStatus: async () => 404,
    }, {
      isTls: () => true, getPort: () => 4520, issueProbeToken: () => 'bad', log: m => logs.push(m),
    })
    // When start and refresh run, the failed verification logs and publishes nothing
    rejected.start()
    await rejected.refreshNow()
    await waitForCondition(() => logs.some(line => line.includes('nat port mapping did not yield')))
    expect(rejected.extraCandidates()).toEqual([])
    expect(logs.some(line => line.includes('nat port mapping did not yield'))).toBe(true)
    rejected.stop()

    // Given a controller whose Go-observed public IP differs from the mapped external address
    const conflictFake = makeFakeManager()
    const conflict = new NatPortMappingController({
      enabled: true,
      refreshIntervalMs: 0,
      observedUrl: 'https://relay.example.com/v1/relay/observed',
      createManager: () => conflictFake.manager,
      probeHttpStatus: async () => 200,
      queryObserved: async () => ({ ip: '198.51.100.200', port: 8443 }),
    }, {
      isTls: () => true, getPort: () => 4520, issueProbeToken: () => 'ok', log: () => {},
    })
    conflict.start()
    await conflict.refreshNow()
    // Then the conflicting observation suppresses the candidate
    expect(conflict.extraCandidates()).toEqual([])
    conflict.stop()

    const agreeFake = makeFakeManager()
    const agree = new NatPortMappingController({
      enabled: true,
      refreshIntervalMs: 0,
      observedUrl: 'https://relay.example.com/v1/relay/observed',
      createManager: () => agreeFake.manager,
      probeHttpStatus: async () => 200,
      queryObserved: async () => ({ ip: '203.0.113.77', port: 9999 }),
    }, {
      isTls: () => true, getPort: () => 4520, issueProbeToken: () => 'ok', log: () => {},
    })
    agree.start()
    await agree.refreshNow()
    // Then an agreeing observation IP allows publishing the mapped endpoint
    expect(agree.extraCandidates()).toHaveLength(1)
    agree.stop()
  })

  it('operator NAT controller revokes a mapping that finishes after stop and never publishes it', async () => {
    // Given a mapping whose verification is held on a manual gate
    let release!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    const fake = makeFakeManager({ mapDelay: gate })
    const controller = new NatPortMappingController({
      enabled: true, refreshIntervalMs: 0, createManager: () => fake.manager, verifyExternal: async () => true,
    }, {
      isTls: () => true, getPort: () => 4520, issueProbeToken: () => 't', log: () => {},
    })
    // When stop runs before the in-flight mapping resolves and then the gate opens
    const pending = controller.refreshNow()
    controller.stop()
    release()
    await pending
    // Then the late lease is revoked immediately and never published
    expect(fake.revokeCalls).toBe(1)
    expect(controller.activeLease).toBeUndefined()
    expect(controller.extraCandidates()).toEqual([])
  })
})
