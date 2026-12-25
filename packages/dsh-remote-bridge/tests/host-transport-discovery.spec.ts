import { generateKeyPairSync } from 'node:crypto'
import https from 'node:https'
import { mkdtempSync, readdirSync, unlinkSync, rmdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { NetworkInterfaceInfo } from 'node:os'
import net from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { DeviceRoster } from '../src/core/devices.ts'
import { CAP_TRANSPORT_P2P } from '../src/core/transport.ts'
import { HostTransportGateway } from '../src/host/host-transport.ts'
import { NAT_PROBE_PATH_PREFIX } from '../src/host/nat-connectivity.ts'
import { MDNS_SERVICE_FQDN, decodeDnsName, type MdnsRemoteInfo, type MdnsSocket } from '../src/host/mdns.ts'
import type { MappingLease, MappingRequest, NatMappingManager } from '../src/host/nat-mapping.ts'
import type { UdpPunchCoordinator } from '../src/host/stun.ts'
import { makeBareHub } from './support/harness.ts'
import { selfSignedP256Cert } from './support/self-signed-cert.ts'

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => { for (const fn of cleanups.splice(0).reverse()) await fn() })

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-bridge-discovery-'))
  cleanups.push(() => {
    for (const entry of readdirSync(dir)) unlinkSync(join(dir, entry))
    rmdirSync(dir)
  })
  return dir
}

function fakeInterfaces(): NodeJS.Dict<NetworkInterfaceInfo[]> {
  return {
    eth0: [{ address: '192.168.44.7', netmask: '255.255.255.0', family: 'IPv4', mac: '00:11:22:33:44:55', internal: false, cidr: '192.168.44.7/24' }],
  }
}

class FakeMdnsSocket implements MdnsSocket {
  readonly sent: Array<{ msg: Buffer; port: number; address: string }> = []
  closed = false
  boundPort = 0
  private readonly messageListeners: Array<(msg: Buffer, rinfo: MdnsRemoteInfo) => void> = []
  on(event: 'message' | 'error', listener: ((msg: Buffer, rinfo: MdnsRemoteInfo) => void) | ((e: Error) => void)): void {
    if (event === 'message') this.messageListeners.push(listener as (msg: Buffer, rinfo: MdnsRemoteInfo) => void)
  }
  removeListener(event: 'message' | 'error'): void { if (event === 'message') this.messageListeners.length = 0 }
  bind(port: number, _address: string, callback?: () => void): void { this.boundPort = port; queueMicrotask(() => { if (!this.closed) callback?.() }) }
  addMembership(): void {}
  dropMembership(): void {}
  send(msg: Uint8Array, port: number, address: string, callback?: (error: Error | null) => void): void {
    this.sent.push({ msg: Buffer.from(msg), port, address }); callback?.(null)
  }
  close(callback?: () => void): void { this.closed = true; callback?.() }
}

function httpsGet(port: number, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = https.get({ host: '127.0.0.1', port, path, rejectUnauthorized: false, agent: false }, (res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', reject)
  })
}

async function waitFor(check: () => boolean, timeoutMs = 3_000): Promise<void> {
  const start = Date.now()
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error('waitFor timed out')
    await new Promise(resolve => setTimeout(resolve, 20))
  }
}

function makeGateway(overrides: Partial<ConstructorParameters<typeof HostTransportGateway>[0]> & { dir: string }) {
  const dir = overrides.dir
  const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
  const bare = makeBareHub({ roster })
  cleanups.push(() => { bare.hub.dispose() })
  const gateway = new HostTransportGateway({
    hub: bare.hub,
    roster,
    log: () => {},
    keyFile: join(dir, 'host-key.json'),
    bindHost: '0.0.0.0',
    port: 0,
    interfaces: fakeInterfaces,
    ...overrides,
  })
  cleanups.push(() => { gateway.stop() })
  return gateway
}

describe('HostTransportGateway discovery and NAT integration', () => {
  it('starts Bonjour after binding the real TCP port and stops it with TTL 0 goodbye', async () => {
    const socket = new FakeMdnsSocket()
    const dir = tempDir()
    const gateway = makeGateway({
      dir,
      mdns: true,
      mdnsOptions: { createSocket: () => socket, interfaces: fakeInterfaces, announceIntervalMs: 0 },
    })
    const started = await gateway.start()
    expect(started.port).toBeGreaterThan(0)
    await new Promise(resolve => setTimeout(resolve, 10))
    expect(socket.closed).toBe(false)
    expect(socket.boundPort).toBe(5353)
    expect(socket.sent.length).toBeGreaterThan(0)
    const announcement = socket.sent[0]!.msg
    let foundSrv = false
    let offset = 12
    const anCount = announcement.readUInt16BE(6)
    for (let i = 0; i < anCount; i += 1) {
      const decoded = decodeDnsName(announcement, offset)
      if (decoded === undefined) throw new Error('bad rr')
      const type = announcement.readUInt16BE(decoded.nextOffset)
      const rdLength = announcement.readUInt16BE(decoded.nextOffset + 8)
      if (type === 33) {
        foundSrv = true
        const srvPort = announcement.readUInt16BE(decoded.nextOffset + 14)
        expect(srvPort).toBe(started.port)
      }
      offset = decoded.nextOffset + 10 + rdLength
    }
    expect(foundSrv).toBe(true)
    expect(MDNS_SERVICE_FQDN).toBe('_whale-remote._tcp.local')
    socket.sent.length = 0
    gateway.stop()
    expect(socket.closed).toBe(true)
    expect(socket.sent.some(p => p.address === '224.0.0.251')).toBe(true)
    expect(gateway.available()).toBe(false)
    expect(gateway.bundle()).toBeUndefined()
  })

  it('does not start discovery controllers when the direct TCP port fails to bind', async () => {
    const blocker = net.createServer()
    await new Promise<void>(resolve => blocker.listen(0, '127.0.0.1', () => resolve()))
    cleanups.push(() => new Promise<void>(resolve => blocker.close(() => resolve())))
    const address = blocker.address()
    if (address === null || typeof address === 'string') throw new Error('blocker not listening')
    let mdnsCreated = 0
    const socket = new FakeMdnsSocket()
    const gateway = makeGateway({
      dir: tempDir(),
      bindHost: '127.0.0.1',
      port: address.port,
      mdns: true,
      mdnsOptions: { createSocket: () => { mdnsCreated += 1; return socket }, interfaces: fakeInterfaces, announceIntervalMs: 0 },
    })
    await expect(gateway.start()).rejects.toThrow()
    expect(mdnsCreated).toBe(0)
    expect(gateway.available()).toBe(false)
    gateway.stop()
  })

  it('publishes verified NAT wss candidates into bundle and gates the 30s single-use HTTP probe token', async () => {
    const dir = tempDir()
    const tls = selfSignedP256Cert()
    let fakeNow = Date.now()
    let publishable: { host: string; port: number } | null = null
    let autoFetch = true
    const probePaths: string[] = []
    const leaseBase = { protocol: 'upnp' as const, externalPort: 39443, externalAddress: '203.0.113.77', provider: 'fake-upnp' }
    const managerImpl = {
      async mapAndVerify(request: MappingRequest, verifier?: (lease: MappingLease) => Promise<boolean>): Promise<MappingLease> {
        const lease: MappingLease = { ...leaseBase, internalPort: request.internalPort ?? 0, expiresAt: fakeNow + 120_000 }
        const ok = verifier === undefined ? false : await verifier(lease)
        if (!ok || !autoFetch) { publishable = null; throw new Error('VERIFICATION_FAILED') }
        publishable = { host: lease.externalAddress, port: lease.externalPort }
        return lease
      },
      publishableEndpoint: () => publishable,
      async revoke(): Promise<void> { publishable = null },
      async revokeAll(): Promise<void> { publishable = null },
      close(): void {},
    }
    const gateway = makeGateway({
      dir,
      tls,
      now: () => fakeNow,
      nat: {
        enabled: true,
        refreshIntervalMs: 50,
        createManager: () => managerImpl as unknown as NatMappingManager,
        probeHttpStatus: async (input) => {
          probePaths.push(input.path)
          if (!autoFetch) return 404
          return (await httpsGet(gateway.port ?? 0, input.path)).status
        },
      },
    })
    await gateway.start()
    await waitFor(() => gateway.bundle()?.candidates.some(c => c.origin === 'wss://203.0.113.77:39443') === true)
    const withNat = gateway.bundle()!
    expect(withNat.capabilities).toEqual([CAP_TRANSPORT_P2P])
    expect(withNat.candidates.some(c => c.origin === 'wss://203.0.113.77:39443' && c.tier === 1)).toBe(true)
    const generationWithNat = withNat.generation
    expect(gateway.bundle()!.generation).toBe(generationWithNat)
    expect(probePaths[0]?.startsWith(NAT_PROBE_PATH_PREFIX)).toBe(true)

    // Token was consumed by the reachability verifier: a second request gets 404, and unrelated HTTP stays 404.
    expect((await httpsGet(gateway.port!, probePaths[0]!)).status).toBe(404)
    expect((await httpsGet(gateway.port!, NAT_PROBE_PATH_PREFIX + 'nonexistent-token')).status).toBe(404)
    expect((await httpsGet(gateway.port!, '/remote-bridge/pair/token')).status).toBe(404)

    // A fresh, unused probe token returns 200 exactly once and 404 on replay.
    autoFetch = false
    publishable = null
    const countBeforeUnused = probePaths.length
    await waitFor(() => probePaths.length > countBeforeUnused)
    const unusedPath = probePaths.at(-1)!
    const firstUse = await httpsGet(gateway.port!, unusedPath)
    expect(firstUse.status).toBe(200)
    expect(firstUse.body).toContain('true')
    expect((await httpsGet(gateway.port!, unusedPath)).status).toBe(404)

    // A fresh, unused probe token expires after 30s and returns 404 on first use.
    publishable = null
    const countBeforeExpiry = probePaths.length
    await waitFor(() => probePaths.length > countBeforeExpiry)
    const expiringPath = probePaths.at(-1)!
    fakeNow += 31_000
    expect((await httpsGet(gateway.port!, expiringPath)).status).toBe(404)

    // Withdrawn or expired endpoints are removed from the next signed bundle.
    publishable = null
    await waitFor(() => gateway.bundle()?.candidates.some(c => c.origin === 'wss://203.0.113.77:39443') === false)
    expect(gateway.bundle()!.generation).toBeGreaterThan(generationWithNat)
    gateway.stop()
  })

  it('never publishes NAT candidates on plaintext ws and never announces unverified UDP punch capabilities', async () => {
    let closeCalls = 0
    const udpCoordinator = {
      async discoverMapping() { throw new Error('STUN blocked') },
      verifiedTargets: () => [],
      async close() { closeCalls += 1 },
    } as unknown as UdpPunchCoordinator
    let mapCalls = 0
    const idleNatManager = {
      async mapAndVerify() { mapCalls += 1; throw new Error('should not map on plaintext ws') },
      publishableEndpoint: () => ({ host: '203.0.113.88', port: 443 }),
      async revoke(): Promise<void> {},
      async revokeAll(): Promise<void> {},
      close(): void {},
    } as unknown as NatMappingManager
    const gateway = makeGateway({
      dir: tempDir(),
      nat: { enabled: true, createManager: () => idleNatManager },
      udpDiagnostics: {
        enabled: true,
        stunServers: [{ address: '192.0.2.1', port: 3478 }],
        probeIntervalMs: 0,
        createCoordinator: () => udpCoordinator,
      },
    })
    await gateway.start()
    await waitFor(() => gateway.udpDiagnosticsSnapshot()?.lastError !== undefined)
    const bundle = gateway.bundle()!
    expect(bundle.capabilities).toEqual([CAP_TRANSPORT_P2P])
    expect(bundle.candidates.every(c => c.transport === 'tcp' && c.origin.startsWith('ws://'))).toBe(true)
    expect(mapCalls).toBe(0)
    expect(gateway.udpDiagnosticsSnapshot()?.capabilities).toEqual([])
    gateway.stop()
    await waitFor(() => closeCalls === 1)
    expect(gateway.udpDiagnosticsSnapshot()).toBeUndefined()
  })
})
