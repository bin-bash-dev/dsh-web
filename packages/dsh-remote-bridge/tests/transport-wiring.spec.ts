import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, readdirSync, rmdirSync, statSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import net from 'node:net'
import type { Context } from '@deepseek-ai/cordis'
import { afterEach, describe, expect, it } from 'vitest'
import { DeviceRoster } from '../src/core/devices.ts'
import { verifyEs256 } from '../src/core/crypto.ts'
import { CAP_TRANSPORT_P2P, transportSigningBytes, type TransportBundle } from '../src/core/transport.ts'
import { apply, ROSTER_PATH, HOST_TRANSPORT_KEY_PATH, resolveBridgeConfig } from '../src/index.ts'
import { PAIR_TOKEN_PATH, WS_PATH } from '../src/core/protocol.ts'
import { loadOrCreateTransportSigner } from '../src/host/transport-identity.ts'
import { WsPeer } from './support/ws-client.ts'

interface MountedHost {
  readonly routes: string[]
  readonly upgrades: string[]
  readonly disposers: Array<() => void>
}

const cleanups: Array<() => void | Promise<void>> = []

function tempHome(): string {
  const home = mkdtempSync(join(tmpdir(), 'dsh-bridge-transport-wiring-'))
  cleanups.push(() => {
    for (const entry of readdirSync(home)) {
      const path = join(home, entry)
      if (statSync(path).isDirectory()) {
        for (const file of readdirSync(path)) unlinkSync(join(path, file))
        rmdirSync(path)
      } else {
        unlinkSync(path)
      }
    }
    rmdirSync(home)
  })
  return home
}

afterEach(async () => {
  for (const dispose of cleanups.splice(0).reverse()) await dispose()
})

function mountPlugin(config: Record<string, unknown>): MountedHost {
  const routes: string[] = []
  const upgrades: string[] = []
  const disposers: Array<() => void> = []
  const ctx = {
    typertGateway: { invoke: async () => ({}), stream: async () => ({ [Symbol.asyncIterator]: () => ({ next: async () => ({ done: true, value: undefined }) }) }) },
    webServer: {
      register: (route: { path: string }) => { routes.push(route.path); return () => {} },
      registerUpgrade: (route: { path: string }) => { upgrades.push(route.path); return () => {} },
    },
    tools: { register: () => () => undefined },
    effect: (callback: () => () => void) => { disposers.push(callback()); return () => undefined },
    on: () => () => undefined,
  } as unknown as Context
  apply(ctx, config)
  return { routes, upgrades, disposers }
}

function freeTcpPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (address === null || typeof address === 'string') { server.close(); reject(new Error('no port')); return }
      const port = address.port
      server.close(() => resolve(port))
    })
  })
}

function connectFailure(port: number): Promise<string> {
  return new Promise(resolve => {
    const socket = net.createConnection({ host: '127.0.0.1', port })
    socket.once('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'))
    socket.once('connect', () => { socket.destroy(); resolve('connected') })
  })
}

async function connectCodeEventually(port: number, wantConnected: boolean): Promise<string> {
  const deadline = performance.now() + 5_000
  let lastCode = ''
  while (performance.now() < deadline) {
    lastCode = await connectFailure(port)
    if ((lastCode === 'connected') === wantConnected) return lastCode
    await new Promise<void>(resolve => { setImmediate(resolve) })
  }
  return lastCode
}

async function enrollInHome(home: string): Promise<string> {
  const roster = new DeviceRoster({ file: join(home, ROSTER_PATH) })
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const result = await roster.enroll(publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'))
  if (result === undefined) throw new Error('enrollment failed')
  return result.deviceToken
}

describe('host transport plugin wiring and config', () => {
  it('operator keeps transportDirect off by default and resolves direct and rendezvous config fields explicitly', () => {
    // Given empty, env-enabled, and explicit config inputs
    // When bridge config is resolved
    const defaults = resolveBridgeConfig({}, {})
    const fromEnv = resolveBridgeConfig({}, { DSH_REMOTE_BRIDGE_TRANSPORT_DIRECT: '1', DSH_REMOTE_BRIDGE_RENDEZVOUS_URL: 'https://relay.chatwithai.icu' })
    const custom = resolveBridgeConfig({
      transportDirect: true, transportBindHost: '127.0.0.1', transportPort: 54_321,
      transportPublicOrigins: ['wss://203.0.113.80:443', '  '], transportTlsKeyPath: '/tmp/key.pem',
      transportTlsCertPath: '/tmp/cert.pem', rendezvous: false, rendezvousUrl: 'https://relay.example.org',
      leaseControlUrl: 'https://lease.example.org/v1/relay',
      transportMdns: true, transportNat: true, transportUdpDiagnostics: true,
      transportStunServers: [' stun.example.org:3478 ', ''],
    }, {})
    // Then defaults preserve legacy-only behavior and explicit fields are validated
    expect(defaults.transportDirect).toBe(false)
    expect(defaults.transportPort).toBe(0)
    expect(defaults.transportBindHost).toBe('0.0.0.0')
    expect(defaults.rendezvous).toBe(true)
    expect(defaults.rendezvousUrl).toBeUndefined()
    expect(fromEnv.transportDirect).toBe(true)
    expect(fromEnv.rendezvousUrl).toBe('https://relay.chatwithai.icu')
    expect(custom).toMatchObject({
      transportDirect: true, transportBindHost: '127.0.0.1', transportPort: 54_321,
      transportPublicOrigins: ['wss://203.0.113.80:443'], rendezvous: false, rendezvousUrl: 'https://relay.example.org',
      leaseControlUrl: 'https://lease.example.org/v1/relay',
    })
    expect(defaults.leaseControlUrl).toBeUndefined()
    expect(defaults.transportMdns).toBe(false)
    expect(defaults.transportNat).toBe(false)
    expect(defaults.transportUdpDiagnostics).toBe(false)
    expect(custom.transportMdns).toBe(true)
    expect(custom.transportNat).toBe(true)
    expect(custom.transportStunServers).toEqual(['stun.example.org:3478'])
    expect(resolveBridgeConfig({}, { DSH_REMOTE_BRIDGE_LEASE_CONTROL_URL: 'https://env.example.org/v1/relay' }).leaseControlUrl)
      .toBe('https://env.example.org/v1/relay')
    expect(resolveBridgeConfig({ transportPort: 70_000 }, {}).transportPort).toBe(0)
  })

  it('operator mounts a real direct listener without touching webServer routes and reuses hostIdentity across remounts', async () => {
    // Given an isolated DSH_HOME with a paired device and two allocated free ports
    const home = tempHome()
    const previousHome = process.env.DSH_HOME
    process.env.DSH_HOME = home
    cleanups.push(() => {
      if (previousHome === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = previousHome
    })
    const token = await enrollInHome(home)
    const firstPort = await freeTcpPort()
    const first = mountPlugin({ transportDirect: true, transportBindHost: '127.0.0.1', transportPort: firstPort, rendezvous: false })
    cleanups.push(async () => { for (const dispose of [...first.disposers].reverse()) dispose() })
    // When the first mount finishes listening and serves a paired hello over its own port
    expect(await connectCodeEventually(firstPort, true)).toBe('connected')
    const peer = await WsPeer.open(firstPort, '/ios/v1', { authorization: `Bearer ${token}` })
    cleanups.push(() => peer.destroy())
    peer.sendRequest(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] })
    const hello1 = await peer.nextMessage()
    peer.destroy()
    const bundle1 = (hello1.r as Record<string, unknown>).transport as TransportBundle
    const keyFile = join(home, HOST_TRANSPORT_KEY_PATH)
    const persistedSigner = loadOrCreateTransportSigner(keyFile)
    // Then only the two frozen main routes exist and direct hello carries the persistent host identity
    expect(first.routes).toEqual([PAIR_TOKEN_PATH])
    expect(first.upgrades).toEqual([WS_PATH])
    expect(hello1.ok).toBe(true)
    expect((hello1.r as Record<string, unknown>).auth).toBe('paired')
    expect(bundle1.hostIdentity).toBe(persistedSigner.hostIdentity)
    expect(verifyEs256(bundle1.hostPublicKey, bundle1.sig, transportSigningBytes(bundle1))).toBe(true)
    expect(bundle1.candidates).toEqual([])
    expect(bundle1.candidates.every(item => item.transport === 'tcp' && item.carrier === 'websocket' && !item.origin.includes('0.0.0.0'))).toBe(true)
    // When the mount is disposed and a fresh mount starts with the same DSH_HOME
    for (const dispose of first.disposers.reverse()) dispose()
    first.disposers.length = 0
    const closedCode = await connectCodeEventually(firstPort, false)
    const secondPort = await freeTcpPort()
    const second = mountPlugin({ transportDirect: true, transportBindHost: '127.0.0.1', transportPort: secondPort, rendezvous: false })
    cleanups.push(async () => { for (const dispose of [...second.disposers].reverse()) dispose() })
    expect(await connectCodeEventually(secondPort, true)).toBe('connected')
    const peer2 = await WsPeer.open(secondPort, '/ios/v1', { authorization: `Bearer ${token}` })
    cleanups.push(() => peer2.destroy())
    peer2.sendRequest(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] })
    const hello2 = await peer2.nextMessage()
    peer2.destroy()
    const bundle2 = (hello2.r as Record<string, unknown>).transport as TransportBundle
    // Then the old listener closed and the new bootId kept the same persisted hostIdentity
    expect(closedCode).toBe('ECONNREFUSED')
    expect(bundle2.hostIdentity).toBe(bundle1.hostIdentity)
    expect(bundle2.bootId).not.toBe(bundle1.bootId)
  })

  it('operator plugin config leaseControlUrl routes lease claim and release separately from rendezvous base', async () => {
    // Given an isolated DSH_HOME and a stubbed global fetch recording lease and rendezvous requests
    const home = tempHome()
    const previousHome = process.env.DSH_HOME
    process.env.DSH_HOME = home
    const previousFetch = globalThis.fetch
    const calls: string[] = []
    globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      calls.push(`${init?.method ?? 'GET'} ${url}`)
      if (url.endsWith('/lease-api/claim')) {
        return new Response(JSON.stringify({
          mode: 'bridge',
          hostname: 'lease.relay.test',
          bridge: { endpoint: 'wss://lease.relay.test/c', instance: 'lease', credential: 'lease-secret' },
        }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      return new Response(JSON.stringify({
        ok: true,
        readToken: 'r'.repeat(43),
        readTokenExpiresAt: Date.now() + 86_400_000,
      }), { status: 200, headers: { 'content-type': 'application/json' } })
    }) as typeof fetch
    cleanups.push(() => { globalThis.fetch = previousFetch })
    cleanups.push(() => {
      if (previousHome === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = previousHome
    })
    // When the plugin mounts with a dedicated leaseControlUrl and finishes claim, rendezvous, and release
    const mounted = mountPlugin({
      relay: false,
      transportDirect: true,
      transportBindHost: '127.0.0.1',
      transportPort: 0,
      rendezvous: true,
      rendezvousUrl: 'http://127.0.0.1:18789',
      leaseControlUrl: 'http://127.0.0.1:18790/lease-api',
    })
    let disposed = false
    const disposeAll = (): void => {
      if (disposed) return
      disposed = true
      for (const dispose of [...mounted.disposers].reverse()) dispose()
    }
    cleanups.push(disposeAll)
    for (let turn = 0; turn < 500 && !calls.some(line => line.startsWith('PUT http://127.0.0.1:18789/rendezvous/')); turn += 1) {
      await new Promise<void>(resolve => { setImmediate(resolve) })
    }
    disposeAll()
    for (let turn = 0; turn < 50 && !calls.includes('POST http://127.0.0.1:18790/lease-api/release'); turn += 1) {
      await new Promise<void>(resolve => { setImmediate(resolve) })
    }
    // Then lease claim and release target leaseControlUrl while bundle rendezvous uses the rendezvous base
    expect(calls).toContain('PUT http://127.0.0.1:18790/lease-api/claim')
    expect(calls.some(line => line.startsWith('PUT http://127.0.0.1:18789/rendezvous/v1/bundles/'))).toBe(true)
    expect(calls).toContain('POST http://127.0.0.1:18790/lease-api/release')
  })
})
