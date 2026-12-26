import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, readdirSync, unlinkSync, rmdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { NetworkInterfaceInfo } from 'node:os'
import { afterEach, describe, expect, it } from 'vitest'
import { DeviceRoster } from '../src/core/devices.ts'
import { verifyEs256 } from '../src/core/crypto.ts'
import { CAP_TRANSPORT_P2P, hostCandidateForOrigin, transportSigningBytes, type HostTransportFace, type TransportBundle } from '../src/core/transport.ts'
import { HostTransportGateway, hostCandidatesForBind } from '../src/host/host-transport.ts'
import { loadOrCreateTransportSigner, signTransportBundle } from '../src/host/transport-identity.ts'
import { answerOf, makeBareHub, makeConnection, requestFrame, type BareHubHarness } from './support/harness.ts'
import { WsPeer, plainGet } from './support/ws-client.ts'
import { selfSignedP256Cert } from './support/self-signed-cert.ts'

function fakeInterfaces(): NodeJS.Dict<NetworkInterfaceInfo[]> {
  return {
    eth0: [{ address: '192.168.44.7', netmask: '255.255.255.0', family: 'IPv4', mac: '00:11:22:33:44:55', internal: false, cidr: '192.168.44.7/24' }],
    lo: [{ address: '127.0.0.1', netmask: '255.0.0.0', family: 'IPv4', mac: '00:00:00:00:00:00', internal: true, cidr: '127.0.0.1/8' }],
    tailscale0: [{ address: '100.64.9.2', netmask: '255.255.255.0', family: 'IPv4', mac: '00:11:22:33:44:66', internal: false, cidr: '100.64.9.2/24' }],
  }
}

const cleanups: Array<() => void | Promise<void>> = []

function trackPeer(peer: WsPeer): WsPeer {
  cleanups.push(() => peer.destroy())
  return peer
}

function trackGateway(gateway: HostTransportGateway): HostTransportGateway {
  cleanups.push(() => gateway.stop())
  return gateway
}

function trackHub(hub: BareHubHarness): BareHubHarness {
  cleanups.push(() => hub.hub.dispose())
  return hub
}

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-bridge-host-transport-'))
  cleanups.push(() => {
    for (const entry of readdirSync(dir)) unlinkSync(join(dir, entry))
    rmdirSync(dir)
  })
  return dir
}

afterEach(async () => {
  for (const dispose of cleanups.splice(0).reverse()) await dispose()
})


async function startGateway(input: {
  readonly dir: string
  readonly roster: DeviceRoster
  readonly tls?: { readonly key: string; readonly cert: string }
  readonly publicOrigins?: readonly string[]
  readonly bindHost?: string
  readonly interfaces?: () => NodeJS.Dict<NetworkInterfaceInfo[]>
  readonly now?: () => number
}) {
  const live: { gateway?: HostTransportGateway } = {}
  const face: HostTransportFace = {
    available: () => live.gateway?.available() === true,
    bundle: (forceFresh?: boolean) => live.gateway?.bundle(forceFresh),
  }
  const bare = trackHub(makeBareHub({ roster: input.roster, hostTransport: face }))
  const gateway = trackGateway(new HostTransportGateway({
    hub: bare.hub,
    roster: input.roster,
    log: () => {},
    keyFile: join(input.dir, 'host-key.json'),
    bindHost: input.bindHost ?? '0.0.0.0',
    port: 0,
    interfaces: input.interfaces ?? fakeInterfaces,
    ...(input.now === undefined ? {} : { now: input.now }),
    ...(input.tls === undefined ? {} : { tls: input.tls }),
    ...(input.publicOrigins === undefined ? {} : { publicOrigins: input.publicOrigins }),
  }))
  live.gateway = gateway
  await gateway.start()
  return gateway
}

async function enrolledToken(roster: DeviceRoster): Promise<string> {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const spki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64url')
  const result = await roster.enroll(spki)
  if (result === undefined) throw new Error('enrollment failed')
  return result.deviceToken
}

describe('host transport direct WebSocket gateway', () => {
  it('operator returns transport snapshot in hello only when paired and gateway available, and omits it for legacy default', async () => {
    // Given a signed bundle from a test signer and three gateway faces
    const signer = loadOrCreateTransportSigner(join(tempDir(), 'host-key.json'))
    const originCandidate = hostCandidateForOrigin('ws://192.168.1.9:4400')
    if (originCandidate === undefined) throw new Error('candidate fixture')
    const bundle: TransportBundle = signTransportBundle(signer, {
      version: 1,
      hostIdentity: signer.hostIdentity,
      hostPublicKey: signer.hostPublicKey,
      bootId: Buffer.alloc(16, 1).toString('base64url'),
      generation: 1,
      issuedAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      capabilities: [CAP_TRANSPORT_P2P],
      candidates: [originCandidate],
      nonce: Buffer.alloc(16, 2).toString('base64url'),
    })
    const available: HostTransportFace = { available: () => true, bundle: () => bundle }
    const offline: HostTransportFace = { available: () => false, bundle: () => undefined }
    // When paired, unpaired, offline, and default connections send hello
    const paired = makeConnection({ paired: true, hostTransport: available })
    await paired.connection.handleText(requestFrame(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] }))
    const unpaired = makeConnection({ paired: false, hostTransport: available })
    await unpaired.connection.handleText(requestFrame(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] }))
    const unavailable = makeConnection({ paired: true, hostTransport: offline })
    await unavailable.connection.handleText(requestFrame(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] }))
    const legacy = makeConnection({ paired: true })
    await legacy.connection.handleText(requestFrame(1, 'hello', { proto: 1, minor: 0 }))
    // Then snapshot delivery and capability advertisement follow availability and pairing
    const pairedReply = answerOf(paired, 1).r as Record<string, unknown>
    expect(pairedReply.auth).toBe('paired')
    expect(pairedReply.capabilities).toContain(CAP_TRANSPORT_P2P)
    expect(pairedReply.transport).toEqual(bundle)
    expect(verifyEs256(bundle.hostPublicKey, bundle.sig, transportSigningBytes(bundle))).toBe(true)
    const unpairedReply = answerOf(unpaired, 1).r as Record<string, unknown>
    expect(unpairedReply.auth).toBe('unpaired')
    expect(unpairedReply.capabilities).toContain(CAP_TRANSPORT_P2P)
    expect(unpairedReply.transport).toBeUndefined()
    const offlineReply = answerOf(unavailable, 1).r as Record<string, unknown>
    expect(offlineReply.capabilities).not.toContain(CAP_TRANSPORT_P2P)
    expect(offlineReply.transport).toBeUndefined()
    const legacyReply = answerOf(legacy, 1).r as Record<string, unknown>
    expect(Object.keys(legacyReply).sort()).toEqual(['auth', 'capabilities', 'minor', 'proto', 'resume', 'server'])
  })

  it('user authenticates with Bearer on real direct TCP /ios/v1 and receives verifiable LAN snapshot on actual port', async () => {
    // Given a direct gateway with a paired device roster and a private LAN interface
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const token = await enrolledToken(roster)
    const gateway = await startGateway({ dir, roster })
    // When a client connects over real TCP to the bound ephemeral port and sends hello
    const port = gateway.port
    expect(port).toBeGreaterThan(0)
    const peer = trackPeer(await WsPeer.open(port as number, '/ios/v1', { authorization: `Bearer ${token}` }))
    expect(peer.status).toBe(101)
    peer.sendRequest(1, 'hello', { proto: 1, minor: 0, client: 'test', cap: [CAP_TRANSPORT_P2P] })
    const first = await peer.nextMessage()
    peer.sendRequest(2, 'hello', { proto: 1, minor: 0, client: 'test', cap: [CAP_TRANSPORT_P2P] })
    const second = await peer.nextMessage()
    // Then hello is paired, advertises the capability, and serves a stable self-consistent signed bundle
    const r = first.r as Record<string, unknown>
    const transport = r.transport as TransportBundle
    expect(first.ok).toBe(true)
    expect(r.auth).toBe('paired')
    expect(r.capabilities).toContain(CAP_TRANSPORT_P2P)
    expect(transport.hostIdentity).toBe(gateway.hostIdentity)
    expect(transport.bootId).toBe(gateway.bootId)
    expect(transport.generation).toBe(1)
    expect(verifyEs256(transport.hostPublicKey, transport.sig, transportSigningBytes(transport))).toBe(true)
    expect(transport.candidates.map(item => item.origin)).toEqual([`ws://192.168.44.7:${String(port)}`])
    expect(transport.candidates.every(item => item.tier === 0 && item.tcpMode === 'passive' && item.transport === 'tcp')).toBe(true)
    expect((second.r as Record<string, unknown>).transport).toEqual(transport)
  })

  it('guest on direct listener without a valid token gets unpaired hello and no business dispatch or snapshot', async () => {
    // Given a running direct gateway
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const gateway = await startGateway({ dir, roster })
    // When an unauthenticated client upgrades with a bad Bearer token and tries a business method
    const peer = trackPeer(await WsPeer.open(gateway.port as number, '/ios/v1', { authorization: 'Bearer wrong-token' }))
    peer.sendRequest(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] })
    const hello = await peer.nextMessage()
    peer.sendRequest(2, 'session.list', {})
    const business = await peer.nextMessage()
    // Then hello returns unpaired without transport metadata and session.list is refused unpaired
    expect(peer.status).toBe(101)
    expect(hello.ok).toBe(true)
    const r = hello.r as Record<string, unknown>
    expect(r.auth).toBe('unpaired')
    expect(r.transport).toBeUndefined()
    expect(r.capabilities).toContain(CAP_TRANSPORT_P2P)
    expect(business.ok).toBe(false)
    expect(business.e?.code).toBe('unpaired')
  })

  it('operator refuses non-/ios/v1 upgrades and plain HTTP including the loopback pair token route on direct port', async () => {
    // Given a running direct gateway
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const gateway = await startGateway({ dir, roster })
    const port = gateway.port as number
    // When probing wrong paths and the loopback-only pair token route on the direct port
    const wrongUpgrade = trackPeer(await WsPeer.open(port, '/not-ios-v1'))
    const pairToken = await plainGet(port, '/remote-bridge/pair/token')
    const root = await plainGet(port, '/')
    // Then none of them reach WebSocket service or mint a pairing token
    expect(wrongUpgrade.status).toBe(404)
    expect(pairToken.status).toBe(404)
    expect(pairToken.body).toBe('{"error":"not-found"}')
    expect(root.status).toBe(404)
  })

  it('user connects with strict TLS verification to WSS listener and sees wss LAN and tier 1 public candidates only', async () => {
    // Given a TLS-enabled direct gateway and a trusted test CA certificate
    const dir = tempDir()
    const pair = selfSignedP256Cert()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const token = await enrolledToken(roster)
    const gateway = await startGateway({ dir, roster, tls: pair, publicOrigins: ['wss://203.0.113.50:443'] })
    // When a client verifies the certificate chain and SAN over real WSS and completes hello
    const port = gateway.port as number
    const peer = trackPeer(await WsPeer.open(port, '/ios/v1', { authorization: `Bearer ${token}` }, pair.cert))
    peer.sendRequest(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] })
    const hello = await peer.nextMessage()
    // Then candidates are wss LAN tier 0 plus public wss tier 1 with valid signature
    expect(peer.status).toBe(101)
    const transport = (hello.r as Record<string, unknown>).transport as TransportBundle
    expect(verifyEs256(transport.hostPublicKey, transport.sig, transportSigningBytes(transport))).toBe(true)
    expect(transport.candidates.map(item => [item.origin, item.tier])).toEqual([
      ['wss://192.168.44.7:' + String(port), 0],
      ['wss://203.0.113.50:443', 1],
    ])
  })

  it('operator stops direct listener, closes sockets, and on restart keeps hostIdentity but mints a new bootId', async () => {
    // Given a started direct gateway with an open paired socket
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const token = await enrolledToken(roster)
    const gateway = await startGateway({ dir, roster })
    const identityBefore = gateway.hostIdentity
    const bootBefore = gateway.bootId
    const peer = trackPeer(await WsPeer.open(gateway.port as number, '/ios/v1', { authorization: `Bearer ${token}` }))
    peer.sendRequest(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] })
    await peer.nextMessage()
    // When the gateway stops and then restarts on a fresh listener
    const closedPromise = peer.closed()
    gateway.stop()
    await closedPromise
    const availableAfterStop = gateway.available()
    await gateway.start()
    // Then capability availability dropped and restart produced new bootId with same persistent identity
    expect(availableAfterStop).toBe(false)
    expect(gateway.available()).toBe(true)
    expect(gateway.hostIdentity).toBe(identityBefore)
    expect(gateway.bootId).not.toBe(bootBefore)
    expect(gateway.generation).toBe(1)
  })

  it('operator coalesces concurrent start calls into one listener and starts again after stop', async () => {
    // Given a fresh direct gateway that has not been started
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const bare = trackHub(makeBareHub({ roster }))
    const gateway = trackGateway(new HostTransportGateway({
      hub: bare.hub,
      roster,
      log: () => {},
      keyFile: join(dir, 'host-key.json'),
      bindHost: '127.0.0.1',
      port: 0,
      interfaces: fakeInterfaces,
    }))
    // When two callers start concurrently and then the listener is stopped and started again
    const [first, second] = await Promise.all([gateway.start(), gateway.start()])
    gateway.stop()
    const restarted = await gateway.start()
    // Then concurrent callers share one bound port and a later start binds a fresh live listener
    expect(first).toEqual(second)
    expect(first.port).toBeGreaterThan(0)
    expect(restarted.port).toBeGreaterThan(0)
    expect(gateway.available()).toBe(true)
    expect(gateway.bootId?.length).toBe(22)
  })

  it('operator keeps generation across same-directory renewals and forceFresh re-signs without bumping generation', async () => {
    // Given a started gateway whose clock and candidate interfaces can be controlled
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    let nowMs = 1_800_000_000_000
    let ifaces = fakeInterfaces()
    const gateway = await startGateway({
      dir,
      roster,
      now: () => nowMs,
      interfaces: () => ifaces,
    })
    const initial = gateway.bundle()
    if (initial === undefined) throw new Error('expected initial bundle')
    // When time advances past the refresh window without any directory change
    nowMs += 30_000
    const renewed = gateway.bundle()
    const forced = gateway.bundle(true)
    const cachedAgain = gateway.bundle()
    // Then expiresAt/nonce/sig are renewed while hostIdentity, bootId, generation, capabilities and candidates stay fixed
    for (const next of [renewed, forced]) {
      if (next === undefined) throw new Error('expected renewed bundle')
      expect(next.generation).toBe(initial.generation)
      expect(next.bootId).toBe(initial.bootId)
      expect(next.hostIdentity).toBe(initial.hostIdentity)
      expect(next.capabilities).toEqual(initial.capabilities)
      expect(next.candidates).toEqual(initial.candidates)
      expect(next.expiresAt).toBeGreaterThan(initial.expiresAt)
      expect(next.nonce).not.toBe(initial.nonce)
      expect(verifyEs256(next.hostPublicKey, next.sig, transportSigningBytes(next))).toBe(true)
    }
    expect(renewed?.nonce).not.toBe(forced?.nonce)
    expect(cachedAgain).toBe(forced)
    // When the candidate directory actually changes inside the refresh window
    ifaces = {
      ...ifaces,
      eth1: [{ address: '192.168.44.8', netmask: '255.255.255.0', family: 'IPv4', mac: '00:11:22:33:44:56', internal: false, cidr: '192.168.44.8/24' }],
    }
    const changed = gateway.bundle()
    // Then a substantive candidate change advances generation exactly once
    expect(changed?.generation).toBe(initial.generation + 1)
    expect(changed?.candidates.map(item => item.origin)).toEqual([
      `ws://192.168.44.7:${String(gateway.port)}`,
      `ws://192.168.44.8:${String(gateway.port)}`,
    ])
  })

  it('operator advertises interface addresses only for wildcard binds and never advertises LAN on loopback binds', () => {
    // Given fake IPv4 and IPv6 host interfaces plus configured public origins
    // When candidates are computed for wildcard, specific-address and loopback binds
    const wildcardV4 = hostCandidatesForBind({ scheme: 'ws', port: 4400, bindHost: '0.0.0.0', interfaces: fakeInterfaces })
    const wildcardV6 = hostCandidatesForBind({ scheme: 'wss', port: 4400, bindHost: '::', interfaces: fakeInterfaces })
    const singleV4 = hostCandidatesForBind({ scheme: 'ws', port: 4400, bindHost: '10.1.2.3', interfaces: fakeInterfaces })
    const singleV6 = hostCandidatesForBind({ scheme: 'wss', port: 4400, bindHost: 'fd00::5', interfaces: fakeInterfaces })
    const loopbackV4 = hostCandidatesForBind({ scheme: 'ws', port: 4400, bindHost: '127.0.0.1', interfaces: fakeInterfaces })
    const loopbackV6 = hostCandidatesForBind({ scheme: 'wss', port: 4400, bindHost: '::1', interfaces: fakeInterfaces })
    const withDnsPublic = hostCandidatesForBind({
      scheme: 'ws',
      port: 4400,
      bindHost: '0.0.0.0',
      interfaces: fakeInterfaces,
      publicOrigins: ['wss://node.example.com:443', 'ws://node.example.com:443'],
    })
    // Then only wildcard binds advertise LAN addresses while loopback binds advertise none
    expect(wildcardV4.map(item => item.origin)).toEqual(['ws://192.168.44.7:4400'])
    expect(wildcardV6.map(item => item.origin)).toEqual(['wss://192.168.44.7:4400'])
    expect(singleV4.map(item => item.origin)).toEqual(['ws://10.1.2.3:4400'])
    expect(singleV6.map(item => item.origin)).toEqual(['wss://[fd00::5]:4400'])
    expect(loopbackV4).toEqual([])
    expect(loopbackV6).toEqual([])
    expect(withDnsPublic.map(item => [item.origin, item.addressFamily, item.tier])).toEqual([
      ['ws://192.168.44.7:4400', 'ipv4', 0],
      ['wss://node.example.com:443', 'any', 1],
    ])
  })

  it('operator loopback-bound real listener emits no LAN candidates in hello transport', async () => {
    // Given a gateway bound to 127.0.0.1 with an enrolled roster device
    const dir = tempDir()
    const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
    const token = await enrolledToken(roster)
    const gateway = await startGateway({ dir, roster, bindHost: '127.0.0.1' })
    const peer = trackPeer(await WsPeer.open(gateway.port as number, '/ios/v1', { authorization: `Bearer ${token}` }))
    // When the client sends hello advertising transport.p2p over that loopback listener
    peer.sendRequest(1, 'hello', { proto: 1, minor: 0, cap: [CAP_TRANSPORT_P2P] })
    const hello = await peer.nextMessage()
    const transport = (hello.r as Record<string, unknown>).transport as TransportBundle
    // Then hello carries a valid signature and zero LAN candidates
    expect(verifyEs256(transport.hostPublicKey, transport.sig, transportSigningBytes(transport))).toBe(true)
    expect(transport.candidates).toEqual([])
  })
})
