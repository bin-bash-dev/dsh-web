import { createECDH, createHash, sign as cryptoSign, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto'
import http from 'node:http'
import net from 'node:net'
import type { Duplex } from 'node:stream'
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import { BridgeHub } from '../src/core/hub.ts'
import type { BridgeTransport } from '../src/core/connection.ts'
import { DeviceRoster } from '../src/core/devices.ts'
import { ApprovalRegistry } from '../src/core/approvals.ts'
import { PairingService } from '../src/core/pairing.ts'
import { QuestionClaims } from '../src/core/questions.ts'
import { UiCards } from '../src/core/ui.ts'
import { JobRoster } from '../src/core/jobs.ts'
import { SessionMeta } from '../src/core/session-meta.ts'
import { SessionPermissions } from '../src/core/session-permissions.ts'
import { ModelEffortPreferences } from '../src/core/model-efforts.ts'
import { UsageService } from '../src/core/usage.ts'
import { RemoteBridgeRegistry } from '../src/core/extension.ts'
import { createOwnerPeer } from '../src/core/owner-peer.ts'
import {
  SecureRecordCodec,
  buildFlight1,
  buildFlight3,
  clientAuthSigningMessage,
  computeClientConfirm,
  computeP256EcdhZ,
  computeSecureTranscript,
  deriveSecureSessionKeys,
  parseFlight2,
  verifyServerFlight2,
} from '../src/core/secure-session.ts'
import { createBridgeUpgradeHandler } from '../src/host/websocket.ts'
import { loadOrCreateTransportSigner, signTransportBundle } from '../src/host/transport-identity.ts'
import { RendezvousPublisher, type RendezvousReadTokenCredential } from '../src/host/rendezvous.ts'
import type { TransportBundle } from '../src/core/transport.ts'
import { FakeGateway, settle } from './support/harness.ts'

const WS_KEY = 'dGhlIHNhbXBsZSBub25jZQ=='
const LEASE_SECRET_MARKER = 'LEASE_SECRET_MUST_NOT_LEAK_9f8e7d6c'
const LEASE_ID_MARKER = 'leasemarker01'

interface ServerWsMessage {
  readonly opcode: number
  readonly payload: Buffer
}

function maskedClientFrame(opcode: number, payload: Buffer): Buffer {
  const mask = randomBytes(4)
  const masked = Buffer.alloc(payload.length)
  for (let index = 0; index < payload.length; index += 1) masked[index] = payload[index]! ^ mask[index % 4]!
  let header: Buffer
  if (payload.length < 126) {
    header = Buffer.from([0x80 | opcode, 0x80 | payload.length])
  } else if (payload.length <= 0xffff) {
    header = Buffer.alloc(4)
    header[0] = 0x80 | opcode
    header[1] = 0x80 | 126
    header.writeUInt16BE(payload.length, 2)
  } else {
    header = Buffer.alloc(10)
    header[0] = 0x80 | opcode
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(payload.length), 2)
  }
  return Buffer.concat([header, mask, masked])
}

function parseUnmaskedServerFrames(buffer: Buffer): { frames: ServerWsMessage[]; rest: Buffer } {
  const frames: ServerWsMessage[] = []
  let offset = 0
  for (;;) {
    if (buffer.length - offset < 2) break
    const first = buffer[offset]!
    const second = buffer[offset + 1]!
    const opcode = first & 0x0f
    let length = second & 0x7f
    let headerBytes = 2
    if (length === 126) {
      if (buffer.length - offset < 4) break
      length = buffer.readUInt16BE(offset + 2)
      headerBytes = 4
    } else if (length === 127) {
      if (buffer.length - offset < 10) break
      length = Number(buffer.readBigUInt64BE(offset + 2))
      headerBytes = 10
    }
    if (buffer.length - offset < headerBytes + length) break
    frames.push({ opcode, payload: Buffer.from(buffer.subarray(offset + headerBytes, offset + headerBytes + length)) })
    offset += headerBytes + length
  }
  return { frames, rest: Buffer.from(buffer.subarray(offset)) }
}

const liveClients = new Set<RawWsClient>()

class RawWsClient {
  readonly socket: net.Socket
  readonly sentFrames: ServerWsMessage[] = []
  #chunks: Buffer[] = []
  #pending: Buffer = Buffer.alloc(0)
  #messages: ServerWsMessage[] = []
  #waiters = new Set<() => void>()
  #upgraded = false
  closeCode: number | undefined
  ended = false

  private constructor(socket: net.Socket) {
    this.socket = socket
    socket.on('data', (chunk: Buffer) => {
      if (this.#upgraded) this.#feed(chunk)
      else this.#chunks.push(Buffer.from(chunk))
    })
    socket.on('close', () => { liveClients.delete(this); this.ended = true; this.#notify() })
    socket.on('end', () => { this.ended = true; this.#notify() })
    socket.on('error', () => {})
  }

  static async connect(port: number, deviceToken?: string): Promise<RawWsClient> {
    const socket = net.connect(port, '127.0.0.1')
    socket.setNoDelay(true)
    const client = new RawWsClient(socket)
    liveClients.add(client)
    await new Promise<void>((resolve, reject) => {
      socket.once('connect', () => resolve())
      socket.once('error', reject)
    })
    const headers = [
      'GET /ios/v1 HTTP/1.1',
      `Host: 127.0.0.1:${String(port)}`,
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${WS_KEY}`,
      'Sec-WebSocket-Version: 13',
      ...(deviceToken === undefined ? [] : [`Authorization: Bearer ${deviceToken}`]),
      '',
      '',
    ].join('\r\n')
    const upgraded = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => { socket.off('data', onData); client.destroy(); reject(new Error('upgrade timed out')) }, 3_000) // test-standards-allow: no-arbitrary-sleep — bounded deadline guard on the HTTP upgrade event, cleared once response headers arrive
      const onData = () => {
        const joined = Buffer.concat(client.#chunks)
        const end = joined.indexOf('\r\n\r\n')
        if (end < 0) return
        clearTimeout(timer)
        socket.off('data', onData)
        const head = joined.subarray(0, end).toString('latin1')
        if (!head.startsWith('HTTP/1.1 101')) {
          reject(new Error('upgrade refused: ' + head.split('\r\n')[0]))
          return
        }
        client.#upgraded = true
        client.#pending = Buffer.from(joined.subarray(end + 4))
        client.#drainFrames()
        resolve()
      }
      socket.on('data', onData)
    })
    socket.write(headers)
    try {
      await upgraded
    } catch (error) {
      client.destroy()
      throw error
    }
    return client
  }

  #feed(chunk: Buffer): void {
    this.#chunks.push(Buffer.from(chunk))
    this.#pending = Buffer.concat([this.#pending, chunk])
    this.#drainFrames()
  }

  #drainFrames(): void {
    const { frames, rest } = parseUnmaskedServerFrames(this.#pending)
    this.#pending = rest
    for (const frame of frames) {
      if (frame.opcode === 0x8) {
        if (frame.payload.length >= 2) this.closeCode = frame.payload.readUInt16BE(0)
      } else {
        this.#messages.push(frame)
      }
    }
    this.#notify()
  }

  #notify(): void {
    for (const wake of [...this.#waiters]) wake()
  }

  #waitEvent(ms: number): Promise<void> {
    return new Promise(resolve => {
      const timer = setTimeout(() => { // test-standards-allow: no-arbitrary-sleep — event-wait timeout fallback; #notify resolves immediately on frame or socket close
        this.#waiters.delete(onWake)
        resolve()
      }, ms)
      const onWake = (): void => {
        clearTimeout(timer)
        this.#waiters.delete(onWake)
        resolve()
      }
      this.#waiters.add(onWake)
    })
  }

  sendText(text: string): void {
    const frame = Buffer.from(text, 'utf8')
    this.sentFrames.push({ opcode: 1, payload: frame })
    this.socket.write(maskedClientFrame(0x1, frame))
  }

  sendBinary(data: Uint8Array): void {
    const frame = Buffer.from(data)
    this.sentFrames.push({ opcode: 2, payload: frame })
    this.socket.write(maskedClientFrame(0x2, frame))
  }

  async nextMessage(timeoutMs = 3_000): Promise<ServerWsMessage> {
    const deadline = Date.now() + timeoutMs
    while (this.#messages.length === 0) {
      if (this.closeCode !== undefined) throw new Error(`socket closed with ${String(this.closeCode)} before next message`)
      if (this.ended) throw new Error('socket ended before next message')
      const remaining = deadline - Date.now()
      if (remaining <= 0) throw new Error('timed out waiting for websocket message')
      await this.#waitEvent(Math.min(remaining, 250))
    }
    return this.#messages.shift()!
  }

  async nextTextJson(timeoutMs = 3_000): Promise<Record<string, unknown>> {
    const message = await this.nextMessage(timeoutMs)
    if (message.opcode !== 1) throw new Error(`expected text frame, got opcode ${String(message.opcode)}`)
    return JSON.parse(message.payload.toString('utf8')) as Record<string, unknown>
  }

  async nextJsonWithCodec(codec: SecureRecordCodec, timeoutMs = 3_000): Promise<Record<string, unknown>> {
    const message = await this.nextMessage(timeoutMs)
    if (message.opcode !== 2 || message.payload.subarray(0, 4).toString('ascii') !== 'WSEC') {
      throw new Error('expected WSEC binary record from host')
    }
    return codec.open(message.payload)
  }

  async waitForClose(timeoutMs = 3_000): Promise<number> {
    const deadline = Date.now() + timeoutMs
    while (this.closeCode === undefined) {
      if (this.ended) return -1
      const remaining = deadline - Date.now()
      if (remaining <= 0) throw new Error('timed out waiting for websocket close')
      await this.#waitEvent(Math.min(remaining, 100))
    }
    return this.closeCode
  }

  destroy(): void {
    liveClients.delete(this)
    this.socket.destroy()
  }
}

interface ClientSession {
  readonly codec: SecureRecordCodec
  readonly sessionId: string
}

async function runClientHandshake(client: RawWsClient, params: {
  readonly deviceId: string
  readonly clientPrivateKey: KeyObject
  readonly deviceSpkiDer: Buffer
  readonly hostPublicKey: string
  readonly hostIdentity: string
}): Promise<ClientSession> {
  const ecdh = createECDH('prime256v1')
  ecdh.generateKeys()
  const clientEphPoint = ecdh.getPublicKey(null, 'uncompressed')
  const nonceC = randomBytes(32)
  client.sendBinary(buildFlight1({ deviceId: params.deviceId, nonceC, clientEphPoint }))
  const flight2Message = await client.nextMessage()
  expect(flight2Message.opcode).toBe(2)
  const flight2 = parseFlight2(flight2Message.payload)
  const z = computeP256EcdhZ(ecdh.getPrivateKey(), flight2.hostEphPoint)
  const hostIdentityDigest = createHash('sha256').update(Buffer.from(params.hostPublicKey, 'base64url')).digest()
  const transcript = computeSecureTranscript({
    hostIdentityDigest,
    deviceId: params.deviceId,
    nonceC,
    nonceS: flight2.nonceS,
    clientEphPoint,
    hostEphPoint: flight2.hostEphPoint,
    devicePubKeySpki: params.deviceSpkiDer,
  })
  const keys = deriveSecureSessionKeys(z, nonceC, flight2.nonceS, transcript.transcriptHash)
  verifyServerFlight2(flight2Message.payload, {
    hostPublicKey: params.hostPublicKey,
    expectedHostIdentity: params.hostIdentity,
    transcriptHash: transcript.transcriptHash,
    kConfirmS: keys.kConfirmS,
  })
  const clientSig = cryptoSign('sha256', clientAuthSigningMessage(transcript.transcriptHash), { key: params.clientPrivateKey, dsaEncoding: 'ieee-p1363' })
  const clientConfirm = computeClientConfirm(keys.kConfirmC, transcript.transcriptHash)
  client.sendBinary(buildFlight3({ clientSig, clientConfirm }))
  const codec = new SecureRecordCodec({ role: 'client', sessionId: transcript.sessionId, ...keys })
  return { codec, sessionId: transcript.sessionId }
}

interface Env {
  readonly dir: string
  readonly roster: DeviceRoster
  readonly hub: BridgeHub
  readonly gateway: FakeGateway
  readonly logs: string[]
  readonly hostSigner: ReturnType<typeof loadOrCreateTransportSigner>
  readonly publisher: RendezvousPublisher
  readonly rendezvousState: { putCount: number; claimCount: number; lastReadToken: string | undefined; lastPutCustomToken: string | undefined }
  readonly relayPort: number
  readonly relayC2S: () => Buffer
  readonly relayS2C: () => Buffer
  readonly hostPort: number
  readonly files: string[]
}

const cleanups: (() => Promise<void> | void)[] = []
const dirsToClean: string[] = []

function removeTempDirNonRecursive(dir: string): void {
  if (!existsSync(dir)) return
  let hasSubdirectory = false
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    const stat = lstatSync(full)
    if (stat.isFile() || stat.isSymbolicLink()) unlinkSync(full)
    else hasSubdirectory = true
  }
  if (!hasSubdirectory && existsSync(dir)) rmdirSync(dir)
}

afterEach(async () => {
  for (const client of [...liveClients]) client.destroy()
  liveClients.clear()
  const results = await Promise.allSettled(cleanups.splice(0).reverse().map(async cleanup => cleanup()))
  for (const dir of dirsToClean.splice(0)) {
    removeTempDirNonRecursive(dir)
  }
  const rejected = results.find((result): result is PromiseRejectedResult => result.status === 'rejected')
  if (rejected !== undefined) throw rejected.reason
})

async function makeEnv(options: { readonly now?: () => number } = {}): Promise<Env> {
  const dir = mkdtempSync(join(tmpdir(), 'whale-secure-wiring-'))
  dirsToClean.push(dir)
  const logs: string[] = []
  const log = (message: string): void => { logs.push(message) }
  const roster = new DeviceRoster({ file: join(dir, 'devices.json'), log })
  await roster.load()
  const hostSigner = loadOrCreateTransportSigner(join(dir, 'host-key.json'))

  const gateway = new FakeGateway()
  gateway.handler = async call => call.method === 'list'
    ? { items: [{ sessionId: 's1', cwd: '/tmp/RELAY_MUST_NOT_SEE_CWD', projections: { values: { title: 'RELAY_MUST_NOT_SEE_TITLE' } } }] }
    : { accepted: true }
  const ownerPeer = createOwnerPeer(new Context())
  const questions = new QuestionClaims({ gateway, peer: ownerPeer, log })
  const hub = new BridgeHub({
    extensions: new RemoteBridgeRegistry(),
    gateway,
    pairing: new PairingService(),
    roster,
    modelEfforts: new ModelEffortPreferences({ file: join(dir, 'efforts.json'), log }),
    approvals: new ApprovalRegistry(),
    questions,
    ui: new UiCards(),
    sessionMeta: new SessionMeta(() => ({}), () => Date.now(), log),
    permissions: new SessionPermissions(() => ({}), log),
    jobs: new JobRoster({ faces: () => ({}), log }),
    usage: new UsageService({ faces: () => ({}), now: () => Date.now(), log }),
    ownerPeer,
    now: options.now ?? (() => Date.now()),
    clientTimeZone: () => undefined,
    log,
    secureSession: {
      signer: () => hostSigner,
      rendezvous: () => publisher,
    },
  })

  const rendezvousState = { putCount: 0, claimCount: 0, lastReadToken: undefined as string | undefined, lastPutCustomToken: undefined as string | undefined }
  const tokenCounter = { value: 0 }
  const fetchStub: typeof fetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const url = String(input)
    if (url.endsWith('/claim')) {
      rendezvousState.claimCount += 1
      return new Response(JSON.stringify({ mode: 'bridge', hostname: 'relay.example.test' }), { status: 200 })
    }
    if (init?.method === 'PUT' && url.includes('/rendezvous/v1/bundles/')) {
      rendezvousState.putCount += 1
      const custom = new Headers(init.headers).get('x-rendezvous-read-token')
      rendezvousState.lastPutCustomToken = custom ?? undefined
      const nextToken = custom ?? (`issued_read_token_${String(++tokenCounter.value)}` + '_').padEnd(43, 'A').slice(0, 43)
      if (!/^[A-Za-z0-9_-]{32,86}$/.test(nextToken)) throw new Error('bad fixture token')
      rendezvousState.lastReadToken = nextToken
      return new Response(JSON.stringify({ ok: true, readToken: nextToken, readTokenExpiresAt: (options.now?.() ?? Date.now()) + 24 * 60 * 60 * 1000 }), { status: 200 })
    }
    return new Response('{}', { status: 200 })
  }) as typeof fetch

  const sampleBundle = (): TransportBundle => signTransportBundle(hostSigner, {
    version: 1,
    hostIdentity: hostSigner.hostIdentity,
    hostPublicKey: hostSigner.hostPublicKey,
    bootId: randomBytes(16).toString('base64url'),
    generation: rendezvousState.putCount + 1,
    issuedAt: Date.now(),
    expiresAt: Date.now() + 60_000,
    capabilities: [],
    candidates: [],
    nonce: randomBytes(16).toString('base64url'),
  })

  const publisher = new RendezvousPublisher({
    baseUrl: 'https://rendezvous.example.test',
    leaseFile: join(dir, 'lease.json'),
    port: () => 43210,
    bundle: sampleBundle,
    fetchFn: fetchStub,
    log,
    ...(options.now === undefined ? {} : { now: options.now }),
  })

  const upgradeHandler = createBridgeUpgradeHandler(hub, roster, log)
  const server = http.createServer((_req, res) => { res.writeHead(404); res.end() })
  const hostSockets = new Set<net.Socket>()
  server.on('connection', (socket: net.Socket) => {
    hostSockets.add(socket)
    socket.on('close', () => hostSockets.delete(socket))
  })
  server.on('upgrade', (req, socket: Duplex, head: Buffer) => {
    void upgradeHandler(req, socket, head).catch(() => socket.destroy())
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
  const hostAddress = server.address()
  if (hostAddress === null || typeof hostAddress === 'string') throw new Error('host server has no port')
  const hostPort = hostAddress.port

  const relayC2SChunks: Buffer[] = []
  const relayS2CChunks: Buffer[] = []
  const relayInboundSockets = new Set<net.Socket>()
  const relayOutboundSockets = new Set<net.Socket>()
  const relay = net.createServer(inbound => {
    const outbound = net.connect(hostPort, '127.0.0.1')
    relayInboundSockets.add(inbound)
    relayOutboundSockets.add(outbound)
    inbound.on('close', () => { relayInboundSockets.delete(inbound); outbound.destroy() })
    outbound.on('close', () => { relayOutboundSockets.delete(outbound); inbound.destroy() })
    inbound.on('data', chunk => { relayC2SChunks.push(Buffer.from(chunk)); outbound.write(chunk) })
    outbound.on('data', chunk => { relayS2CChunks.push(Buffer.from(chunk)); inbound.write(chunk) })
    inbound.on('error', () => outbound.destroy())
    outbound.on('error', () => inbound.destroy())
  })
  await new Promise<void>(resolve => relay.listen(0, '127.0.0.1', () => resolve()))
  const relayAddress = relay.address()
  if (relayAddress === null || typeof relayAddress === 'string') throw new Error('relay server has no port')

  cleanups.push(async () => {
    const destroyAll = (sockets: Iterable<net.Socket>): void => { for (const sock of sockets) sock.destroy() }
    destroyAll(hostSockets)
    destroyAll(relayInboundSockets)
    destroyAll(relayOutboundSockets)
    hub.dispose()
    await publisher.stop().catch(() => undefined)
    server.closeAllConnections?.()
    await Promise.all([
      new Promise<void>(resolve => { if (!server.listening) { resolve(); return } server.close(() => resolve()) }),
      new Promise<void>(resolve => { if (!relay.listening) { resolve(); return } relay.close(() => resolve()) }),
    ])
    await roster.reload().catch(() => undefined)
  })

  return {
    dir,
    roster,
    hub,
    gateway,
    logs,
    hostSigner,
    publisher,
    rendezvousState,
    relayPort: relayAddress.port,
    relayC2S: () => Buffer.concat(relayC2SChunks),
    relayS2C: () => Buffer.concat(relayS2CChunks),
    hostPort,
    files: [join(dir, 'devices.json'), join(dir, 'host-key.json'), join(dir, 'lease.json')],
  }
}

function clientIdentity(): { privateKey: KeyObject; pubKeyB64: string; spkiDer: Buffer } {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const spkiDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }))
  return { privateKey, spkiDer, pubKeyB64: spkiDer.toString('base64url') }
}

async function waitForCondition(check: () => boolean | Promise<boolean>, timeoutMs = 3_000): Promise<void> {
  await vi.waitFor(async () => {
    expect(await check()).toBe(true)
  }, { timeout: timeoutMs, interval: 20 })
}

describe('host secure.session.v1 wiring', () => {
  it('user runs WSEC over a real upgrade through a TCP relay so the relay only sees ciphertext, serves encrypted readToken RPC and persists securePinned', async () => {
    // Given a host with secure.session.v1, an enrolled device and a TCP relay recording all bytes
    const env = await makeEnv()
    const identity = clientIdentity()
    const enrollment = await env.roster.enroll(identity.pubKeyB64)
    if (enrollment === undefined) throw new Error('fixture device enrollment failed')
    expect(enrollment.deviceToken.length).toBeGreaterThan(0)
    const deviceId = enrollment.deviceId
    const deviceToken = enrollment.deviceToken

    const client = await RawWsClient.connect(env.relayPort, deviceToken)
    try {
      // When the client performs hello, WSEC handshake and encrypted session.list, ping and rendezvous RPCs
      client.sendText(JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: ['secure.session.v1', 'transport.rendezvous.v1', 'frame.deflate.v1'] } }))
      const helloR = await client.nextTextJson()
      expect(helloR.t).toBe('res')
      expect(helloR.ok).toBe(true)
      const helloBody = helloR.r as { auth: string; capabilities: string[] }
      expect(helloBody.auth).toBe('paired')
      expect(helloBody.capabilities).toContain('secure.session.v1')
      expect(helloBody.capabilities).toContain('transport.rendezvous.v1')
      expect(JSON.stringify(helloBody)).not.toContain(deviceToken)

      const session = await runClientHandshake(client, {
        deviceId,
        clientPrivateKey: identity.privateKey,
        deviceSpkiDer: identity.spkiDer,
        hostPublicKey: env.hostSigner.hostPublicKey,
        hostIdentity: env.hostSigner.hostIdentity,
      })

      client.sendBinary(session.codec.sealJSON({ t: 'req', id: 2, m: 'session.list', p: {} }))
      const listReply = await client.nextJsonWithCodec(session.codec)
      expect(listReply.t).toBe('res')
      expect(listReply.ok).toBe(true)
      expect(JSON.stringify(listReply.r)).toContain('RELAY_MUST_NOT_SEE_TITLE')

      client.sendBinary(session.codec.sealJSON({ t: 'ping', ts: 1234 }))
      const pong = await client.nextJsonWithCodec(session.codec)
      expect(pong).toEqual({ t: 'pong', ts: 1234 })

      client.sendBinary(session.codec.sealJSON({
        t: 'req',
        id: 3,
        m: 'transport.rendezvous.v1',
        p: { version: 1, hostIdentity: env.hostSigner.hostIdentity, rotate: false },
      }))
      const tokenReply = await client.nextJsonWithCodec(session.codec)
      expect(tokenReply.t).toBe('res')
      expect(tokenReply.ok).toBe(true)
      const tokenResult = tokenReply.r as Record<string, unknown>
      expect(Object.keys(tokenResult).sort()).toEqual(['hostIdentity', 'readToken', 'readTokenExpiresAt', 'version'])
      expect(tokenResult.version).toBe(1)
      expect(tokenResult.hostIdentity).toBe(env.hostSigner.hostIdentity)
      expect(typeof tokenResult.readToken).toBe('string')
      expect(typeof tokenResult.readTokenExpiresAt).toBe('number')
      const issuedToken = tokenResult.readToken as string

      client.sendBinary(session.codec.sealJSON({
        t: 'req',
        id: 4,
        m: 'transport.rendezvous.v1',
        p: { version: 1, hostIdentity: 'A'.repeat(43), rotate: false },
      }))
      const wrongHost = await client.nextJsonWithCodec(session.codec)
      expect(wrongHost.ok).toBe(false)
      expect((wrongHost.e as { code: string }).code).toBe('invalid-params')

      await waitForCondition(async () => {
        const fresh = new DeviceRoster({ file: join(env.dir, 'devices.json') })
        await fresh.load()
        return fresh.devices().find(row => row.deviceId === deviceId)?.securePinned === true
      })
      const onDisk = JSON.parse(readFileSync(join(env.dir, 'devices.json'), 'utf8')) as { devices: Record<string, unknown>[] }
      expect(onDisk.devices.find(row => row.deviceId === deviceId)?.securePinned).toBe(true)

      // Then securePinned persists and relay only sees complete WSEC binary records after the plaintext hello
      await settle()
      await waitForCondition(() => {
        const raw = env.relayS2C()
        const end = raw.indexOf('\r\n\r\n')
        return end >= 0 && parseUnmaskedServerFrames(raw.subarray(end + 4)).rest.length === 0
      })
      const relayServerRaw = env.relayS2C()
      const headerEnd = relayServerRaw.indexOf('\r\n\r\n')
      const { frames: relayFrames } = parseUnmaskedServerFrames(relayServerRaw.subarray(headerEnd + 4))
      expect(relayFrames[0]?.opcode).toBe(1)
      for (const frame of relayFrames.slice(1)) {
        expect(frame.opcode).toBe(2)
        expect(frame.payload.subarray(0, 4).toString('ascii')).toBe('WSEC')
      }
      expect(client.sentFrames[0]?.opcode).toBe(1)
      for (const frame of client.sentFrames.slice(1)) {
        expect(frame.opcode).toBe(2)
        expect(frame.payload.subarray(0, 4).toString('ascii')).toBe('WSEC')
      }

      const relayText = env.relayC2S().toString('latin1') + env.relayS2C().toString('latin1')
      expect(relayText).not.toContain(issuedToken)
      expect(relayText).not.toContain('RELAY_MUST_NOT_SEE_TITLE')
      expect(relayText).not.toContain('RELAY_MUST_NOT_SEE_CWD')
      const postHelloRecords = relayFrames.slice(1).map(frame => frame.payload.toString('latin1')).join('')
      expect(postHelloRecords).not.toContain('transport.rendezvous.v1')
      expect(postHelloRecords).not.toContain('session.list')
      expect(postHelloRecords).not.toContain('readToken')
      const c2sAfterUpgrade = env.relayC2S().toString('latin1').slice(env.relayC2S().indexOf('\r\n\r\n') + 4)
      expect(c2sAfterUpgrade).not.toContain(deviceToken)
      expect(relayText).not.toContain(LEASE_SECRET_MARKER)
      const allLogs = env.logs.join('\n')
      expect(allLogs).not.toContain(issuedToken)
      expect(allLogs).not.toContain(deviceToken)
      expect(allLogs).not.toContain('securePinned')
    } finally {
      client.destroy()
    }
  })

  it('user rejects tampered records, Active plaintext frames and Negotiating text frames with close 1008 without dispatching', async () => {
    // Given an enrolled device and fresh connections through the relay to a secure.session.v1 host
    // When clients send a tampered record, Active plaintext, Negotiating business text and a replayed record
    // Then every offending socket closes with 1008 and session.list is never dispatched
    const env = await makeEnv()
    const identity = clientIdentity()
    const enrollment = (await env.roster.enroll(identity.pubKeyB64))!
    const params = {
      deviceId: enrollment.deviceId,
      clientPrivateKey: identity.privateKey,
      deviceSpkiDer: identity.spkiDer,
      hostPublicKey: env.hostSigner.hostPublicKey,
      hostIdentity: env.hostSigner.hostIdentity,
    }
    const helloCap = JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: ['secure.session.v1'] } })

    const tampered = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    const tamperSession = await (async () => {
      tampered.sendText(helloCap)
      await tampered.nextTextJson()
      return runClientHandshake(tampered, params)
    })()
    const record = tamperSession.codec.sealJSON({ t: 'req', id: 2, m: 'session.list', p: {} })
    record[record.length - 1] = record[record.length - 1]! ^ 0x01
    tampered.sendBinary(record)
    expect(await tampered.waitForClose()).toBe(1008)
    expect(env.gateway.invocations.some(call => call.method === 'list')).toBe(false)
    tampered.destroy()

    const plaintextActive = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    plaintextActive.sendText(helloCap)
    await plaintextActive.nextTextJson()
    await runClientHandshake(plaintextActive, params)
    plaintextActive.sendText(JSON.stringify({ t: 'req', id: 5, m: 'session.list', p: {} }))
    expect(await plaintextActive.waitForClose()).toBe(1008)
    expect(env.gateway.invocations.some(call => call.method === 'list')).toBe(false)
    plaintextActive.destroy()

    const negotiatingText = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    negotiatingText.sendText(helloCap)
    await negotiatingText.nextTextJson()
    negotiatingText.sendText(JSON.stringify({ t: 'ping', ts: 99 }))
    expect(await negotiatingText.waitForClose()).toBe(1008)
    negotiatingText.destroy()

    const replayClient = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    replayClient.sendText(helloCap)
    await replayClient.nextTextJson()
    const replaySession = await runClientHandshake(replayClient, params)
    const valid = replaySession.codec.sealJSON({ t: 'ping', ts: 7 })
    replayClient.sendBinary(valid)
    expect((await replayClient.nextJsonWithCodec(replaySession.codec)).ts).toBe(7)
    replayClient.sendBinary(valid)
    expect(await replayClient.waitForClose()).toBe(1008)
    replayClient.destroy()
  })

  it('operator closes 1008 on plaintext transport.rendezvous.v1 and on securePinned downgrade while legacy clients without pin or pubKey stay legacy', async () => {
    // Given an enrolled device on a host supporting both legacy and secure.session.v1 clients
    // When plaintext rendezvous, unpinned legacy, pinned downgrade and rosterless transports are exercised
    // Then plaintext rendezvous and pinned downgrade close 1008 while unpinned legacy traffic succeeds
    const env = await makeEnv()
    const identity = clientIdentity()
    const enrollment = (await env.roster.enroll(identity.pubKeyB64))!

    const plainRpc = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    plainRpc.sendText(JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: ['transport.rendezvous.v1'] } }))
    const hello = await plainRpc.nextTextJson()
    expect(((hello.r as { capabilities: string[] }).capabilities)).toContain('secure.session.v1')
    plainRpc.sendText(JSON.stringify({ t: 'req', id: 2, m: 'transport.rendezvous.v1', p: { version: 1, hostIdentity: env.hostSigner.hostIdentity } }))
    expect(await plainRpc.waitForClose()).toBe(1008)
    expect(env.relayS2C().toString('latin1')).not.toContain('readToken')
    plainRpc.destroy()

    // Legacy client without secure capability is not pinned yet: plaintext business still works.
    const legacyClient = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    legacyClient.sendText(JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: [] } }))
    await legacyClient.nextTextJson()
    legacyClient.sendText(JSON.stringify({ t: 'req', id: 2, m: 'session.list', p: {} }))
    const legacyReply = await legacyClient.nextTextJson()
    expect(legacyReply.ok).toBe(true)
    legacyClient.destroy()

    // Pin the device via one full Active session.
    const pinnedBoot = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    pinnedBoot.sendText(JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: ['secure.session.v1'] } }))
    await pinnedBoot.nextTextJson()
    const pinnedSession = await runClientHandshake(pinnedBoot, {
      deviceId: enrollment.deviceId,
      clientPrivateKey: identity.privateKey,
      deviceSpkiDer: identity.spkiDer,
      hostPublicKey: env.hostSigner.hostPublicKey,
      hostIdentity: env.hostSigner.hostIdentity,
    })
    pinnedBoot.sendBinary(pinnedSession.codec.sealJSON({ t: 'ping', ts: 1 }))
    expect((await pinnedBoot.nextJsonWithCodec(pinnedSession.codec)).ts).toBe(1)
    await waitForCondition(() => env.roster.devices().find(row => row.deviceId === enrollment.deviceId)?.securePinned === true)
    pinnedBoot.destroy()

    // Stripped capability on a pinned device must not receive business data.
    const stripped = await RawWsClient.connect(env.relayPort, enrollment.deviceToken)
    stripped.sendText(JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: [] } }))
    stripped.sendText(JSON.stringify({ t: 'req', id: 2, m: 'session.list', p: {} }))
    expect(await stripped.waitForClose()).toBe(1008)
    expect(stripped.sentFrames.every(f => f.opcode === 1)).toBe(true)
    expect(env.logs.join('\n')).not.toContain('securePinned')
    stripped.destroy()

    // A paired connection with no roster pubKey record is never offered secure.session.v1 and stays legacy.
    const sentTexts: string[] = []
    let closedCode: number | undefined
    const bareTransport: BridgeTransport = {
      send: text => { sentTexts.push(text) },
      close: code => { closedCode = code },
    }
    const conn = env.hub.attach(bareTransport, { deviceId: 'dev_without_roster_pubkey' })
    await conn.handleText(JSON.stringify({ t: 'req', id: 1, m: 'hello', p: { proto: 1, cap: ['secure.session.v1'] } }))
    const helloText = JSON.parse(sentTexts[0]!) as { r: { capabilities: string[] } }
    expect(helloText.r.capabilities).not.toContain('secure.session.v1')
    await conn.handleText(JSON.stringify({ t: 'req', id: 2, m: 'session.list', p: {} }))
    expect(closedCode).toBeUndefined()
    expect(sentTexts.some(text => text.includes('"id":2'))).toBe(true)
    conn.dispose({ code: 1000, reason: 'done' })
  })

  it('operator merges concurrent RendezvousPublisher.credential calls and enforces rotation cooldown without leaking lease secrets', async () => {
    // Given a publisher on a controllable clock starting three concurrent rotate requests
    // When credentials are requested concurrently, inside the 60s cooldown and after 61s
    // Then concurrent calls share one PUT, cooldown reuses the token, rotation mints a new one and lease secret never leaks
    let clock = 1_800_000_000_000
    const env = await makeEnv({ now: () => clock })
    const concurrent = await Promise.all([env.publisher.credential(true), env.publisher.credential(true), env.publisher.credential(true)])
    for (const entry of concurrent) {
      expect(typeof entry?.readToken).toBe('string')
      expect(Object.keys(entry as RendezvousReadTokenCredential).sort()).toEqual(['readToken', 'readTokenExpiresAt'])
      expect(JSON.stringify(entry)).not.toContain(LEASE_SECRET_MARKER)
    }
    expect(concurrent[0]).toEqual(concurrent[1])
    expect(concurrent[1]).toEqual(concurrent[2])
    expect(env.rendezvousState.putCount).toBe(1)
    const firstToken = concurrent[0]!.readToken

    // Repeated rotate:true inside the 60s cooldown reuses the latest token without another PUT.
    clock += 10_000
    const cooled = await env.publisher.credential(true)
    expect(cooled?.readToken).toBe(firstToken)
    expect(env.rendezvousState.putCount).toBe(1)

    clock += 61_000
    const rotated = await env.publisher.credential(true)
    expect(rotated?.readToken).not.toBe(firstToken)
    expect(env.rendezvousState.putCount).toBe(2)
    expect(JSON.stringify(rotated)).not.toContain(LEASE_SECRET_MARKER)
    expect(env.logs.join('\n')).not.toContain(rotated!.readToken)
  })
})
