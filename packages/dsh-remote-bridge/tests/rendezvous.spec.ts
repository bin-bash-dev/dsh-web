import { createHash, randomBytes } from 'node:crypto'
import http from 'node:http'
import { mkdtempSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { verifyEs256 } from '../src/core/crypto.ts'
import { canonicalTransportJson, transportSigningBytes, type TransportBundle } from '../src/core/transport.ts'
import { HostTransportGateway } from '../src/host/host-transport.ts'
import {
  RendezvousPublisher,
  normalizeRendezvousBaseUrl,
  rendezvousBaseFromControlUrl,
} from '../src/host/rendezvous.ts'
import { DeviceRoster } from '../src/core/devices.ts'
import { makeBareHub } from './support/harness.ts'

interface StoredLease {
  secret: string
  releasedAt: number | null
  claimedAt: number
}

interface StoredBundle {
  raw: string
  leaseId: string
  bootId: string
  generation: number
  expiresAt: number
  contentHash: string
  readTokenSha: string
  readTokenExpiresAt: number
}

interface RecordedRequest {
  method: string
  path: string
  headers: http.IncomingHttpHeaders
  body: string
}

class FakeGoRelay {
  readonly leases = new Map<string, StoredLease>()
  readonly bundles = new Map<string, StoredBundle>()
  readonly requests: RecordedRequest[] = []
  readonly issuedTokens = new Map<string, string>()
  nowMs = 1_800_000_000_000
  nextPutStatus: { status: number; error: string } | undefined
  lastPutReply: Record<string, unknown> | undefined
  private readonly server: http.Server

  private constructor() {
    this.server = http.createServer((req, res) => { void this.#handle(req, res) })
  }

  static async start(): Promise<{ relay: FakeGoRelay; url: string }> {
    const relay = new FakeGoRelay()
    await new Promise<void>((resolve, reject) => {
      relay.server.once('error', reject)
      relay.server.listen(0, '127.0.0.1', () => resolve())
    })
    const address = relay.server.address()
    if (address === null || typeof address === 'string') throw new Error('relay server not bound')
    return { relay, url: `http://127.0.0.1:${String(address.port)}` }
  }

  seedLease(id: string, secret: string): void {
    this.leases.set(id, { secret, releasedAt: null, claimedAt: this.nowMs })
  }

  async close(): Promise<void> {
    this.server.closeAllConnections?.()
    await new Promise<void>(resolve => { this.server.close(() => resolve()) })
  }

  async #handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const rawBody = Buffer.concat(chunks).toString('utf8')
    const url = req.url ?? '/'
    const method = req.method ?? 'GET'
    this.requests.push({ method, path: url, headers: req.headers, body: rawBody })
    const send = (status: number, body: unknown): void => {
      const text = JSON.stringify(body)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(text)
    }
    if (method === 'PUT' && url === '/v1/relay/claim') {
      const body = JSON.parse(rawBody) as { id?: string; secret?: string; new_secret?: string; origin?: { port?: number } }
      const id = body.id ?? ''
      const secret = body.secret ?? ''
      const existing = this.leases.get(id)
      if (!/^[a-z0-9]{16}$/.test(id) || !/^[A-Za-z0-9_-]{43}$/.test(secret) || !body.origin?.port) {
        send(400, { error: 'invalid-params' })
        return
      }
      if (existing !== undefined && existing.secret !== secret) {
        send(403, { error: 'auth-failed' })
        return
      }
      if (existing === undefined && body.new_secret !== secret) {
        send(404, { error: 'unknown-id' })
        return
      }
      this.leases.set(id, { secret, releasedAt: null, claimedAt: this.nowMs })
      send(200, {
        mode: 'bridge',
        hostname: `${id}.relay.test`,
        bridge: { endpoint: 'wss://relay.test/__relay/connector', instance: id, credential: 'lease-secret' },
      })
      return
    }
    if (method === 'POST' && url === '/v1/relay/release') {
      const body = JSON.parse(rawBody) as { id?: string; secret?: string }
      const lease = typeof body.id === 'string' ? this.leases.get(body.id) : undefined
      if (lease === undefined || lease.secret !== body.secret) {
        send(403, { error: 'auth-failed' })
        return
      }
      lease.releasedAt = this.nowMs
      for (const [key, entry] of this.bundles) {
        if (entry.leaseId === body.id) this.bundles.delete(key)
      }
      send(200, { ok: true })
      return
    }
    const prefix = '/rendezvous/v1/bundles/'
    if (!url.startsWith(prefix)) {
      send(404, { error: 'not-found' })
      return
    }
    const pathId = url.slice(prefix.length)
    if (method === 'PUT') {
      if (this.nextPutStatus !== undefined) {
        const forced = this.nextPutStatus
        this.nextPutStatus = undefined
        send(forced.status, { error: forced.error })
        return
      }
      const leaseId = String(req.headers['x-relay-lease-id'] ?? '')
      const auth = String(req.headers.authorization ?? '')
      const lease = this.leases.get(leaseId)
      if (!auth.startsWith('Bearer ') || lease === undefined || auth.slice(7) !== lease.secret) {
        send(403, { error: 'auth-failed' })
        return
      }
      if (lease.releasedAt !== null || this.nowMs - lease.claimedAt > 86_400_000) {
        send(403, { error: 'lease-stale' })
        return
      }
      const bundle = JSON.parse(rawBody) as TransportBundle
      const spki = Buffer.from(bundle.hostPublicKey, 'base64url')
      if (pathId !== bundle.hostIdentity || createHash('sha256').update(spki).digest('base64url') !== bundle.hostIdentity) {
        send(400, { error: 'invalid-bundle' })
        return
      }
      if (!verifyEs256(bundle.hostPublicKey, bundle.sig, transportSigningBytes(bundle))) {
        send(403, { error: 'bad-signature' })
        return
      }
      const unsigned = { ...bundle } as Record<string, unknown>
      delete unsigned.sig
      const contentHash = createHash('sha256').update(canonicalTransportJson(unsigned)).digest('hex')
      const existing = this.bundles.get(pathId)
      if (existing !== undefined && existing.expiresAt > this.nowMs && existing.leaseId !== leaseId) {
        send(403, { error: 'lease-mismatch' })
        return
      }
      const customToken = req.headers['x-rendezvous-read-token']
      const custom = typeof customToken === 'string' && customToken !== '' ? customToken : undefined
      if (existing !== undefined && existing.bootId === bundle.bootId && existing.generation === bundle.generation) {
        if (existing.contentHash !== contentHash) {
          send(409, { error: 'equivocation' })
          return
        }
        const reply: Record<string, unknown> = { ok: true, hostIdentity: pathId, generation: bundle.generation, expiresAt: bundle.expiresAt }
        if (existing.readTokenExpiresAt > this.nowMs) reply.readTokenExpiresAt = existing.readTokenExpiresAt
        this.lastPutReply = reply
        send(200, reply)
        return
      }
      let readToken: string | undefined
      let readTokenSha: string
      let readTokenExpiresAt: number
      if (custom !== undefined) {
        readToken = custom
        readTokenSha = createHash('sha256').update(custom).digest('hex')
        readTokenExpiresAt = this.nowMs + 86_400_000
      } else if (existing !== undefined && existing.readTokenExpiresAt > this.nowMs) {
        readTokenSha = existing.readTokenSha
        readTokenExpiresAt = existing.readTokenExpiresAt
      } else {
        const generated = randomBytes(32).toString('base64url')
        readToken = generated
        readTokenSha = createHash('sha256').update(generated).digest('hex')
        readTokenExpiresAt = this.nowMs + 86_400_000
        this.issuedTokens.set(readTokenSha, generated)
      }
      if (readToken !== undefined) this.issuedTokens.set(readTokenSha, readToken)
      this.bundles.set(pathId, {
        raw: rawBody,
        leaseId,
        bootId: bundle.bootId,
        generation: bundle.generation,
        expiresAt: bundle.expiresAt,
        contentHash,
        readTokenSha,
        readTokenExpiresAt,
      })
      const reply: Record<string, unknown> = { ok: true, hostIdentity: pathId, generation: bundle.generation, expiresAt: bundle.expiresAt }
      if (readToken !== undefined) reply.readToken = readToken
      reply.readTokenExpiresAt = readTokenExpiresAt
      this.lastPutReply = reply
      send(200, reply)
      return
    }
    if (method === 'GET') {
      if (url.includes('?token=')) {
        send(401, { error: 'auth-failed' })
        return
      }
      const entry = this.bundles.get(pathId)
      if (entry === undefined || entry.expiresAt <= this.nowMs) {
        send(404, { error: 'bundle-unavailable' })
        return
      }
      const auth = req.headers.authorization
      const bearer = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7) : ''
      const sha = createHash('sha256').update(bearer).digest('hex')
      if (bearer === '' || sha !== entry.readTokenSha || entry.readTokenExpiresAt <= this.nowMs) {
        send(401, { error: 'auth-failed' })
        return
      }
      send(200, { bundle: JSON.parse(entry.raw) as unknown, observed: { ip: '127.0.0.1', port: 51_234 } })
      return
    }
    send(405, { error: 'method-not-allowed' })
  }
}

class ManualTimers {
  readonly pending: { fn: () => void; ms: number; cancelled: boolean }[] = []
  timerFn = (fn: () => void, ms: number): ReturnType<typeof setTimeout> => {
    const entry = { fn, ms, cancelled: false }
    this.pending.push(entry)
    return entry as unknown as ReturnType<typeof setTimeout>
  }
  clearTimerFn = (handle: ReturnType<typeof setTimeout>): void => {
    const entry = this.pending.find(item => (item as unknown) === handle)
    if (entry !== undefined) entry.cancelled = true
  }
  runOne(): boolean {
    const entry = this.pending.find(item => !item.cancelled)
    if (entry === undefined) return false
    entry.cancelled = true
    entry.fn()
    return true
  }
  activeDelays(): number[] {
    return this.pending.filter(item => !item.cancelled).map(item => item.ms)
  }
}

const cleanups: Array<() => void | Promise<void>> = []

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-bridge-rendezvous-'))
  cleanups.push(() => {
    for (const entry of readdirSync(dir)) unlinkSync(join(dir, entry))
    rmdirSync(dir)
  })
  return dir
}

async function flushUntil(predicate: () => boolean): Promise<void> {
  for (let turn = 0; turn < 500 && !predicate(); turn += 1) {
    await new Promise<void>(resolve => { setImmediate(resolve) })
  }
  if (!predicate()) throw new Error('condition did not settle within bounded event-loop turns')
}

afterEach(async () => {
  for (const dispose of cleanups.splice(0).reverse()) await dispose()
})

async function setupStack(relay: FakeGoRelay, url: string, options: { timers?: ManualTimers; publishIntervalMs?: number } = {}) {
  const dir = tempDir()
  const roster = new DeviceRoster({ file: join(dir, 'devices.json') })
  const bare = makeBareHub({ roster })
  cleanups.push(() => bare.hub.dispose())
  const gateway = new HostTransportGateway({
    hub: bare.hub, roster, log: () => {}, keyFile: join(dir, 'host-key.json'),
    bindHost: '127.0.0.1', port: 0, interfaces: () => ({}),
    now: () => relay.nowMs,
  })
  await gateway.start()
  cleanups.push(() => gateway.stop())
  const publisher = new RendezvousPublisher({
    baseUrl: url,
    leaseFile: join(dir, 'rendezvous-lease.json'),
    port: () => gateway.port,
    bundle: forceFresh => gateway.bundle(forceFresh),
    now: () => relay.nowMs,
    log: () => {},
    ...(options.timers === undefined ? {} : { timerFn: options.timers.timerFn, clearTimerFn: options.timers.clearTimerFn }),
    ...(options.publishIntervalMs === undefined ? {} : { publishIntervalMs: options.publishIntervalMs }),
  })
  cleanups.push(() => publisher.stop())
  return { gateway, publisher, dir }
}

describe('rendezvous publisher and lifecycle', () => {
  it('operator normalizes only HTTPS or loopback HTTP bases and never treats market relay control URLs as Go rendezvous', () => {
    // Given candidate base URLs and relay control URLs
    // When normalized through the base helpers
    const results = {
      goControl: normalizeRendezvousBaseUrl('https://relay.chatwithai.icu/v1/relay'),
      root: normalizeRendezvousBaseUrl('https://relay.chatwithai.icu/'),
      local: normalizeRendezvousBaseUrl('http://127.0.0.1:18789'),
      publicHttp: normalizeRendezvousBaseUrl('http://relay.example.com'),
      userinfo: normalizeRendezvousBaseUrl('https://user:pw@relay.example.com'),
      market: rendezvousBaseFromControlUrl('https://dsh-market.com/api/relay'),
      selfHosted: rendezvousBaseFromControlUrl('https://relay.chatwithai.icu/v1/relay'),
    }
    // Then HTTPS and loopback HTTP pass while public plaintext HTTP and Worker control URLs are rejected
    expect(results).toEqual({
      goControl: 'https://relay.chatwithai.icu',
      root: 'https://relay.chatwithai.icu',
      local: 'http://127.0.0.1:18789',
      publicHttp: undefined,
      userinfo: undefined,
      market: undefined,
      selfHosted: 'https://relay.chatwithai.icu',
    })
  })

  it('operator claims its own lease, publishes signed bundles with lease id and secret, and self-reads with readToken', async () => {
    // Given a Go relay emulator with an existing legacy relay lease
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const legacyId = '0123456789abcdef'
    relay.seedLease(legacyId, randomBytes(32).toString('base64url'))
    const { gateway, publisher } = await setupStack(relay, url)
    // When the publisher runs its first publish and then self-reads
    const first = await publisher.runNow()
    const fetched = await publisher.readPublishedBundle()
    // Then publish used a dedicated lease (not legacy lease) and returned a fresh readToken for GET
    expect(first.ok).toBe(true)
    expect(first.generation ?? 0).toBeGreaterThanOrEqual(1)
    const put = relay.requests.find(item => item.method === 'PUT' && item.path.startsWith('/rendezvous/'))
    const putLeaseId = put?.headers['x-relay-lease-id']
    expect(typeof putLeaseId).toBe('string')
    expect(putLeaseId).not.toBe(legacyId)
    expect(put?.headers.authorization).toMatch(/^Bearer [A-Za-z0-9_-]{43}$/)
    expect(publisher.readToken).toHaveLength(43)
    expect(publisher.readTokenExpiresAt).toBe(relay.nowMs + 86_400_000)
    expect(fetched?.hostIdentity).toBe(gateway.hostIdentity)
    if (fetched === undefined) throw new Error('expected fetched bundle')
    expect(verifyEs256(fetched.hostPublicKey, fetched.sig, transportSigningBytes(fetched))).toBe(true)
    expect('observed' in (fetched ?? {})).toBe(false)
  })

  it('operator keeps the same readToken and server expiry on normal refresh without a rotation header', async () => {
    // Given a first successful publish
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { publisher } = await setupStack(relay, url)
    await publisher.runNow()
    const tokenAfterFirst = publisher.readToken
    const expiryAfterFirst = publisher.readTokenExpiresAt
    // When a normal refresh runs well before token expiry
    relay.nowMs += 60_000
    const second = await publisher.runNow()
    const puts = relay.requests.filter(item => item.method === 'PUT' && item.path.startsWith('/rendezvous/'))
    const secondHeaders = puts[1]?.headers ?? {}
    // Then generation advanced, no custom rotation header was sent, and token/expiry were preserved
    expect(second.ok).toBe(true)
    expect(second.generation).toBeGreaterThan(1)
    expect(secondHeaders['x-rendezvous-read-token']).toBeUndefined()
    expect(relay.lastPutReply?.readToken).toBeUndefined()
    expect(relay.lastPutReply?.readTokenExpiresAt).toBe(expiryAfterFirst)
    expect(publisher.readToken).toBe(tokenAfterFirst)
    expect(publisher.readTokenExpiresAt).toBe(expiryAfterFirst)
  })

  it('operator rotates readToken near expiry or on demand and retires the previous token on the server', async () => {
    // Given a published bundle with token A
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { publisher } = await setupStack(relay, url)
    await publisher.runNow()
    const tokenA = publisher.readToken as string
    // When 19 hours pass (less than six hours remain on the 24h token) and a refresh runs
    relay.nowMs += 19 * 3_600_000
    await publisher.runNow()
    const tokenB = publisher.readToken as string
    // And a second explicit rotation produces token C
    const rotated = await publisher.runNow(true)
    const tokenC = publisher.readToken as string
    const oldTokenAGet = await fetch(`${url}/rendezvous/v1/bundles/${(relay.requests.at(-1)?.path ?? '').split('/').at(-1) ?? ''}`, {
      headers: { authorization: `Bearer ${tokenA}` },
    })
    // Then each rotation produced a distinct 43-char token and retired the prior token with 401
    expect(tokenB.length).toBe(43)
    expect(tokenB).not.toBe(tokenA)
    expect(tokenC.length).toBe(43)
    expect(tokenC).not.toBe(tokenB)
    expect(rotated.ok).toBe(true)
    expect(publisher.readTokenExpiresAt).toBe(relay.nowMs + 86_400_000)
    expect(oldTokenAGet.status).toBe(401)
    expect(await publisher.readPublishedBundle()).toBeInstanceOf(Object)
  })

  it('operator preserves existing readToken across a failed publish and reports the server error code', async () => {
    // Given a published bundle with a valid readToken
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { publisher } = await setupStack(relay, url)
    await publisher.runNow()
    const token = publisher.readToken
    // When the next publish receives a transient 503 response
    relay.nextPutStatus = { status: 503, error: 'internal' }
    const failed = await publisher.runNow()
    // Then failure is reported without dropping the still-valid readToken
    expect(failed).toMatchObject({ ok: false, status: 503, error: 'internal' })
    expect(publisher.lastError).toBe('internal')
    expect(publisher.readToken).toBe(token)
  })

  it('operator starts on a timer, schedules the refresh interval, and stop releases its lease and remote bundle but not the legacy lease', async () => {
    // Given a Go relay emulator, a legacy lease, and a manually driven timer scheduler
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const legacySecret = randomBytes(32).toString('base64url')
    relay.seedLease('legacy012345678', legacySecret)
    const timers = new ManualTimers()
    const { publisher } = await setupStack(relay, url, { timers, publishIntervalMs: 25_000 })
    publisher.start()
    expect(timers.activeDelays()).toEqual([0])
    timers.runOne()
    await flushUntil(() => publisher.readToken !== undefined && timers.activeDelays().length > 0)
    const token = publisher.readToken as string
    const putPath = relay.requests.find(item => item.method === 'PUT' && item.path.startsWith('/rendezvous/'))?.path as string
    const hostIdentity = putPath.slice('/rendezvous/v1/bundles/'.length)
    const rawBundle = relay.bundles.get(hostIdentity)?.raw as string
    expect(timers.activeDelays()).toContain(25_000)
    // When the publisher stops
    await publisher.stop()
    // Then local readToken and timer are cleared, server bundle evicted via lease release, and legacy lease untouched
    expect(publisher.readToken).toBeUndefined()
    expect(publisher.readTokenExpiresAt).toBeUndefined()
    expect(publisher.leaseClaimed).toBe(false)
    expect(timers.activeDelays()).toEqual([])
    expect(relay.bundles.has(hostIdentity)).toBe(false)
    const releases = relay.requests.filter(item => item.method === 'POST' && item.path === '/v1/relay/release')
    expect(releases).toHaveLength(1)
    expect(releases[0]?.body).not.toContain(legacySecret)
    expect(relay.leases.get('legacy012345678')?.releasedAt).toBeNull()
    const releasedLease = JSON.parse(releases[0]?.body ?? '{}') as { id?: string; secret?: string }
    const oldGet = await fetch(url + putPath, { headers: { authorization: `Bearer ${token}` } })
    expect(oldGet.status).toBe(404)
    const oldPut = await fetch(url + putPath, {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'x-relay-lease-id': releasedLease.id ?? '', authorization: `Bearer ${releasedLease.secret ?? ''}` },
      body: rawBundle,
    })
    expect(oldPut.status).toBe(403)
    expect(await oldPut.json()).toEqual({ error: 'lease-stale' })
  })

  it('operator reclaims its dedicated lease on the next run after the relay answers lease-stale', async () => {
    // Given a publisher that already completed one publish
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { publisher } = await setupStack(relay, url)
    const first = await publisher.runNow()
    const leaseId = String(relay.requests.find(item => item.method === 'PUT' && item.path.startsWith('/rendezvous/'))?.headers['x-relay-lease-id'])
    const stored = relay.leases.get(leaseId)
    if (stored === undefined) throw new Error('lease missing')
    // When the lease is marked released on the server and the publisher publishes twice
    stored.releasedAt = relay.nowMs
    const stale = await publisher.runNow()
    const recovered = await publisher.runNow()
    // Then the first sees lease-stale, the next run re-claims the lease and publishes again
    expect(first.ok).toBe(true)
    expect(stale).toMatchObject({ ok: false, status: 403, error: 'lease-stale' })
    expect(recovered.ok).toBe(true)
    expect(relay.leases.get(leaseId)?.releasedAt).toBeNull()
    expect(publisher.lastError).toBeUndefined()
  })
})
