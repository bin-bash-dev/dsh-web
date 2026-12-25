import { createHash, randomBytes } from 'node:crypto'
import http from 'node:http'
import { mkdtempSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { verifyEs256 } from '../src/core/crypto.ts'
import { canonicalTransportJson, transportSigningBytes, type TransportBundle } from '../src/core/transport.ts'
import { CLAIM_TIER_REQUIRED_DELAY_MS } from '../src/host/relay-control.ts'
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
  catalogHash: string
  readTokenSha: string
  readTokenExpiresAt: number
}

function catalogHashOf(bundle: TransportBundle): string {
  return createHash('sha256').update(canonicalTransportJson({
    version: bundle.version,
    hostIdentity: bundle.hostIdentity,
    capabilities: bundle.capabilities,
    candidates: bundle.candidates,
  })).digest('hex')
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
      const catalogHash = catalogHashOf(bundle)
      const existing = this.bundles.get(pathId)
      if (existing !== undefined && existing.expiresAt > this.nowMs && existing.leaseId !== leaseId) {
        send(403, { error: 'lease-mismatch' })
        return
      }
      if (existing !== undefined && existing.bootId === bundle.bootId) {
        if (bundle.generation < existing.generation) {
          send(409, { error: 'generation-rollback' })
          return
        }
        if (existing.generation === bundle.generation && existing.catalogHash !== catalogHash) {
          send(409, { error: 'equivocation' })
          return
        }
      }
      const customToken = req.headers['x-rendezvous-read-token']
      const custom = typeof customToken === 'string' && customToken !== '' ? customToken : undefined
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
        catalogHash,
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

async function setupStack(relay: FakeGoRelay, url: string, options: {
  timers?: ManualTimers
  publishIntervalMs?: number
  leaseControlUrl?: string
} = {}) {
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
    ...(options.leaseControlUrl === undefined ? {} : { leaseControlUrl: options.leaseControlUrl }),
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

  it('operator renews snapshot expiry in the same generation and keeps readToken on normal refresh', async () => {
    // Given a first successful publish with generation 1
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { gateway, publisher } = await setupStack(relay, url)
    const first = await publisher.runNow()
    const firstBundle = relay.bundles.get(gateway.hostIdentity ?? '')
    const tokenAfterFirst = publisher.readToken
    const expiryAfterFirst = publisher.readTokenExpiresAt
    // When a normal refresh runs well before token expiry
    relay.nowMs += 60_000
    const second = await publisher.runNow()
    const renewedBundle = relay.bundles.get(gateway.hostIdentity ?? '')
    const puts = relay.requests.filter(item => item.method === 'PUT' && item.path.startsWith('/rendezvous/'))
    const secondHeaders = puts[1]?.headers ?? {}
    // Then generation and readToken stay unchanged while server-side snapshot expiry advances
    expect(second.ok).toBe(true)
    expect(second.generation).toBe(first.generation)
    expect(renewedBundle?.expiresAt).toBe(relay.nowMs + 60_000)
    expect(renewedBundle?.expiresAt).toBeGreaterThan(firstBundle?.expiresAt ?? 0)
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
    const claimedAfterStale = publisher.leaseClaimed
    const tokenAfterStale = publisher.readToken
    const recovered = await publisher.runNow()
    // Then lease-stale drops stale lease and read-token state, and the next run re-claims and publishes
    expect(first.ok).toBe(true)
    expect(stale).toMatchObject({ ok: false, status: 403, error: 'lease-stale' })
    expect(claimedAfterStale).toBe(false)
    expect(tokenAfterStale).toBeUndefined()
    expect(recovered.ok).toBe(true)
    expect(publisher.leaseClaimed).toBe(true)
    expect(relay.leases.get(leaseId)?.releasedAt).toBeNull()
    expect(publisher.lastError).toBeUndefined()
  })

  it('operator refuses a non-HTTPS public lease control URL before sending lease credentials', () => {
    // Given a loopback rendezvous base paired with a public plaintext lease control URL
    const dir = tempDir()
    // When the publisher options are validated at construction
    const build = (): RendezvousPublisher => new RendezvousPublisher({
      baseUrl: 'http://127.0.0.1:18789',
      leaseControlUrl: 'http://relay.example.com/v1/relay',
      leaseFile: join(dir, 'rendezvous-lease.json'),
      port: () => 12345,
      bundle: () => undefined,
      log: () => {},
    })
    // Then construction fails closed instead of ever transmitting the lease secret in cleartext
    expect(build).toThrow(/lease control URL/)
  })

  it('operator clears both readToken and expiry on a 401 self-read and rotates a fresh token on the next publish', async () => {
    // Given a published bundle whose server-side read token has expired
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { gateway, publisher } = await setupStack(relay, url)
    await publisher.runNow()
    const stored = relay.bundles.get(gateway.hostIdentity ?? '')
    if (stored === undefined) throw new Error('stored bundle missing')
    stored.readTokenExpiresAt = relay.nowMs - 1
    // When the publisher self-reads and then runs a scheduled publish
    const selfRead = await publisher.readPublishedBundle()
    const clearedToken = publisher.readToken
    const clearedExpiry = publisher.readTokenExpiresAt
    const republished = await publisher.runNow()
    // Then 401 clears both fields and the next publish rotates a fresh working read token
    expect(selfRead).toBeUndefined()
    expect(clearedToken).toBeUndefined()
    expect(clearedExpiry).toBeUndefined()
    expect(republished.ok).toBe(true)
    expect(republished.generation).toBe(gateway.generation)
    expect(publisher.readToken?.length).toBe(43)
    expect(await publisher.readPublishedBundle()).toBeInstanceOf(Object)
  })

  it('operator clears claimed lease and read token together on PUT auth-failed and recovers on next run', async () => {
    // Given a claimed lease and published bundle where the next PUT is refused with auth-failed
    const { relay, url } = await FakeGoRelay.start()
    cleanups.push(() => relay.close())
    const { publisher } = await setupStack(relay, url)
    expect((await publisher.runNow()).ok).toBe(true)
    relay.nextPutStatus = { status: 403, error: 'auth-failed' }
    // When the refused publish runs and the publisher runs once more
    const failed = await publisher.runNow()
    const stateAfterFailure = {
      claimed: publisher.leaseClaimed,
      token: publisher.readToken,
      expiry: publisher.readTokenExpiresAt,
    }
    const recovered = await publisher.runNow()
    // Then the failed run cleared claimed lease and read token together and the next run recovered
    expect(failed).toMatchObject({ ok: false, status: 403, error: 'auth-failed' })
    expect(stateAfterFailure).toEqual({ claimed: false, token: undefined, expiry: undefined })
    expect(recovered.ok).toBe(true)
    expect(publisher.leaseClaimed).toBe(true)
  })

  it('operator sends claim and release to configured leaseControlUrl while publishing bundles to baseUrl', async () => {
    // Given a fetch recorder and a publisher configured with separate leaseControlUrl and baseUrl
    const calls: { method: string; url: string }[] = []
    const fetchFn: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const method = init?.method ?? 'GET'
      calls.push({ method, url })
      if (url.endsWith('/lease-control/claim')) {
        return new Response(JSON.stringify({
          mode: 'bridge',
          hostname: 'lease.relay.test',
          bridge: { endpoint: 'wss://lease.relay.test/c', instance: 'lease', credential: 'lease-secret' },
        }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (url.endsWith('/lease-control/release')) {
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      return new Response(JSON.stringify({
        ok: true,
        readToken: randomBytes(32).toString('base64url'),
        readTokenExpiresAt: Date.now() + 86_400_000,
      }), { status: 200, headers: { 'content-type': 'application/json' } })
    }
    const dir = tempDir()
    const publisher = new RendezvousPublisher({
      baseUrl: 'http://127.0.0.1:18789',
      leaseControlUrl: 'http://127.0.0.1:18790/lease-control/',
      leaseFile: join(dir, 'rendezvous-lease.json'),
      port: () => 54321,
      bundle: () => ({
        version: 1,
        hostIdentity: 'h'.repeat(43),
        hostPublicKey: 'k',
        bootId: 'b',
        generation: 1,
        issuedAt: 1,
        expiresAt: 2,
        capabilities: ['transport.p2p.v1'],
        candidates: [],
        nonce: 'n',
        sig: 's',
      }),
      fetchFn,
      log: () => {},
    })
    // When publishing one bundle and then stopping the publisher
    const published = await publisher.runNow()
    await publisher.stop()
    // Then claim and release hit leaseControlUrl while the bundle PUT hits baseUrl
    expect(published.ok).toBe(true)
    expect(calls.map(item => `${item.method} ${item.url}`)).toEqual([
      'PUT http://127.0.0.1:18790/lease-control/claim',
      'PUT http://127.0.0.1:18789/rendezvous/v1/bundles/' + 'h'.repeat(43),
      'POST http://127.0.0.1:18790/lease-control/release',
    ])
  })

  it('operator reuses relayClaimRetryOf so tier-required claims back off for hours instead of minutes', async () => {
    // Given a publisher on manual timers whose claim is answered with tier-required 403
    const timers = new ManualTimers()
    let claimCount = 0
    const fetchFn: typeof fetch = async input => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      if (url.endsWith('/claim')) {
        claimCount += 1
        return new Response(JSON.stringify({ error: 'tier-required' }), {
          status: 403,
          headers: { 'content-type': 'application/json' },
        })
      }
      throw new Error('unexpected non-claim request: ' + url)
    }
    const probing = new RendezvousPublisher({
      baseUrl: 'http://127.0.0.1:18789',
      leaseFile: join(tempDir(), 'rendezvous-lease.json'),
      port: () => 54321,
      bundle: () => ({}) as unknown as TransportBundle,
      fetchFn,
      timerFn: timers.timerFn,
      clearTimerFn: timers.clearTimerFn,
      retryBaseMs: 5_000,
      retryMaxMs: 60_000,
      log: () => {},
    })
    cleanups.push(() => probing.stop())
    // When started and the first claim attempt settles without another timer tick
    probing.start()
    timers.runOne()
    await flushUntil(() => probing.lastError === 'tier-required')
    for (let i = 0; i < 5; i += 1) await new Promise<void>(resolve => { setImmediate(resolve) })
    // Then only one claim was sent and the next retry uses the multi-hour tier delay
    expect(claimCount).toBe(1)
    expect(timers.activeDelays()).toEqual([CLAIM_TIER_REQUIRED_DELAY_MS])
  })

  it('operator halts automatic re-claim after a non-retryable 403 claim refusal', async () => {
    // Given a publisher on manual timers whose claim is answered with auth-failed 403
    const timers = new ManualTimers()
    let claimCount = 0
    const fetchFn: typeof fetch = async () => {
      claimCount += 1
      return new Response(JSON.stringify({ error: 'auth-failed' }), {
        status: 403,
        headers: { 'content-type': 'application/json' },
      })
    }
    const probing = new RendezvousPublisher({
      baseUrl: 'http://127.0.0.1:18789',
      leaseFile: join(tempDir(), 'rendezvous-lease.json'),
      port: () => 54321,
      bundle: () => ({}) as unknown as TransportBundle,
      fetchFn,
      timerFn: timers.timerFn,
      clearTimerFn: timers.clearTimerFn,
      log: () => {},
    })
    cleanups.push(() => probing.stop())
    // When started and the refused claim settles without another timer tick
    probing.start()
    timers.runOne()
    await flushUntil(() => probing.lastError === 'auth-failed')
    for (let i = 0; i < 5; i += 1) await new Promise<void>(resolve => { setImmediate(resolve) })
    // Then only one claim was sent and no retry timer remains scheduled
    expect(claimCount).toBe(1)
    expect(timers.activeDelays()).toEqual([])
  })
})
