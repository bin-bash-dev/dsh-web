import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { base64UrlDecode, verifyEs256 } from '../core/crypto.ts'
import { transportSigningBytes, TRANSPORT_MAX_BUNDLE_BYTES, type TransportBundle } from '../core/transport.ts'
import {
  CLAIM_TIER_REQUIRED_DELAY_MS,
  claimRelayLease,
  relayClaimRetryOf,
  type RelayClaimOutcome,
} from './relay-control.ts'
import { RELAY_ID_RE, RELAY_SECRET_RE, type RelayIdentity } from './relay-registry.ts'

export const RENDEZVOUS_PUBLISH_INTERVAL_MS = 30_000
export const RENDEZVOUS_LEASE_REFRESH_MS = 6 * 60 * 60 * 1_000
export const RENDEZVOUS_READ_TOKEN_ROTATE_AHEAD_MS = 6 * 60 * 60 * 1_000
export const RENDEZVOUS_READ_TOKEN_TTL_MS = 24 * 60 * 60 * 1_000
export const RENDEZVOUS_REQUEST_TIMEOUT_MS = 10_000
export const RENDEZVOUS_CREDENTIAL_REUSE_MARGIN_MS = 5 * 60_000
export const RENDEZVOUS_CREDENTIAL_ISSUE_COOLDOWN_MS = 30_000
export const RENDEZVOUS_EXPLICIT_ROTATE_COOLDOWN_MS = 60_000
const MAX_TIMER_DELAY_MS = 2_147_000_000

export interface RendezvousReadTokenCredential {
  readonly readToken: string
  readonly readTokenExpiresAt: number
}

export interface RendezvousPublishResult {
  readonly ok: boolean
  readonly status?: number
  readonly error?: string
  readonly generation?: number
}

export interface RendezvousPublisherOptions {
  readonly baseUrl: string
  readonly leaseControlUrl?: string
  readonly leaseFile: string
  readonly port: () => number | undefined
  readonly bundle: (forceFresh?: boolean) => TransportBundle | undefined
  readonly grant?: () => string | undefined
  readonly pluginVersion?: () => string | undefined
  readonly log: (message: string) => void
  readonly now?: () => number
  readonly fetchFn?: typeof fetch
  readonly publishIntervalMs?: number
  readonly leaseRefreshMs?: number
  readonly retryBaseMs?: number
  readonly retryMaxMs?: number
  readonly timeoutMs?: number
  readonly timerFn?: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>
  readonly clearTimerFn?: (handle: ReturnType<typeof setTimeout>) => void
}

function isLoopbackHostname(hostname: string): boolean {
  const bare = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  return bare === '127.0.0.1' || bare === '::1' || bare === 'localhost'
}

function parseRendezvousHttpUrl(raw: string): URL | undefined {
  let url: URL
  try {
    url = new URL(raw.trim())
  } catch {
    return undefined
  }
  const localHttp = url.protocol === 'http:' && isLoopbackHostname(url.hostname)
  if (url.protocol !== 'https:' && !localHttp) return undefined
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') return undefined
  return url
}

export function normalizeRendezvousBaseUrl(raw: string): string | undefined {
  const trimmed = raw.trim()
  if (trimmed === '') return undefined
  const url = parseRendezvousHttpUrl(trimmed)
  if (url === undefined) return undefined
  let path = url.pathname.replace(/\/+$/, '')
  if (path.endsWith('/v1/relay')) path = path.slice(0, -'/v1/relay'.length)
  return url.origin + path
}

export function rendezvousBaseFromControlUrl(controlUrl: string | undefined): string | undefined {
  if (controlUrl === undefined) return undefined
  let url: URL
  try {
    url = new URL(controlUrl)
  } catch {
    return undefined
  }
  if (!url.pathname.replace(/\/+$/, '').endsWith('/v1/relay')) return undefined
  return normalizeRendezvousBaseUrl(controlUrl)
}

function readPersistedLease(file: string): RelayIdentity | undefined {
  if (!existsSync(file)) return undefined
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    throw new Error('rendezvous lease file is not readable JSON')
  }
  const id = typeof parsed === 'object' && parsed !== null ? (parsed as { id?: unknown }).id : undefined
  const secret = typeof parsed === 'object' && parsed !== null ? (parsed as { secret?: unknown }).secret : undefined
  if (typeof id !== 'string' || !RELAY_ID_RE.test(id) || typeof secret !== 'string' || !RELAY_SECRET_RE.test(secret)) {
    throw new Error('rendezvous lease file has invalid credentials')
  }
  return { id, secret }
}

export function loadOrCreateRendezvousLease(file: string): RelayIdentity {
  const existing = readPersistedLease(file)
  if (existing !== undefined) return existing
  const lease: RelayIdentity = { id: randomBytes(8).toString('hex'), secret: randomBytes(32).toString('base64url') }
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const temporary = `${file}.${process.pid}.${randomBytes(6).toString('base64url')}.tmp`
  try {
    writeFileSync(temporary, JSON.stringify(lease) + '\n', { mode: 0o600, flag: 'wx' })
    renameSync(temporary, file)
  } catch (error) {
    if (existsSync(temporary)) unlinkSync(temporary)
    throw error
  }
  chmodSync(file, 0o600)
  return lease
}

function errorCodeOf(body: unknown, status: number): string {
  const code = typeof body === 'object' && body !== null ? (body as { error?: unknown }).error : undefined
  return typeof code === 'string' && /^[a-z0-9-]{1,48}$/.test(code) ? code : `http-${String(status)}`
}

export class RendezvousPublisher {
  readonly #baseUrl: string
  readonly #leaseControlUrl: string
  readonly #options: RendezvousPublisherOptions
  readonly #now: () => number
  readonly #fetchBounded: typeof fetch
  readonly #abort = new AbortController()
  readonly #timerFn: (fn: () => void, ms: number) => ReturnType<typeof setTimeout>
  readonly #clearTimerFn: (handle: ReturnType<typeof setTimeout>) => void
  #timer: ReturnType<typeof setTimeout> | undefined
  #queue: Promise<unknown> = Promise.resolve()
  #credentialQueue: Promise<unknown> = Promise.resolve()
  #credentialFlight: Promise<RendezvousReadTokenCredential | undefined> | undefined
  #lastCredentialIssueAt = Number.NEGATIVE_INFINITY
  #lastExplicitRotateAt = Number.NEGATIVE_INFINITY
  #lease: RelayIdentity | undefined
  #leaseClaimed = false
  #leaseClaimedAt = 0
  #readToken: string | undefined
  #readTokenExpiresAt: number | undefined
  #lastError: string | undefined
  #lastPublishedGeneration: number | undefined
  #failures = 0
  #retryAfterMs = 0
  #claimRetryHalted = false
  #started = false
  #disposed = false

  constructor(options: RendezvousPublisherOptions) {
    const base = normalizeRendezvousBaseUrl(options.baseUrl)
    if (base === undefined) throw new Error('rendezvous base URL must use HTTPS or loopback HTTP without credentials')
    this.#baseUrl = base
    const leaseControl = options.leaseControlUrl?.trim()
    if (leaseControl === undefined || leaseControl === '') {
      this.#leaseControlUrl = `${base}/v1/relay`
    } else {
      const controlUrl = parseRendezvousHttpUrl(leaseControl)
      if (controlUrl === undefined) throw new Error('rendezvous lease control URL must use HTTPS or loopback HTTP without credentials')
      this.#leaseControlUrl = controlUrl.origin + controlUrl.pathname.replace(/\/+$/, '')
    }
    this.#options = options
    this.#now = options.now ?? (() => Date.now())
    const rawFetch = options.fetchFn ?? fetch
    this.#fetchBounded = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => rawFetch(input, {
      ...init,
      redirect: 'error',
      signal: AbortSignal.any([this.#abort.signal, AbortSignal.timeout(options.timeoutMs ?? RENDEZVOUS_REQUEST_TIMEOUT_MS)]),
    })) as typeof fetch
    this.#timerFn = options.timerFn ?? ((fn, ms) => {
      const handle = setTimeout(fn, ms)
      handle.unref?.()
      return handle
    })
    this.#clearTimerFn = options.clearTimerFn ?? (handle => clearTimeout(handle))
  }

  get readToken(): string | undefined { return this.#readToken }
  get readTokenExpiresAt(): number | undefined { return this.#readTokenExpiresAt }
  get lastError(): string | undefined { return this.#lastError }
  get lastPublishedGeneration(): number | undefined { return this.#lastPublishedGeneration }
  get leaseClaimed(): boolean { return this.#leaseClaimed }

  start(): void {
    if (this.#started || this.#disposed) return
    this.#started = true
    this.#claimRetryHalted = false
    this.#schedule(0)
  }

  runNow(rotateReadToken = false): Promise<RendezvousPublishResult> {
    if (this.#disposed) return Promise.resolve({ ok: false, error: 'disposed' })
    const run = this.#queue.then(() => this.#publishOnce(rotateReadToken)).catch((error: unknown): RendezvousPublishResult => {
      if (this.#disposed) return { ok: false, error: 'aborted' }
      this.#lastError = 'publish-error'
      const message = error instanceof Error ? error.message : String(error)
      this.#options.log('rendezvous publish failed: ' + message.slice(0, 120))
      return { ok: false, error: 'publish-error' }
    })
    this.#queue = run.then(() => undefined, () => undefined)
    return run
  }

  credential(rotate = false): Promise<RendezvousReadTokenCredential | undefined> {
    if (this.#disposed) return Promise.resolve(undefined)
    const cached = this.#usableCredential(rotate ? 0 : RENDEZVOUS_CREDENTIAL_REUSE_MARGIN_MS)
    if (cached !== undefined) {
      if (!rotate || this.#now() - this.#lastExplicitRotateAt < RENDEZVOUS_EXPLICIT_ROTATE_COOLDOWN_MS) return Promise.resolve(cached)
    }
    if (this.#credentialFlight !== undefined) return this.#credentialFlight
    const flight: Promise<RendezvousReadTokenCredential | undefined> = this.#credentialQueue
      .then(() => this.#acquireCredential(rotate))
      .then(
        value => {
          if (this.#credentialFlight === flight) this.#credentialFlight = undefined
          return value
        },
        () => {
          if (this.#credentialFlight === flight) this.#credentialFlight = undefined
          return undefined
        },
      )
    this.#credentialQueue = flight.then(() => undefined, () => undefined)
    this.#credentialFlight = flight
    return flight
  }

  async #acquireCredential(rotate: boolean): Promise<RendezvousReadTokenCredential | undefined> {
    if (this.#disposed) return undefined
    const now = this.#now()
    const cached = this.#usableCredential(rotate ? 0 : RENDEZVOUS_CREDENTIAL_REUSE_MARGIN_MS)
    if (cached !== undefined) {
      if (!rotate) return cached
      if (now - this.#lastExplicitRotateAt < RENDEZVOUS_EXPLICIT_ROTATE_COOLDOWN_MS) return cached
    }
    const unexpired = this.#usableCredential(0)
    if (!rotate && unexpired !== undefined && now - this.#lastCredentialIssueAt < RENDEZVOUS_CREDENTIAL_ISSUE_COOLDOWN_MS) {
      return unexpired
    }
    const result = await this.runNow(rotate)
    if (this.#disposed) return undefined
    const settledAt = this.#now()
    if (result.ok) {
      this.#lastCredentialIssueAt = settledAt
      if (rotate) this.#lastExplicitRotateAt = settledAt
    }
    const issued = this.#usableCredential(0)
    if (issued !== undefined) return issued
    return undefined
  }

  #usableCredential(marginMs: number): RendezvousReadTokenCredential | undefined {
    const token = this.#readToken
    const expiresAt = this.#readTokenExpiresAt
    if (token === undefined || token === '' || expiresAt === undefined) return undefined
    if (expiresAt - this.#now() <= marginMs) return undefined
    return { readToken: token, readTokenExpiresAt: expiresAt }
  }

  async readPublishedBundle(): Promise<TransportBundle | undefined> {
    if (this.#disposed || this.#readToken === undefined) return undefined
    if (this.#readTokenExpiresAt !== undefined && this.#readTokenExpiresAt <= this.#now()) {
      this.#readToken = undefined
      this.#readTokenExpiresAt = undefined
      return undefined
    }
    const probe = this.#options.bundle()
    if (probe === undefined) return undefined
    const url = `${this.#baseUrl}/rendezvous/v1/bundles/${probe.hostIdentity}`
    try {
      const response = await this.#fetchBounded(url, {
        method: 'GET',
        headers: { authorization: `Bearer ${this.#readToken}`, accept: 'application/json' },
      })
      const body: unknown = await response.json().catch(() => undefined)
      if (response.status === 401 || response.status === 404) {
        this.#readToken = undefined
        this.#readTokenExpiresAt = undefined
        return undefined
      }
      if (!response.ok || typeof body !== 'object' || body === null) return undefined
      const candidate = (body as { bundle?: unknown }).bundle
      if (!isTransportBundleShape(candidate)) return undefined
      if (candidate.hostIdentity !== probe.hostIdentity) return undefined
      if (!verifyEs256(candidate.hostPublicKey, candidate.sig, transportSigningBytes(candidate))) return undefined
      return candidate
    } catch {
      return undefined
    }
  }

  async stop(): Promise<void> {
    if (this.#disposed) return
    this.#disposed = true
    this.#started = false
    this.#clearTimer()
    this.#abort.abort()
    this.#readToken = undefined
    this.#readTokenExpiresAt = undefined
    const lease = this.#lease
    const release = this.#leaseClaimed
    this.#leaseClaimed = false
    if (!release || lease === undefined) return
    await this.#releaseLease(lease)
  }

  async #releaseLease(lease: RelayIdentity): Promise<void> {
    const rawFetch = this.#options.fetchFn ?? fetch
    try {
      await rawFetch(`${this.#leaseControlUrl}/release`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ id: lease.id, secret: lease.secret }),
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      })
    } catch {
    }
  }

  #clearTimer(): void {
    if (this.#timer !== undefined) {
      this.#clearTimerFn(this.#timer)
      this.#timer = undefined
    }
  }

  #schedule(delayMs: number): void {
    if (this.#disposed || !this.#started || this.#claimRetryHalted) return
    this.#clearTimer()
    this.#timer = this.#timerFn(() => {
      this.#timer = undefined
      void this.runNow().then(result => {
        if (this.#disposed || !this.#started) return
        if (result.ok) {
          this.#schedule(this.#options.publishIntervalMs ?? RENDEZVOUS_PUBLISH_INTERVAL_MS)
        } else {
          this.#schedule(this.#nextRetryMs())
        }
      }).catch(() => undefined)
    }, delayMs)
  }

  #nextRetryMs(): number {
    const base = this.#options.retryBaseMs ?? 5_000
    const max = this.#options.retryMaxMs ?? 60_000
    const delay = Math.min(base * 2 ** Math.max(0, this.#failures - 1), max)
    return Math.max(delay, this.#retryAfterMs)
  }

  async #ensureLease(): Promise<boolean> {
    const now = this.#now()
    if (this.#leaseClaimed && now - this.#leaseClaimedAt < (this.#options.leaseRefreshMs ?? RENDEZVOUS_LEASE_REFRESH_MS)) {
      return true
    }
    this.#lease ??= loadOrCreateRendezvousLease(this.#options.leaseFile)
    const port = this.#options.port()
    if (port === undefined) return false
    const outcome: RelayClaimOutcome = await claimRelayLease({
      id: this.#lease.id,
      secret: this.#lease.secret,
      newSecret: this.#lease.secret,
      port,
      ...(this.#options.pluginVersion?.() === undefined ? {} : { pluginVersion: this.#options.pluginVersion() }),
      ...(this.#options.grant?.() === undefined ? {} : { grant: this.#options.grant() }),
    }, { url: `${this.#leaseControlUrl}/claim`, fetchFn: this.#fetchBounded })
    if (this.#disposed) return false
    if (!outcome.ok) {
      this.#leaseClaimed = false
      this.#leaseClaimedAt = 0
      this.#lastError = outcome.error
      const attempt = Math.max(0, this.#failures)
      this.#failures += 1
      const retry = relayClaimRetryOf(outcome, attempt, {
        ...(this.#options.retryBaseMs === undefined ? {} : { baseDelayMs: this.#options.retryBaseMs }),
        ...(this.#options.retryMaxMs === undefined ? {} : { maxDelayMs: this.#options.retryMaxMs }),
      })
      const wantedMs = retry.retry
        ? Math.max(retry.delayMs, outcome.retryAfterMs ?? 0)
        : Math.max(CLAIM_TIER_REQUIRED_DELAY_MS, outcome.retryAfterMs ?? 0)
      this.#retryAfterMs = Math.min(wantedMs, MAX_TIMER_DELAY_MS)
      if (!retry.retry) this.#claimRetryHalted = true
      return false
    }
    this.#leaseClaimed = true
    this.#leaseClaimedAt = now
    this.#claimRetryHalted = false
    this.#retryAfterMs = 0
    return true
  }

  async #publishOnce(rotateReadToken: boolean): Promise<RendezvousPublishResult> {
    if (this.#disposed) return { ok: false, error: 'disposed' }
    this.#retryAfterMs = 0
    if (!this.#options.bundle()) return { ok: false, error: 'listener-not-ready' }
    if (!(await this.#ensureLease())) {
      return { ok: false, ...(this.#lastError === undefined ? {} : { error: this.#lastError }) }
    }
    const lease = this.#lease
    if (lease === undefined || this.#disposed) return { ok: false, error: 'disposed' }
    const now = this.#now()
    const rotate = rotateReadToken
      || this.#readToken === undefined
      || this.#readTokenExpiresAt === undefined
      || this.#readTokenExpiresAt - now <= RENDEZVOUS_READ_TOKEN_ROTATE_AHEAD_MS
    const customToken = rotate ? randomBytes(32).toString('base64url') : undefined
    const bundle = this.#options.bundle(rotate)
    if (bundle === undefined) return { ok: false, error: 'listener-not-ready' }
    const bodyText = JSON.stringify(bundle)
    if (Buffer.byteLength(bodyText, 'utf8') > TRANSPORT_MAX_BUNDLE_BYTES) {
      this.#lastError = 'body-too-large'
      return { ok: false, error: this.#lastError, generation: bundle.generation }
    }
    let response: Response
    try {
      response = await this.#fetchBounded(`${this.#baseUrl}/rendezvous/v1/bundles/${bundle.hostIdentity}`, {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          'x-relay-lease-id': lease.id,
          authorization: `Bearer ${lease.secret}`,
          ...(customToken === undefined ? {} : { 'x-rendezvous-read-token': customToken }),
        },
        body: bodyText,
      })
    } catch {
      if (this.#disposed) return { ok: false, error: 'aborted' }
      this.#failures += 1
      this.#lastError = 'network-error'
      return { ok: false, error: this.#lastError }
    }
    const detail: unknown = await response.json().catch(() => undefined)
    if (this.#disposed) return { ok: false, error: 'aborted' }
    if (response.ok && typeof detail === 'object' && detail !== null && (detail as { ok?: unknown }).ok === true) {
      const reply = detail as { readToken?: unknown; readTokenExpiresAt?: unknown }
      if (typeof reply.readToken === 'string' && reply.readToken !== '') {
        this.#readToken = reply.readToken
        this.#readTokenExpiresAt = typeof reply.readTokenExpiresAt === 'number' && Number.isFinite(reply.readTokenExpiresAt)
          ? reply.readTokenExpiresAt
          : now + RENDEZVOUS_READ_TOKEN_TTL_MS
      } else if (typeof reply.readTokenExpiresAt === 'number' && Number.isFinite(reply.readTokenExpiresAt)) {
        this.#readTokenExpiresAt = reply.readTokenExpiresAt
      }
      this.#failures = 0
      this.#retryAfterMs = 0
      this.#lastError = undefined
      this.#lastPublishedGeneration = bundle.generation
      return { ok: true, status: response.status, generation: bundle.generation }
    }
    const error = errorCodeOf(detail, response.status)
    if (response.status === 401) {
      this.#readToken = undefined
      this.#readTokenExpiresAt = undefined
    }
    if (response.status === 403 && (error === 'lease-stale' || error === 'auth-failed')) {
      this.#leaseClaimed = false
      this.#leaseClaimedAt = 0
      this.#readToken = undefined
      this.#readTokenExpiresAt = undefined
    }
    this.#failures += 1
    this.#lastError = error
    const retry = typeof detail === 'object' && detail !== null ? (detail as { retryAfterMs?: unknown }).retryAfterMs : undefined
    this.#retryAfterMs = typeof retry === 'number' && Number.isFinite(retry) && retry > 0 ? Math.min(retry, 60_000) : 0
    return { ok: false, status: response.status, error, generation: bundle.generation }
  }
}

function isTransportBundleShape(value: unknown): value is TransportBundle {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Record<string, unknown>
  const spki = typeof record.hostPublicKey === 'string' ? base64UrlDecode(record.hostPublicKey) : undefined
  return typeof record.hostIdentity === 'string'
    && record.hostIdentity.length === 43
    && spki !== undefined
    && createHash('sha256').update(spki).digest('base64url') === record.hostIdentity
    && typeof record.sig === 'string'
    && base64UrlDecode(record.sig)?.length === 64
    && Array.isArray(record.candidates)
}
