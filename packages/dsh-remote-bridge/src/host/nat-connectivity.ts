import http from 'node:http'
import https from 'node:https'
import { isIP } from 'node:net'
import { hostCandidateForOrigin, isPublishableDirectAddress, type TransportCandidate } from '../core/transport.ts'
import { NatMappingManager, type MappingLease, type NatMappingManagerOptions, type NatMappingProtocol } from './nat-mapping.ts'

export const GO_OBSERVED_PATH = '/v1/relay/observed'
export const NAT_PROBE_PATH_PREFIX = '/.well-known/whale-nat-probe/'

export interface HttpStatusBody {
  readonly statusCode: number
  readonly body: string
}

export function goObservedUrlFromControlUrl(controlUrl: string | undefined): string | undefined {
  const trimmed = controlUrl?.trim()
  if (trimmed === undefined || trimmed === '') return undefined
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    return undefined
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]' || url.hostname === '::1'))) {
    return undefined
  }
  url.search = ''
  url.hash = ''
  const marker = '/v1/relay'
  const index = url.pathname.indexOf(marker)
  if (index !== -1) {
    url.pathname = url.pathname.slice(0, index + marker.length) + '/observed'
  } else {
    url.pathname = GO_OBSERVED_PATH
  }
  return url.toString()
}

export function parseGoObservedPayload(body: string): { ip: string; port: number } | undefined {
  if (body.length > 16 * 1024) return undefined
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return undefined
  }
  if (typeof parsed !== 'object' || parsed === null) return undefined
  const observed = (parsed as { observed?: unknown }).observed
  if (typeof observed !== 'object' || observed === null) return undefined
  const ip = (observed as { ip?: unknown }).ip
  const port = (observed as { port?: unknown }).port
  if (typeof ip !== 'string' || isIP(ip) === 0) return undefined
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65_535) return undefined
  return { ip, port }
}

export async function requestGoObserved(
  url: string,
  timeoutMs: number,
  httpGet?: (url: string, timeoutMs: number) => Promise<HttpStatusBody>,
): Promise<{ ip: string; port: number } | undefined> {
  const getter = httpGet ?? defaultHttpGet
  try {
    const response = await getter(url, timeoutMs)
    if (response.statusCode !== 200) return undefined
    return parseGoObservedPayload(response.body)
  } catch {
    return undefined
  }
}

function defaultHttpGet(urlText: string, timeoutMs: number): Promise<HttpStatusBody> {
  return new Promise<HttpStatusBody>((resolve, reject) => {
    const target = new URL(urlText)
    const transport = target.protocol === 'https:' ? https : http
    const request = transport.get({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port === '' ? undefined : Number(target.port),
      path: target.pathname,
      headers: { accept: 'application/json', 'cache-control': 'no-store', connection: 'close' },
      timeout: timeoutMs,
    }, (response) => {
      const chunks: Buffer[] = []
      let size = 0
      response.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > 16 * 1024) {
          response.destroy()
          reject(new Error('observation body too large'))
          return
        }
        chunks.push(chunk)
      })
      response.once('end', () => {
        resolve({ statusCode: response.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
      })
      response.once('error', reject)
    })
    request.on('timeout', () => { request.destroy(new Error('observation request timed out')) })
    request.once('error', reject)
  })
}

export function defaultNatProbeHttpStatus(input: { readonly host: string; readonly port: number; readonly path: string; readonly timeoutMs: number }): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const request = https.request({
      host: input.host,
      port: input.port,
      path: input.path,
      method: 'GET',
      servername: isIP(input.host) === 0 ? input.host : undefined,
      rejectUnauthorized: false,
      headers: { accept: 'application/json', connection: 'close' },
      timeout: input.timeoutMs,
    }, (response) => {
      const status = response.statusCode ?? 0
      response.resume()
      response.once('end', () => { resolve(status) })
      response.once('error', reject)
    })
    request.on('timeout', () => { request.destroy(new Error('nat probe timed out')) })
    request.once('error', reject)
    request.end()
  })
}

export interface HostNatOptions {
  readonly enabled: boolean
  readonly protocols?: readonly NatMappingProtocol[]
  readonly externalPort?: number
  readonly lifetimeSeconds?: number
  readonly observedUrl?: string
  readonly requestTimeoutMs?: number
  readonly refreshIntervalMs?: number
  readonly createManager?: (options: NatMappingManagerOptions) => NatMappingManager
  readonly verifyExternal?: (lease: MappingLease) => Promise<boolean>
  readonly probeHttpStatus?: (input: { readonly host: string; readonly port: number; readonly path: string; readonly timeoutMs: number }) => Promise<number>
  readonly queryObserved?: (url: string, timeoutMs: number) => Promise<{ ip: string; port: number } | undefined>
}

export interface NatControllerDeps {
  readonly isTls: () => boolean
  readonly getPort: () => number | undefined
  readonly issueProbeToken: () => string
  readonly log: (message: string) => void
}

export class NatPortMappingController {
  readonly #options: HostNatOptions
  readonly #deps: NatControllerDeps
  readonly #manager: NatMappingManager
  readonly #verifyExternal: (lease: MappingLease) => Promise<boolean>
  #lease: MappingLease | undefined
  #started = false
  #closed = false
  #inFlight: Promise<void> | undefined
  #refreshTimer: ReturnType<typeof setInterval> | undefined

  constructor(options: HostNatOptions, deps: NatControllerDeps) {
    this.#options = options
    this.#deps = deps
    const timeoutMs = options.requestTimeoutMs !== undefined && options.requestTimeoutMs >= 500 && options.requestTimeoutMs <= 60_000
      ? options.requestTimeoutMs
      : 5_000
    const protocols = (options.protocols ?? ['upnp', 'nat-pmp', 'pcp']).filter((item): item is NatMappingProtocol => item === 'upnp' || item === 'nat-pmp' || item === 'pcp')
    this.#verifyExternal = options.verifyExternal ?? (lease => this.#defaultVerifyExternal(lease, timeoutMs))
    const factory = options.createManager ?? ((managerOptions: NatMappingManagerOptions) => new NatMappingManager(managerOptions))
    this.#manager = factory({
      protocols: protocols.length > 0 ? protocols : ['upnp'],
      description: 'Whale Remote direct listener',
      requestTimeoutMs: timeoutMs,
      verifyExternal: this.#verifyExternal,
    })
  }

  get activeLease(): MappingLease | undefined {
    return this.#lease === undefined ? undefined : { ...this.#lease }
  }

  start(): boolean {
    if (this.#started || this.#closed) return this.#started && !this.#closed
    if (!this.#options.enabled) return false
    if (!this.#deps.isTls()) {
      this.#deps.log('nat port mapping skipped: direct listener has no TLS, so WAN wss candidates cannot be published')
      return false
    }
    this.#started = true
    void this.refreshNow().catch(() => undefined)
    const interval = this.#options.refreshIntervalMs ?? 60_000
    if (interval > 0) {
      this.#refreshTimer = setInterval(() => {
        void this.refreshNow().catch(() => undefined)
      }, interval)
      this.#refreshTimer.unref?.()
    }
    return true
  }

  refreshNow(): Promise<void> {
    if (this.#closed || !this.#options.enabled || !this.#deps.isTls()) return Promise.resolve()
    if (this.#inFlight !== undefined) return this.#inFlight
    const pending = this.#refreshOnce().finally(() => {
      if (this.#inFlight === pending) this.#inFlight = undefined
    })
    this.#inFlight = pending
    return pending
  }

  async #refreshOnce(): Promise<void> {
    if (this.#closed) return
    const internalPort = this.#deps.getPort()
    if (internalPort === undefined || internalPort < 1) return
    if (this.#lease !== undefined) {
      const endpoint = this.#manager.publishableEndpoint(this.#lease)
      if (endpoint !== null && this.#lease.internalPort === internalPort) return
    }
    try {
      const request = {
        internalPort,
        externalPort: this.#options.externalPort ?? internalPort,
        transportProtocol: 'TCP' as const,
        ...(this.#options.lifetimeSeconds !== undefined ? { lifetimeSeconds: this.#options.lifetimeSeconds } : {}),
      }
      const lease = await this.#manager.mapAndVerify(request, this.#verifyExternal)
      if (this.#closed || !this.#deps.isTls()) {
        await this.#manager.revoke(lease).catch(() => undefined)
        return
      }
      this.#lease = lease
    } catch (error) {
      if (this.#lease !== undefined && this.#manager.publishableEndpoint(this.#lease) === null) this.#lease = undefined
      const code = error !== null && typeof error === 'object' && 'code' in error ? String((error as { code?: unknown }).code) : 'error'
      this.#deps.log('nat port mapping did not yield a verified publishable endpoint: ' + code.slice(0, 40))
    }
  }

  async #defaultVerifyExternal(lease: MappingLease, timeoutMs: number): Promise<boolean> {
    const probe = this.#options.probeHttpStatus ?? defaultNatProbeHttpStatus
    const probeTimeout = Math.min(4_000, timeoutMs)
    const loopbackCheck = (async (): Promise<boolean> => {
      try {
        const token = this.#deps.issueProbeToken()
        const status = await probe({ host: lease.externalAddress, port: lease.externalPort, path: NAT_PROBE_PATH_PREFIX + token, timeoutMs: probeTimeout })
        return status === 200
      } catch {
        return false
      }
    })()
    const observedUrl = this.#options.observedUrl
    const observedCheck = observedUrl === undefined
      ? Promise.resolve<{ ip: string; port: number } | undefined>(undefined)
      : (async () => {
          if (this.#options.queryObserved !== undefined) return this.#options.queryObserved(observedUrl, probeTimeout)
          return requestGoObserved(observedUrl, probeTimeout)
        })().catch(() => undefined)
    const [loopbackOk, observed] = await Promise.all([loopbackCheck, observedCheck])
    if (!loopbackOk) return false
    if (observed !== undefined && isPublishableDirectAddress('ipv4', observed.ip) && observed.ip !== lease.externalAddress) return false
    return true
  }

  extraCandidates(): TransportCandidate[] {
    if (this.#closed || !this.#options.enabled || !this.#deps.isTls()) return []
    const lease = this.#lease
    if (lease === undefined) return []
    const internalPort = this.#deps.getPort()
    if (internalPort === undefined || lease.internalPort !== internalPort) return []
    const endpoint = this.#manager.publishableEndpoint(lease)
    if (endpoint === null) {
      void this.refreshNow().catch(() => undefined)
      return []
    }
    const origin = `wss://${endpoint.host}:${String(endpoint.port)}`
    const candidate = hostCandidateForOrigin(origin)
    if (candidate === undefined || candidate.tier !== 1 || candidate.candidateType !== 'host' || candidate.transport !== 'tcp' || candidate.carrier !== 'websocket') {
      return []
    }
    return [candidate]
  }

  stop(): void {
    if (this.#closed) return
    this.#closed = true
    if (this.#refreshTimer !== undefined) {
      clearInterval(this.#refreshTimer)
      this.#refreshTimer = undefined
    }
    this.#lease = undefined
    void this.#manager.revokeAll().catch(() => undefined)
    this.#manager.close()
  }
}
