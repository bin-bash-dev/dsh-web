import { randomBytes } from 'node:crypto'
import http from 'node:http'
import https from 'node:https'
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'
import type { Duplex } from 'node:stream'
import { base64UrlEncode } from '../core/crypto.ts'
import { WS_PATH } from '../core/protocol.ts'
import type { BridgeHub } from '../core/hub.ts'
import type { DeviceRoster } from '../core/devices.ts'
import {
  CAP_TRANSPORT_P2P,
  TRANSPORT_BUNDLE_REFRESH_MS,
  TRANSPORT_BUNDLE_TTL_MS,
  TRANSPORT_BUNDLE_VERSION,
  TRANSPORT_MAX_CANDIDATES,
  hostCandidateForOrigin,
  type TransportBundle,
  type TransportCandidate,
} from '../core/transport.ts'
import { isUnadvertisableInterface } from './lan.ts'
import { createBridgeUpgradeHandler, refuseUpgrade } from './websocket.ts'
import { loadOrCreateTransportSigner, signTransportBundle, type TransportSigner } from './transport-identity.ts'
import { MdnsResponder, type MdnsResponderOptions } from './mdns.ts'
import { NAT_PROBE_PATH_PREFIX, NatPortMappingController, type HostNatOptions } from './nat-connectivity.ts'
import { UdpDiagnosticsRunner, type HostUdpDiagnosticsOptions, type UdpDiagnosticsSnapshot } from './udp-diagnostics.ts'

export const NAT_PROBE_TOKEN_TTL_MS = 30_000
const MAX_PENDING_PROBE_TOKENS = 32

export interface HostTransportGatewayOptions {
  readonly hub: BridgeHub
  readonly roster: DeviceRoster
  readonly log: (message: string) => void
  readonly keyFile: string
  readonly bindHost?: string
  readonly port?: number
  readonly tls?: { readonly key: string | Buffer; readonly cert: string | Buffer }
  readonly publicOrigins?: readonly string[]
  readonly interfaces?: () => NodeJS.Dict<NetworkInterfaceInfo[]>
  readonly now?: () => number
  readonly randomBytes?: (size: number) => Buffer
  readonly mdns?: boolean
  readonly mdnsOptions?: Omit<MdnsResponderOptions, 'port' | 'hostIdentity' | 'bootId'>
  readonly nat?: HostNatOptions
  readonly udpDiagnostics?: HostUdpDiagnosticsOptions
}

export interface HostTransportStarted {
  readonly port: number
  readonly scheme: 'ws' | 'wss'
}

export interface HostCandidateSource {
  readonly scheme: 'ws' | 'wss'
  readonly port: number
  readonly bindHost: string
  readonly publicOrigins?: readonly string[]
  readonly interfaces: () => NodeJS.Dict<NetworkInterfaceInfo[]>
}

export function isWildcardBindHost(bindHost: string): boolean {
  const bare = bindHost.trim().replace(/^\[|\]$/g, '').toLowerCase()
  return bare === '0.0.0.0' || bare === '::' || bare === '0:0:0:0:0:0:0:0'
}

export function hostCandidatesForBind(source: HostCandidateSource): TransportCandidate[] {
  if (source.port < 1) return []
  const byId = new Map<string, TransportCandidate>()
  const add = (origin: string): void => {
    const candidate = hostCandidateForOrigin(origin)
    if (candidate !== undefined && !byId.has(candidate.candidateId)) byId.set(candidate.candidateId, candidate)
  }
  const bindHost = source.bindHost.trim().replace(/^\[|\]$/g, '')
  if (isWildcardBindHost(bindHost)) {
    for (const [name, entries] of Object.entries(source.interfaces())) {
      if (isUnadvertisableInterface(name)) continue
      for (const entry of entries ?? []) {
        if (entry.internal || entry.address.includes('%')) continue
        if (entry.family !== 'IPv4' && entry.family !== 'IPv6') continue
        const host = entry.family === 'IPv4' ? entry.address : `[${entry.address}]`
        add(`${source.scheme}://${host}:${String(source.port)}`)
      }
    }
  } else if (bindHost !== '') {
    const host = bindHost.includes(':') ? `[${bindHost}]` : bindHost
    add(`${source.scheme}://${host}:${String(source.port)}`)
  }
  for (const origin of source.publicOrigins ?? []) add(origin)
  return [...byId.values()]
    .sort((left, right) => left.origin < right.origin ? -1 : left.origin > right.origin ? 1 : 0)
    .slice(0, TRANSPORT_MAX_CANDIDATES)
}

const NOT_FOUND_BODY = '{"error":"not-found"}'

function pathOf(requestUrl: string | undefined): string {
  const url = requestUrl ?? ''
  const query = url.indexOf('?')
  return query === -1 ? url : url.slice(0, query)
}

export class HostTransportGateway {
  readonly #options: HostTransportGatewayOptions
  readonly #now: () => number
  readonly #random: (size: number) => Buffer
  #server: http.Server | https.Server | undefined
  #sockets = new Set<Duplex>()
  #signer: TransportSigner | undefined
  #bootId = ''
  #generation = 0
  #bundle: TransportBundle | undefined
  #candidateKey = ''
  #port: number | undefined
  #listening = false
  #epoch = 0
  #starting: Promise<HostTransportStarted> | undefined
  #mdns: MdnsResponder | undefined
  #nat: NatPortMappingController | undefined
  #udpDiagnostics: UdpDiagnosticsRunner | undefined
  readonly #probeTokens = new Map<string, number>()

  constructor(options: HostTransportGatewayOptions) {
    this.#options = options
    this.#now = options.now ?? (() => Date.now())
    this.#random = options.randomBytes ?? randomBytes
  }

  get port(): number | undefined {
    return this.#listening ? this.#port : undefined
  }

  get tls(): boolean {
    return this.#options.tls !== undefined
  }

  get bootId(): string | undefined {
    return this.#listening ? this.#bootId : undefined
  }

  get hostIdentity(): string | undefined {
    return this.#listening ? this.#signer?.hostIdentity : undefined
  }

  get hostPublicKey(): string | undefined {
    return this.#listening ? this.#signer?.hostPublicKey : undefined
  }

  get generation(): number {
    return this.#bundle?.generation ?? 0
  }

  available(): boolean {
    return this.#listening && this.#server?.listening === true && this.#signer !== undefined
  }

  start(): Promise<HostTransportStarted> {
    if (this.available() && this.#port !== undefined) {
      return Promise.resolve({ port: this.#port, scheme: this.tls ? 'wss' : 'ws' })
    }
    if (this.#starting !== undefined) return this.#starting
    let pending: Promise<HostTransportStarted>
    pending = this.#start().finally(() => {
      if (this.#starting === pending) this.#starting = undefined
    })
    this.#starting = pending
    return pending
  }

  async #start(): Promise<HostTransportStarted> {
    const epoch = this.#epoch
    const signer = loadOrCreateTransportSigner(this.#options.keyFile)
    const onHttp = (req: http.IncomingMessage, res: http.ServerResponse): void => { this.#handleHttp(req, res) }
    const server = this.#options.tls === undefined
      ? http.createServer(onHttp)
      : https.createServer({ key: this.#options.tls.key, cert: this.#options.tls.cert }, onHttp)
    const sockets = new Set<Duplex>()
    const track = (socket: Duplex): void => {
      if (sockets.has(socket)) return
      sockets.add(socket)
      socket.on('error', () => {})
      socket.once('close', () => { sockets.delete(socket) })
    }
    const handler = createBridgeUpgradeHandler(this.#options.hub, this.#options.roster, this.#options.log)
    server.on('connection', track)
    server.on('upgrade', (req, socket: Duplex, head: Buffer) => {
      track(socket)
      const path = pathOf(req.url)
      if (path !== WS_PATH) {
        refuseUpgrade(socket, 404, 'Not Found')
        return
      }
      if ((req.method ?? 'GET') !== 'GET') {
        refuseUpgrade(socket, 400, 'Bad Request')
        return
      }
      void handler(req, socket, head).catch(() => {
        socket.destroy()
      })
    })
    const bindHost = this.#options.bindHost ?? '0.0.0.0'
    const port = this.#options.port ?? 0
    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error): void => { reject(error) }
      server.once('error', onError)
      server.listen(port, bindHost, () => {
        server.off('error', onError)
        resolve()
      })
    }).catch(error => {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      server.close()
      throw error
    })
    if (epoch !== this.#epoch) {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      server.close()
      throw new Error('host transport start cancelled by stop')
    }
    server.on('error', error => {
      this.#options.log('host transport server error: ' + (error instanceof Error ? error.message : String(error)))
    })
    const address = server.address()
    if (address === null || typeof address === 'string') {
      server.close()
      throw new Error('host transport server did not bind a TCP port')
    }
    this.#server = server
    this.#sockets = sockets
    this.#port = address.port
    this.#signer = signer
    this.#bootId = base64UrlEncode(this.#random(16))
    this.#generation = 0
    this.#bundle = undefined
    this.#candidateKey = ''
    this.#listening = true
    this.#startDiscovery(epoch, signer, address.port)
    const initial = this.bundle(true)
    this.#options.log(`host transport listening on ${this.tls ? 'wss' : 'ws'} port ${String(address.port)} with ${String(initial?.candidates.length ?? 0)} candidates`)
    return { port: address.port, scheme: this.tls ? 'wss' : 'ws' }
  }

  bundle(forceFresh = false): TransportBundle | undefined {
    if (!this.available() || this.#signer === undefined || this.#port === undefined) return undefined
    const now = this.#now()
    const candidates = this.#candidates()
    const capabilities = [CAP_TRANSPORT_P2P]
    const key = JSON.stringify({ candidates, capabilities })
    const cached = this.#bundle
    const sameDirectory = cached !== undefined && this.#candidateKey === key
    if (sameDirectory && !forceFresh
      && now - cached.issuedAt < TRANSPORT_BUNDLE_REFRESH_MS && now < cached.expiresAt) {
      return cached
    }
    const nextGeneration = sameDirectory && cached !== undefined
      ? cached.generation
      : (cached?.generation ?? this.#generation) + 1
    this.#generation = nextGeneration
    this.#bundle = signTransportBundle(this.#signer, {
      version: TRANSPORT_BUNDLE_VERSION,
      hostIdentity: this.#signer.hostIdentity,
      hostPublicKey: this.#signer.hostPublicKey,
      bootId: this.#bootId,
      generation: nextGeneration,
      issuedAt: now,
      expiresAt: now + TRANSPORT_BUNDLE_TTL_MS,
      capabilities,
      candidates,
      nonce: base64UrlEncode(this.#random(16)),
    })
    this.#candidateKey = key
    return this.#bundle
  }

  #candidates(): TransportCandidate[] {
    const port = this.#port
    if (port === undefined || port < 1) return []
    const base = hostCandidatesForBind({
      scheme: this.tls ? 'wss' : 'ws',
      port,
      bindHost: this.#options.bindHost ?? '0.0.0.0',
      publicOrigins: this.#options.publicOrigins ?? [],
      interfaces: this.#options.interfaces ?? networkInterfaces,
    })
    const extra = this.#nat?.extraCandidates() ?? []
    if (extra.length === 0) return base
    const byId = new Map<string, TransportCandidate>()
    for (const candidate of [...base, ...extra]) {
      if (!byId.has(candidate.candidateId)) byId.set(candidate.candidateId, candidate)
    }
    return [...byId.values()].slice(0, TRANSPORT_MAX_CANDIDATES)
  }

  udpDiagnosticsSnapshot(): UdpDiagnosticsSnapshot | undefined {
    return this.#udpDiagnostics?.snapshot()
  }

  #startDiscovery(epoch: number, signer: TransportSigner, port: number): void {
    if (epoch !== this.#epoch || !this.available()) return
    if (this.#options.mdns === true) {
      try {
        const extra = this.#options.mdnsOptions
        const responder = new MdnsResponder({
          ...extra,
          port,
          bindHost: extra?.bindHost ?? this.#options.bindHost ?? '0.0.0.0',
          hostIdentity: signer.hostIdentity,
          bootId: this.#bootId,
          log: extra?.log ?? this.#options.log,
        })
        this.#mdns = responder
        responder.start()
      } catch (error) {
        this.#mdns?.stop()
        this.#mdns = undefined
        this.#options.log('mDNS responder failed to start: ' + (error instanceof Error ? error.message : String(error)))
      }
    }
    if (this.#options.nat?.enabled === true) {
      try {
        const nat = new NatPortMappingController(this.#options.nat, {
          isTls: () => this.available() && this.tls,
          getPort: () => this.port,
          issueProbeToken: () => this.#issueProbeToken(),
          log: this.#options.log,
        })
        this.#nat = nat
        nat.start()
      } catch (error) {
        this.#nat?.stop()
        this.#nat = undefined
        this.#options.log('NAT port mapping failed to start: ' + (error instanceof Error ? error.message : String(error)))
      }
    }
    if (this.#options.udpDiagnostics?.enabled === true) {
      try {
        const udp = new UdpDiagnosticsRunner(this.#options.udpDiagnostics, this.#options.log)
        this.#udpDiagnostics = udp
        udp.start()
      } catch (error) {
        this.#udpDiagnostics?.stop()
        this.#udpDiagnostics = undefined
        this.#options.log('UDP diagnostics failed to start: ' + (error instanceof Error ? error.message : String(error)))
      }
    }
  }

  #stopDiscovery(): void {
    this.#mdns?.stop()
    this.#mdns = undefined
    this.#nat?.stop()
    this.#nat = undefined
    this.#udpDiagnostics?.stop()
    this.#udpDiagnostics = undefined
    this.#probeTokens.clear()
  }

  #issueProbeToken(): string {
    const now = this.#now()
    for (const [token, expiresAt] of this.#probeTokens) {
      if (expiresAt <= now) this.#probeTokens.delete(token)
    }
    while (this.#probeTokens.size >= MAX_PENDING_PROBE_TOKENS) {
      const oldest = this.#probeTokens.keys().next().value
      if (oldest === undefined) break
      this.#probeTokens.delete(oldest)
    }
    const token = base64UrlEncode(this.#random(24))
    this.#probeTokens.set(token, now + NAT_PROBE_TOKEN_TTL_MS)
    return token
  }

  #handleHttp(req: http.IncomingMessage, res: http.ServerResponse): void {
    if (req.method === 'GET' && this.#probeTokens.size > 0) {
      const pathname = pathOf(req.url)
      if (pathname.startsWith(NAT_PROBE_PATH_PREFIX)) {
        const token = pathname.slice(NAT_PROBE_PATH_PREFIX.length)
        const expiresAt = token === '' ? undefined : this.#probeTokens.get(token)
        if (expiresAt !== undefined) {
          this.#probeTokens.delete(token)
          if (expiresAt > this.#now()) {
            const body = Buffer.from('{"ok":true}', 'utf8')
            res.writeHead(200, {
              'content-type': 'application/json',
              'content-length': String(body.byteLength),
              'cache-control': 'no-store',
              connection: 'close',
            })
            res.end(body)
            return
          }
        }
      }
    }
    this.#refuseHttp(res)
  }

  #refuseHttp(res: http.ServerResponse): void {
    const body = Buffer.from(NOT_FOUND_BODY, 'utf8')
    res.writeHead(404, {
      'content-type': 'application/json',
      'content-length': String(body.byteLength),
      'cache-control': 'no-store',
      connection: 'close',
    })
    res.end(body)
  }

  stop(): void {
    this.#epoch += 1
    this.#listening = false
    this.#stopDiscovery()
    this.#starting = undefined
    this.#bundle = undefined
    this.#candidateKey = ''
    this.#port = undefined
    const server = this.#server
    this.#server = undefined
    if (server !== undefined) {
      server.close()
      server.closeIdleConnections?.()
    }
    for (const socket of this.#sockets) socket.destroy()
    this.#sockets.clear()
  }
}
