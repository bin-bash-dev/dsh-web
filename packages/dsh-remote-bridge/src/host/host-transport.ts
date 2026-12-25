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
}

export interface HostTransportStarted {
  readonly port: number
  readonly scheme: 'ws' | 'wss'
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
  readonly #sockets = new Set<Duplex>()
  #signer: TransportSigner | undefined
  #bootId = ''
  #generation = 0
  #bundle: TransportBundle | undefined
  #candidateKey = ''
  #port: number | undefined
  #listening = false
  #epoch = 0
  #starting: Promise<HostTransportStarted> | undefined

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
    this.#starting ??= this.#start().catch(error => {
      this.#starting = undefined
      throw error
    })
    return this.#starting
  }

  async #start(): Promise<HostTransportStarted> {
    const epoch = this.#epoch
    const signer = loadOrCreateTransportSigner(this.#options.keyFile)
    const server = this.#options.tls === undefined
      ? http.createServer((_req, res) => { this.#refuseHttp(res) })
      : https.createServer({ key: this.#options.tls.key, cert: this.#options.tls.cert }, (_req, res) => { this.#refuseHttp(res) })
    const handler = createBridgeUpgradeHandler(this.#options.hub, this.#options.roster, this.#options.log)
    server.on('connection', socket => this.#track(socket))
    server.on('upgrade', (req, socket: Duplex, head: Buffer) => {
      this.#track(socket)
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
      for (const socket of this.#sockets) socket.destroy()
      this.#sockets.clear()
      server.close()
      throw error
    })
    if (epoch !== this.#epoch) {
      for (const socket of this.#sockets) socket.destroy()
      this.#sockets.clear()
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
    this.#port = address.port
    this.#signer = signer
    this.#bootId = base64UrlEncode(this.#random(16))
    this.#generation = 0
    this.#bundle = undefined
    this.#candidateKey = ''
    this.#listening = true
    const initial = this.bundle(true)
    this.#options.log(`host transport listening on ${this.tls ? 'wss' : 'ws'} port ${String(address.port)} with ${String(initial?.candidates.length ?? 0)} candidates`)
    return { port: address.port, scheme: this.tls ? 'wss' : 'ws' }
  }

  bundle(forceFresh = false): TransportBundle | undefined {
    if (!this.available() || this.#signer === undefined || this.#port === undefined) return undefined
    const now = this.#now()
    const candidates = this.#candidates()
    const key = JSON.stringify(candidates)
    const cached = this.#bundle
    if (!forceFresh && cached !== undefined && this.#candidateKey === key
      && now - cached.issuedAt < TRANSPORT_BUNDLE_REFRESH_MS && now < cached.expiresAt) {
      return cached
    }
    const nextGeneration = (cached?.generation ?? this.#generation) + 1
    this.#generation = nextGeneration
    this.#bundle = signTransportBundle(this.#signer, {
      version: TRANSPORT_BUNDLE_VERSION,
      hostIdentity: this.#signer.hostIdentity,
      hostPublicKey: this.#signer.hostPublicKey,
      bootId: this.#bootId,
      generation: nextGeneration,
      issuedAt: now,
      expiresAt: now + TRANSPORT_BUNDLE_TTL_MS,
      capabilities: [CAP_TRANSPORT_P2P],
      candidates,
      nonce: base64UrlEncode(this.#random(16)),
    })
    this.#candidateKey = key
    return this.#bundle
  }

  #candidates(): TransportCandidate[] {
    const port = this.#port
    if (port === undefined || port < 1) return []
    const scheme = this.tls ? 'wss' : 'ws'
    const byId = new Map<string, TransportCandidate>()
    const add = (origin: string): void => {
      const candidate = hostCandidateForOrigin(origin)
      if (candidate !== undefined && !byId.has(candidate.candidateId)) byId.set(candidate.candidateId, candidate)
    }
    const interfaces = (this.#options.interfaces ?? networkInterfaces)()
    for (const [name, entries] of Object.entries(interfaces)) {
      if (isUnadvertisableInterface(name)) continue
      for (const entry of entries ?? []) {
        if (entry.internal || entry.address.includes('%')) continue
        if (entry.family !== 'IPv4' && entry.family !== 'IPv6') continue
        const host = entry.family === 'IPv4' ? entry.address : `[${entry.address}]`
        add(`${scheme}://${host}:${String(port)}`)
      }
    }
    for (const origin of this.#options.publicOrigins ?? []) add(origin)
    return [...byId.values()]
      .sort((left, right) => left.origin < right.origin ? -1 : left.origin > right.origin ? 1 : 0)
      .slice(0, TRANSPORT_MAX_CANDIDATES)
  }

  #track(socket: Duplex): void {
    this.#sockets.add(socket)
    socket.on('error', () => {})
    socket.once('close', () => { this.#sockets.delete(socket) })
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
