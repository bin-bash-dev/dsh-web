import { randomBytes } from 'node:crypto'
import { createSocket, type RemoteInfo, type Socket, type SocketType } from 'node:dgram'

export const STUN_MAGIC_COOKIE = 0x2112a442
export const STUN_HEADER_BYTES = 20
export const STUN_TRANSACTION_ID_BYTES = 12
export const STUN_BINDING_REQUEST = 0x0001
export const STUN_BINDING_SUCCESS_RESPONSE = 0x0101
export const STUN_BINDING_ERROR_RESPONSE = 0x0111
export const STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020
export const STUN_ATTR_FINGERPRINT = 0x8028

export const UDP_PUNCH_COOKIE_BYTES = 32
export const UDP_PUNCH_PACKET_BYTES = 40
export const UDP_PUNCH_CHECK = 1
export const UDP_PUNCH_ECHO = 2
export const UDP_PUNCH_MAGIC = Buffer.from('WHLP', 'ascii')
export const UDP_PUNCH_DEFAULT_KEEPALIVE_MS = 25_000

// Experimental UDP STUN/hole-punching primitives never advertise QUIC or NAT-punch capabilities.
export const UDP_PUNCH_CAPABILITIES: readonly string[] = Object.freeze([])

export interface StunEndpoint {
  readonly address: string
  readonly port: number
  readonly family: 'ipv4' | 'ipv6'
}

export interface StunAttribute {
  readonly type: number
  readonly value: Buffer
}

export interface ParsedStunMessage {
  readonly type: number
  readonly transactionId: Buffer
  readonly attributes: readonly StunAttribute[]
  readonly mappedAddress?: StunEndpoint
  readonly hasFingerprint: boolean
  readonly fingerprintValid: boolean
}

export interface ParseStunOptions {
  readonly requireFingerprint?: boolean
}

export interface StunServerTarget {
  readonly address: string
  readonly port: number
}

export interface StunBindingResult {
  readonly mappedAddress: StunEndpoint
  readonly transactionId: Buffer
  readonly rttMs: number
  readonly source: { readonly address: string; readonly port: number }
}

export interface QueryStunOptions {
  readonly timeoutMs?: number
  readonly transactionId?: Buffer
  readonly requireFingerprint?: boolean
  readonly signal?: AbortSignal
}

export type StunErrorCode = 'stun-timeout' | 'stun-cancelled' | 'stun-socket-closed' | 'stun-error-response'

export class StunQueryError extends Error {
  readonly code: StunErrorCode

  constructor(code: StunErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'StunQueryError'
    this.code = code
  }
}

export interface SharedUdpStats {
  readonly stunRequestsReceived: number
  readonly stunResponsesSent: number
  readonly stunResponsesMatched: number
  readonly stunResponsesUnmatched: number
  readonly invalidStunDropped: number
  readonly punchPacketsReceived: number
  readonly businessPacketsReceived: number
}

export type BusinessDatagramListener = (packet: Buffer, rinfo: RemoteInfo) => void
export type PunchMessageListener = (message: ParsedPunchPacket, rinfo: RemoteInfo) => void

export interface SharedUdpSocketOptions {
  readonly socket?: Socket
  readonly type?: SocketType
  readonly bindAddress?: string
  readonly bindPort?: number
  readonly respondToBindingRequests?: boolean
  readonly maxStunPacketBytes?: number
  readonly onSocketError?: (error: Error) => void
}

export type PunchPacketKind = 'check' | 'echo'

export interface ParsedPunchPacket {
  readonly kind: PunchPacketKind
  readonly cookie: Buffer
}

export interface UdpPunchTarget {
  readonly address: string
  readonly port: number
  readonly candidateId?: string
}

export interface UdpPunchOptions {
  readonly timeoutMs?: number
  readonly intervalMs?: number
  readonly generation?: number
  readonly signal?: AbortSignal
}

export type UdpPunchStatus = 'verified' | 'timeout' | 'cancelled'
export type UdpPunchCancelReason = 'cancelled' | 'generation-cancelled' | 'closed' | 'limit' | 'signal'

export interface UdpPunchResult {
  readonly kind: 'udp-punch'
  readonly transport: 'udp'
  readonly experimental: true
  readonly status: UdpPunchStatus
  readonly generation: number
  readonly target: { readonly address: string; readonly port: number }
  readonly candidateId?: string
  readonly reason?: 'timeout' | UdpPunchCancelReason
  readonly verifiedAt?: number
  readonly rttMs?: number
}

export interface VerifiedPunchPair {
  readonly target: { readonly address: string; readonly port: number }
  readonly candidateId?: string
  readonly generation: number
  readonly verifiedAt: number
  readonly lastEchoAt: number
  readonly rttMs: number
}

export interface ObservedNatMapping {
  readonly address: string
  readonly port: number
  readonly family: 'ipv4' | 'ipv6'
  readonly observedAt: number
  readonly stunServer: { readonly address: string; readonly port: number }
  readonly rttMs: number
}

export interface UdpPunchCoordinatorOptions extends SharedUdpSocketOptions {
  readonly shared?: SharedUdpSocket
  readonly generation?: number
  readonly checkIntervalMs?: number
  readonly checkTimeoutMs?: number
  readonly keepAliveIntervalMs?: number
  readonly autoEcho?: boolean
  readonly maxTrackedTargets?: number
}

interface PendingStunQuery {
  readonly transactionId: Buffer
  readonly target: StunServerTarget
  readonly targetIsIpLiteral: boolean
  readonly requireFingerprint: boolean
  readonly startedAt: number
  readonly timer: ReturnType<typeof setTimeout>
  readonly signal?: AbortSignal
  readonly onAbort?: () => void
  readonly resolve: (value: StunBindingResult) => void
  readonly reject: (error: Error) => void
}

interface PunchAttempt {
  readonly key: string
  readonly target: { readonly address: string; readonly port: number }
  readonly candidateId?: string
  readonly cookie: Buffer
  readonly generation: number
  readonly startedAt: number
  readonly intervalMs: number
  readonly signal?: AbortSignal
  onAbort?: () => void
  retransmitTimer?: ReturnType<typeof setTimeout>
  deadlineTimer?: ReturnType<typeof setTimeout>
  settled: boolean
  resolve: (value: UdpPunchResult) => void
  promise: Promise<UdpPunchResult>
}

interface VerifiedPairState {
  key: string
  target: { readonly address: string; readonly port: number }
  candidateId?: string
  generation: number
  verifiedAt: number
  lastEchoAt: number
  rttMs: number
  keepAliveTimer?: ReturnType<typeof setTimeout>
}

interface KeepaliveCookie {
  readonly key: string
  readonly timer: ReturnType<typeof setTimeout>
}

interface RateBucket {
  tokens: number
  updatedAt: number
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : (c >>> 1) >>> 0
    table[n] = c >>> 0
  }
  return table
})()

export function stunCrc32(data: Uint8Array): number {
  let crc = 0xffffffff
  for (let i = 0; i < data.byteLength; i++) crc = (CRC_TABLE[(crc ^ data[i]!) & 0xff]! ^ (crc >>> 8)) >>> 0
  return (crc ^ 0xffffffff) >>> 0
}

function parseIpv4(text: string): Buffer | undefined {
  const parts = text.split('.')
  if (parts.length !== 4) return undefined
  const out = Buffer.alloc(4)
  for (let i = 0; i < 4; i++) {
    const part = parts[i] ?? ''
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return undefined
    const value = Number(part)
    if (value > 255) return undefined
    out[i] = value
  }
  return out
}

function parseHextets(parts: readonly string[]): number[] | undefined {
  const values: number[] = []
  for (const part of parts) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return undefined
    values.push(Number.parseInt(part, 16))
  }
  return values
}

function hextetsToBuffer(values: readonly number[]): Buffer {
  const out = Buffer.alloc(16)
  for (let i = 0; i < 8; i++) out.writeUInt16BE(values[i] ?? 0, i * 2)
  return out
}

function parseIpv6(text: string): Buffer | undefined {
  let value = text
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1)
  if (value.length === 0 || value.includes('%')) return undefined
  if (value.includes('.')) {
    const lastColon = value.lastIndexOf(':')
    if (lastColon === -1) return undefined
    const v4 = parseIpv4(value.slice(lastColon + 1))
    if (v4 === undefined) return undefined
    const h1 = ((v4[0] ?? 0) << 8) | (v4[1] ?? 0)
    const h2 = ((v4[2] ?? 0) << 8) | (v4[3] ?? 0)
    value = value.slice(0, lastColon + 1) + h1.toString(16) + ':' + h2.toString(16)
  }
  const compressions = (value.match(/::/g) ?? []).length
  if (compressions > 1) return undefined
  if (compressions === 1) {
    const parts = value.split('::')
    const leftRaw = parts[0] ?? ''
    const rightRaw = parts[1] ?? ''
    const left = leftRaw === '' ? [] : leftRaw.split(':')
    const right = rightRaw === '' ? [] : rightRaw.split(':')
    if (left.length + right.length >= 8) return undefined
    const leftParsed = parseHextets(left)
    const rightParsed = parseHextets(right)
    if (leftParsed === undefined || rightParsed === undefined) return undefined
    const missing = 8 - leftParsed.length - rightParsed.length
    const zeros = Array.from({ length: missing }, () => 0)
    const all = [...leftParsed, ...zeros, ...rightParsed]
    return hextetsToBuffer(all)
  }
  if (value.startsWith(':') || value.endsWith(':')) return undefined
  const parsed = parseHextets(value.split(':'))
  if (parsed === undefined || parsed.length !== 8) return undefined
  return hextetsToBuffer(parsed)
}

function formatIpv6(bytes: Uint8Array): string {
  const groups: number[] = []
  for (let i = 0; i < 8; i++) groups.push(((bytes[i * 2] ?? 0) << 8) | (bytes[i * 2 + 1] ?? 0))
  let bestStart = -1
  let bestLength = 0
  let currentStart = -1
  let currentLength = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (currentStart === -1) {
        currentStart = i
        currentLength = 1
      } else {
        currentLength++
      }
      if (currentLength > bestLength) {
        bestStart = currentStart
        bestLength = currentLength
      }
    } else {
      currentStart = -1
      currentLength = 0
    }
  }
  const hex = groups.map(group => group.toString(16))
  if (bestLength >= 2) {
    const left = hex.slice(0, bestStart).join(':')
    const right = hex.slice(bestStart + bestLength).join(':')
    return left + '::' + right
  }
  return hex.join(':')
}

export function normalizeStunIp(address: string): string {
  const unwrapped = address.startsWith('[') && address.endsWith(']') ? address.slice(1, -1) : address
  if (parseIpv4(unwrapped) !== undefined) return unwrapped
  const v6 = parseIpv6(unwrapped)
  if (v6 === undefined) return address
  let mapped = true
  for (let i = 0; i < 10; i++) if (v6[i] !== 0) mapped = false
  if (mapped && v6[10] === 0xff && v6[11] === 0xff) return `${v6[12]}.${v6[13]}.${v6[14]}.${v6[15]}`
  return formatIpv6(v6)
}

function isIpLiteral(address: string): boolean {
  const unwrapped = address.startsWith('[') && address.endsWith(']') ? address.slice(1, -1) : address
  return parseIpv4(unwrapped) !== undefined || parseIpv6(unwrapped) !== undefined
}

function endpointKey(address: string, port: number): string {
  const normalized = normalizeStunIp(address)
  return `${parseIpv4(normalized) !== undefined ? '4' : '6'}:${normalized}:${port}`
}

function unrefTimer(timer: ReturnType<typeof setTimeout>): void {
  if (typeof timer === 'object' && timer !== null && 'unref' in timer) timer.unref()
}

export function isStunDatagram(packet: Uint8Array): boolean {
  return packet.byteLength >= STUN_HEADER_BYTES
    && (packet[0]! & 0xc0) === 0
    && packet[4] === 0x21 && packet[5] === 0x12 && packet[6] === 0xa4 && packet[7] === 0x42
}

export function encodeXorMappedAddress(endpoint: { readonly address: string; readonly port: number }, transactionId: Uint8Array): Buffer {
  if (!Number.isInteger(endpoint.port) || endpoint.port < 0 || endpoint.port > 65_535) {
    throw new RangeError('STUN port must be an integer in 0..65535')
  }
  if (transactionId.byteLength !== STUN_TRANSACTION_ID_BYTES) throw new RangeError('STUN transactionId must be 12 bytes')
  const unwrapped = endpoint.address.startsWith('[') && endpoint.address.endsWith(']') ? endpoint.address.slice(1, -1) : endpoint.address
  const v4 = parseIpv4(unwrapped)
  if (v4 !== undefined) {
    const out = Buffer.alloc(8)
    out[1] = 0x01
    out.writeUInt16BE(endpoint.port ^ 0x2112, 2)
    for (let i = 0; i < 4; i++) out[4 + i] = v4[i]! ^ ((STUN_MAGIC_COOKIE >>> ((3 - i) * 8)) & 0xff)
    return out
  }
  const v6 = parseIpv6(unwrapped)
  if (v6 === undefined) throw new TypeError('XOR-MAPPED-ADDRESS requires an IP literal address')
  const out = Buffer.alloc(20)
  out[1] = 0x02
  out.writeUInt16BE(endpoint.port ^ 0x2112, 2)
  const mask = Buffer.alloc(16)
  mask.writeUInt32BE(STUN_MAGIC_COOKIE, 0)
  Buffer.from(transactionId).copy(mask, 4)
  for (let i = 0; i < 16; i++) out[4 + i] = v6[i]! ^ mask[i]!
  return out
}

export function decodeXorMappedAddress(value: Uint8Array, transactionId: Uint8Array): StunEndpoint | undefined {
  if (value.byteLength < 8 || value[0] !== 0 || transactionId.byteLength !== STUN_TRANSACTION_ID_BYTES) return undefined
  const view = new DataView(value.buffer, value.byteOffset, value.byteLength)
  const port = view.getUint16(2) ^ 0x2112
  const family = value[1]
  if (family === 0x01) {
    if (value.byteLength !== 8) return undefined
    const octets = [0, 1, 2, 3].map(i => value[4 + i]! ^ ((STUN_MAGIC_COOKIE >>> ((3 - i) * 8)) & 0xff))
    return { address: octets.join('.'), port, family: 'ipv4' }
  }
  if (family === 0x02) {
    if (value.byteLength !== 20) return undefined
    const raw = Buffer.alloc(16)
    const mask = Buffer.alloc(16)
    mask.writeUInt32BE(STUN_MAGIC_COOKIE, 0)
    Buffer.from(transactionId).copy(mask, 4)
    for (let i = 0; i < 16; i++) raw[i] = value[4 + i]! ^ mask[i]!
    return { address: formatIpv6(raw), port, family: 'ipv6' }
  }
  return undefined
}

function encodeStun(type: number, transactionId: Uint8Array, values: readonly { type: number; value: Buffer }[], fingerprint: boolean): Buffer {
  if (transactionId.byteLength !== STUN_TRANSACTION_ID_BYTES) throw new RangeError('STUN transactionId must be 12 bytes')
  const parts: Buffer[] = []
  for (const attribute of values) {
    const paddedLength = (attribute.value.byteLength + 3) & ~3
    const tlv = Buffer.alloc(4 + paddedLength)
    tlv.writeUInt16BE(attribute.type, 0)
    tlv.writeUInt16BE(attribute.value.byteLength, 2)
    attribute.value.copy(tlv, 4)
    parts.push(tlv)
  }
  const body = Buffer.concat(parts)
  const header = Buffer.alloc(STUN_HEADER_BYTES)
  header.writeUInt16BE(type, 0)
  header.writeUInt16BE(body.byteLength + (fingerprint ? 8 : 0), 2)
  header.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
  Buffer.from(transactionId).copy(header, 8)
  const base = Buffer.concat([header, body])
  if (!fingerprint) return base
  const fp = Buffer.alloc(8)
  fp.writeUInt16BE(STUN_ATTR_FINGERPRINT, 0)
  fp.writeUInt16BE(4, 2)
  fp.writeUInt32BE((stunCrc32(base) ^ 0x5354554e) >>> 0, 4)
  return Buffer.concat([base, fp])
}

export function createStunBindingRequest(transactionId: Uint8Array = randomBytes(STUN_TRANSACTION_ID_BYTES), options?: { readonly fingerprint?: boolean }): Buffer {
  return encodeStun(STUN_BINDING_REQUEST, transactionId, [], options?.fingerprint ?? true)
}

export function createStunBindingResponse(transactionId: Uint8Array, mapped: { readonly address: string; readonly port: number }): Buffer {
  const value = encodeXorMappedAddress(mapped, transactionId)
  return encodeStun(STUN_BINDING_SUCCESS_RESPONSE, transactionId, [{ type: STUN_ATTR_XOR_MAPPED_ADDRESS, value }], true)
}

export function parseStunMessage(packet: Uint8Array, options?: ParseStunOptions): ParsedStunMessage | undefined {
  if (!isStunDatagram(packet)) return undefined
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength)
  const type = view.getUint16(0)
  const bodyLength = view.getUint16(2)
  if ((bodyLength & 3) !== 0 || STUN_HEADER_BYTES + bodyLength !== packet.byteLength) return undefined
  const transactionId = Buffer.from(packet.subarray(8, 20))
  const end = STUN_HEADER_BYTES + bodyLength
  const attributes: StunAttribute[] = []
  let offset = STUN_HEADER_BYTES
  while (offset < end) {
    if (end - offset < 4) return undefined
    const attrType = view.getUint16(offset)
    const attrLength = view.getUint16(offset + 2)
    const padded = (attrLength + 3) & ~3
    if (offset + 4 + padded > end) return undefined
    attributes.push({ type: attrType, value: Buffer.from(packet.subarray(offset + 4, offset + 4 + attrLength)) })
    offset += 4 + padded
  }
  if (offset !== end) return undefined

  let hasFingerprint = false
  let fingerprintValid = false
  const fpIndices = attributes.flatMap((attr, index) => (attr.type === STUN_ATTR_FINGERPRINT ? [index] : []))
  if (fpIndices.length > 1) return undefined
  const fpIndex = fpIndices[0]
  if (fpIndex !== undefined) {
    hasFingerprint = true
    if (fpIndex !== attributes.length - 1 || attributes[fpIndex]!.value.byteLength !== 4) return undefined
    const tlvOffset = end - 8
    const expected = view.getUint32(tlvOffset + 4)
    const actual = (stunCrc32(packet.subarray(0, tlvOffset)) ^ 0x5354554e) >>> 0
    if (expected !== actual) return undefined
    fingerprintValid = true
  }
  if (options?.requireFingerprint && !hasFingerprint) return undefined

  let mappedAddress: StunEndpoint | undefined
  for (const attribute of attributes) {
    if (attribute.type === STUN_ATTR_XOR_MAPPED_ADDRESS) {
      mappedAddress = decodeXorMappedAddress(attribute.value, transactionId)
      if (mappedAddress === undefined) return undefined
      break
    }
  }
  return { type, transactionId, attributes, mappedAddress, hasFingerprint, fingerprintValid }
}

export function encodePunchPacket(kind: PunchPacketKind, cookie: Uint8Array): Buffer {
  if (cookie.byteLength !== UDP_PUNCH_COOKIE_BYTES) throw new RangeError('UDP punch cookie must be 32 bytes')
  const out = Buffer.alloc(UDP_PUNCH_PACKET_BYTES)
  UDP_PUNCH_MAGIC.copy(out, 0)
  out[4] = kind === 'check' ? UDP_PUNCH_CHECK : UDP_PUNCH_ECHO
  out[5] = 1
  Buffer.from(cookie).copy(out, 8)
  return out
}

export function parsePunchPacket(packet: Uint8Array): ParsedPunchPacket | undefined {
  if (packet.byteLength !== UDP_PUNCH_PACKET_BYTES) return undefined
  for (let i = 0; i < 4; i++) if (packet[i] !== UDP_PUNCH_MAGIC[i]) return undefined
  const code = packet[4]
  if ((code !== UDP_PUNCH_CHECK && code !== UDP_PUNCH_ECHO) || packet[5] !== 1 || packet[6] !== 0 || packet[7] !== 0) return undefined
  return { kind: code === UDP_PUNCH_CHECK ? 'check' : 'echo', cookie: Buffer.from(packet.subarray(8, 40)) }
}

export class SharedUdpSocket {
  readonly #socket: Socket
  readonly #bindAddress: string
  readonly #bindPort: number
  readonly #respondToBindingRequests: boolean
  readonly #maxStunPacketBytes: number
  readonly #onSocketError?: (error: Error) => void
  readonly #stunPending = new Map<string, PendingStunQuery>()
  readonly #businessListeners = new Set<BusinessDatagramListener>()
  readonly #punchListeners = new Set<PunchMessageListener>()
  #stats: { -readonly [K in keyof SharedUdpStats]: number } = {
    stunRequestsReceived: 0,
    stunResponsesSent: 0,
    stunResponsesMatched: 0,
    stunResponsesUnmatched: 0,
    invalidStunDropped: 0,
    punchPacketsReceived: 0,
    businessPacketsReceived: 0,
  }
  #bindingPromise?: Promise<{ address: string; port: number }>
  #closed = false

  readonly #handleMessage = (packet: Buffer, rinfo: RemoteInfo): void => {
    if (this.#closed) return
    if (isStunDatagram(packet)) {
      if (packet.byteLength > this.#maxStunPacketBytes) {
        this.#stats.invalidStunDropped++
        return
      }
      const message = parseStunMessage(packet)
      if (message === undefined) {
        this.#stats.invalidStunDropped++
        const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength)
        if ((view.getUint16(0) & 0x0100) !== 0) {
          const txKey = Buffer.from(packet.subarray(8, 20)).toString('hex')
          if (this.#stunPending.has(txKey)) this.#stats.stunResponsesUnmatched++
        }
        return
      }
      if (message.type === STUN_BINDING_REQUEST) {
        this.#stats.stunRequestsReceived++
        if (this.#respondToBindingRequests) {
          const response = createStunBindingResponse(message.transactionId, { address: rinfo.address, port: rinfo.port })
          this.send(response, rinfo.port, rinfo.address).then(() => {
            this.#stats.stunResponsesSent++
          }, () => undefined)
        }
        return
      }
      this.#handleStunResponse(message, rinfo)
      return
    }
    const punch = parsePunchPacket(packet)
    if (punch !== undefined) {
      this.#stats.punchPacketsReceived++
      for (const listener of [...this.#punchListeners]) listener(punch, rinfo)
      return
    }
    this.#stats.businessPacketsReceived++
    for (const listener of [...this.#businessListeners]) listener(packet, rinfo)
  }

  readonly #handleClose = (): void => {
    if (this.#closed) return
    this.#closed = true
    const pending = [...this.#stunPending.values()]
    this.#stunPending.clear()
    for (const entry of pending) {
      clearTimeout(entry.timer)
      if (entry.signal !== undefined && entry.onAbort !== undefined) entry.signal.removeEventListener('abort', entry.onAbort)
      entry.reject(new StunQueryError('stun-socket-closed', 'Shared UDP socket closed'))
    }
  }

  constructor(options: SharedUdpSocketOptions = {}) {
    this.#socket = options.socket ?? createSocket(options.type ?? 'udp4')
    this.#bindAddress = options.bindAddress ?? (options.type === 'udp6' ? '::' : '0.0.0.0')
    this.#bindPort = options.bindPort ?? 0
    this.#respondToBindingRequests = options.respondToBindingRequests ?? true
    this.#maxStunPacketBytes = options.maxStunPacketBytes ?? 4096
    this.#onSocketError = options.onSocketError
    this.#socket.on('message', this.#handleMessage)
    this.#socket.on('close', this.#handleClose)
    this.#socket.on('error', this.#handleError)
  }

  readonly #handleError = (error: Error): void => {
    this.#onSocketError?.(error)
  }

  get socket(): Socket {
    return this.#socket
  }

  get closed(): boolean {
    return this.#closed
  }

  stats(): SharedUdpStats {
    return { ...this.#stats }
  }

  bind(): Promise<{ address: string; port: number }> {
    if (this.#closed) return Promise.reject(new StunQueryError('stun-socket-closed', 'Shared UDP socket is closed'))
    const existing = this.#localEndpointOrUndefined()
    if (existing !== undefined) return Promise.resolve(existing)
    if (this.#bindingPromise !== undefined) return this.#bindingPromise
    this.#bindingPromise = new Promise<{ address: string; port: number }>((resolve, reject) => {
      const onError = (error: Error): void => {
        cleanup()
        this.#bindingPromise = undefined
        reject(error)
      }
      const onListening = (): void => {
        cleanup()
        resolve(this.localEndpoint())
      }
      const cleanup = (): void => {
        this.#socket.off('error', onError)
        this.#socket.off('listening', onListening)
      }
      this.#socket.once('error', onError)
      this.#socket.once('listening', onListening)
      try {
        this.#socket.bind({ port: this.#bindPort, address: this.#bindAddress })
      } catch (error) {
        onError(error as Error)
      }
    })
    return this.#bindingPromise
  }

  #localEndpointOrUndefined(): { address: string; port: number } | undefined {
    try {
      const info = this.#socket.address()
      if (typeof info === 'string' || info.port === 0) return undefined
      return { address: normalizeStunIp(info.address), port: info.port }
    } catch {
      return undefined
    }
  }

  localEndpoint(): { address: string; port: number } {
    const info = this.#socket.address()
    if (typeof info === 'string') throw new Error('UDP socket address is not an IP endpoint')
    return { address: normalizeStunIp(info.address), port: info.port }
  }

  send(packet: Uint8Array, port: number, address: string): Promise<void> {
    if (this.#closed) return Promise.reject(new StunQueryError('stun-socket-closed', 'Shared UDP socket is closed'))
    if (!Number.isInteger(port) || port < 1 || port > 65_535) return Promise.reject(new RangeError('UDP destination port must be in 1..65535'))
    const payload = Buffer.from(packet)
    return new Promise<void>((resolve, reject) => {
      try {
        this.#socket.send(payload, port, address, error => {
          if (error !== null) reject(error)
          else resolve()
        })
      } catch (error) {
        reject(error as Error)
      }
    })
  }

  onBusinessMessage(listener: BusinessDatagramListener): () => void {
    this.#businessListeners.add(listener)
    return () => { this.#businessListeners.delete(listener) }
  }

  onPunchMessage(listener: PunchMessageListener): () => void {
    this.#punchListeners.add(listener)
    return () => { this.#punchListeners.delete(listener) }
  }

  queryBinding(server: StunServerTarget, options?: QueryStunOptions): Promise<StunBindingResult> {
    if (this.#closed) return Promise.reject(new StunQueryError('stun-socket-closed', 'Shared UDP socket is closed'))
    if (!Number.isInteger(server.port) || server.port < 1 || server.port > 65_535 || server.address === '') {
      return Promise.reject(new RangeError('STUN server endpoint is invalid'))
    }
    const timeoutMs = options?.timeoutMs ?? 3000
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return Promise.reject(new RangeError('STUN timeoutMs must be positive'))
    if (options?.signal?.aborted) return Promise.reject(new StunQueryError('stun-cancelled', 'STUN query aborted before start'))
    const transactionId = options?.transactionId === undefined ? randomBytes(STUN_TRANSACTION_ID_BYTES) : Buffer.from(options.transactionId)
    if (transactionId.byteLength !== STUN_TRANSACTION_ID_BYTES) return Promise.reject(new RangeError('STUN transactionId must be 12 bytes'))
    const txKey = transactionId.toString('hex')
    if (this.#stunPending.has(txKey)) return Promise.reject(new Error('STUN transactionId already in flight'))

    const target: StunServerTarget = { address: normalizeStunIp(server.address), port: server.port }
    return new Promise<StunBindingResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        const entry = this.#stunPending.get(txKey)
        if (entry === undefined) return
        this.#removeStunPending(txKey, entry)
        reject(new StunQueryError('stun-timeout', 'STUN Binding query timed out'))
      }, timeoutMs)
      unrefTimer(timer)
      const onAbort = options?.signal === undefined ? undefined : (): void => {
        const entry = this.#stunPending.get(txKey)
        if (entry === undefined) return
        this.#removeStunPending(txKey, entry)
        reject(new StunQueryError('stun-cancelled', 'STUN Binding query cancelled'))
      }
      const entry: PendingStunQuery = {
        transactionId,
        target,
        targetIsIpLiteral: isIpLiteral(target.address),
        requireFingerprint: options?.requireFingerprint ?? true,
        startedAt: Date.now(),
        timer,
        signal: options?.signal,
        onAbort,
        resolve,
        reject,
      }
      this.#stunPending.set(txKey, entry)
      options?.signal?.addEventListener('abort', onAbort as EventListener, { once: true })
      const request = createStunBindingRequest(transactionId)
      this.send(request, target.port, target.address).catch(error => {
        const current = this.#stunPending.get(txKey)
        if (current === undefined) return
        this.#removeStunPending(txKey, current)
        reject(error instanceof Error ? error : new Error(String(error)))
      })
    })
  }

  #removeStunPending(key: string, entry: PendingStunQuery): void {
    if (this.#stunPending.get(key) !== entry) return
    this.#stunPending.delete(key)
    clearTimeout(entry.timer)
    if (entry.signal !== undefined && entry.onAbort !== undefined) entry.signal.removeEventListener('abort', entry.onAbort)
  }

  #handleStunResponse(message: ParsedStunMessage, rinfo: RemoteInfo): void {
    const key = message.transactionId.toString('hex')
    const entry = this.#stunPending.get(key)
    if (entry === undefined) {
      this.#stats.stunResponsesUnmatched++
      return
    }
    const sourceAddress = normalizeStunIp(rinfo.address)
    if (rinfo.port !== entry.target.port || (entry.targetIsIpLiteral && sourceAddress !== normalizeStunIp(entry.target.address))) {
      this.#stats.stunResponsesUnmatched++
      return
    }
    if (entry.requireFingerprint && !message.fingerprintValid) {
      this.#stats.stunResponsesUnmatched++
      return
    }
    if (message.type === STUN_BINDING_ERROR_RESPONSE) {
      this.#removeStunPending(key, entry)
      entry.reject(new StunQueryError('stun-error-response', 'STUN Binding error response'))
      return
    }
    if (message.type !== STUN_BINDING_SUCCESS_RESPONSE || message.mappedAddress === undefined) {
      this.#stats.stunResponsesUnmatched++
      return
    }
    this.#removeStunPending(key, entry)
    this.#stats.stunResponsesMatched++
    entry.resolve({
      mappedAddress: message.mappedAddress,
      transactionId: Buffer.from(message.transactionId),
      rttMs: Math.max(0, Date.now() - entry.startedAt),
      source: { address: sourceAddress, port: rinfo.port },
    })
  }

  async close(): Promise<void> {
    if (this.#closed) return
    this.#handleClose()
    this.#socket.off('message', this.#handleMessage)
    this.#socket.off('close', this.#handleClose)
    this.#socket.off('error', this.#handleError)
    this.#businessListeners.clear()
    this.#punchListeners.clear()
    await new Promise<void>(resolve => {
      try {
        this.#socket.close(() => resolve())
      } catch {
        resolve()
      }
    })
  }
}

export class UdpPunchCoordinator {
  readonly #shared: SharedUdpSocket
  readonly #ownsShared: boolean
  readonly #checkIntervalMs: number
  readonly #checkTimeoutMs: number
  readonly #keepAliveIntervalMs: number
  readonly #autoEcho: boolean
  readonly #maxTrackedTargets: number
  readonly #attempts = new Map<string, PunchAttempt>()
  readonly #cookieToKey = new Map<string, string>()
  readonly #verified = new Map<string, VerifiedPairState>()
  readonly #keepaliveCookies = new Map<string, KeepaliveCookie>()
  readonly #echoRateBuckets = new Map<string, RateBucket>()
  #observedMapping?: ObservedNatMapping
  #generation: number
  #closed = false
  readonly #unsubscribePunch: () => void

  readonly #handlePunch = (message: ParsedPunchPacket, rinfo: RemoteInfo): void => {
    if (this.#closed) return
    const sourceAddress = normalizeStunIp(rinfo.address)
    if (message.kind === 'check') {
      if (this.#autoEcho && this.#allowEchoFrom(sourceAddress)) {
        const reply = encodePunchPacket('echo', message.cookie)
        this.#shared.send(reply, rinfo.port, rinfo.address).catch(() => undefined)
      }
      return
    }
    const cookieHex = message.cookie.toString('hex')
    const key = this.#cookieToKey.get(cookieHex)
    if (key !== undefined) {
      const attempt = this.#attempts.get(key)
      if (attempt !== undefined && !attempt.settled && attempt.generation === this.#generation
        && attempt.target.port === rinfo.port && attempt.target.address === sourceAddress) {
        const rttMs = Math.max(0, Date.now() - attempt.startedAt)
        this.#removeAttempt(attempt)
        const verifiedPair = this.#recordVerified(attempt, rttMs)
        attempt.settled = true
        attempt.resolve({
          kind: 'udp-punch',
          transport: 'udp',
          experimental: true,
          status: 'verified',
          generation: attempt.generation,
          target: { ...attempt.target },
          ...(attempt.candidateId !== undefined ? { candidateId: attempt.candidateId } : {}),
          verifiedAt: verifiedPair.verifiedAt,
          rttMs,
        })
        return
      }
    }
    const keepalive = this.#keepaliveCookies.get(cookieHex)
    if (keepalive !== undefined) {
      const pair = this.#verified.get(keepalive.key)
      if (pair !== undefined && pair.generation === this.#generation
        && pair.target.port === rinfo.port && pair.target.address === sourceAddress) {
        clearTimeout(keepalive.timer)
        this.#keepaliveCookies.delete(cookieHex)
        pair.lastEchoAt = Date.now()
      }
    }
  }

  constructor(options: UdpPunchCoordinatorOptions = {}) {
    this.#ownsShared = options.shared === undefined
    this.#shared = options.shared ?? new SharedUdpSocket({
      ...(options.socket !== undefined ? { socket: options.socket } : {}),
      ...(options.type !== undefined ? { type: options.type } : {}),
      ...(options.bindAddress !== undefined ? { bindAddress: options.bindAddress } : {}),
      ...(options.bindPort !== undefined ? { bindPort: options.bindPort } : {}),
      respondToBindingRequests: options.respondToBindingRequests ?? true,
      ...(options.maxStunPacketBytes !== undefined ? { maxStunPacketBytes: options.maxStunPacketBytes } : {}),
      ...(options.onSocketError !== undefined ? { onSocketError: options.onSocketError } : {}),
    })
    this.#generation = options.generation ?? 1
    this.#checkIntervalMs = options.checkIntervalMs ?? 500
    this.#checkTimeoutMs = options.checkTimeoutMs ?? 5000
    this.#keepAliveIntervalMs = options.keepAliveIntervalMs ?? UDP_PUNCH_DEFAULT_KEEPALIVE_MS
    this.#autoEcho = options.autoEcho ?? true
    this.#maxTrackedTargets = options.maxTrackedTargets ?? 64
    this.#unsubscribePunch = this.#shared.onPunchMessage(this.#handlePunch)
  }

  get generation(): number {
    return this.#generation
  }

  get shared(): SharedUdpSocket {
    return this.#shared
  }

  get capabilities(): readonly string[] {
    return UDP_PUNCH_CAPABILITIES
  }

  async bind(): Promise<{ address: string; port: number }> {
    return this.#shared.bind()
  }

  localEndpoint(): { address: string; port: number } {
    return this.#shared.localEndpoint()
  }

  observedMapping(): ObservedNatMapping | undefined {
    return this.#observedMapping === undefined ? undefined : { ...this.#observedMapping }
  }

  verifiedTargets(): VerifiedPunchPair[] {
    return [...this.#verified.values()].filter(pair => pair.generation === this.#generation).map(pair => ({
      target: { ...pair.target },
      ...(pair.candidateId !== undefined ? { candidateId: pair.candidateId } : {}),
      generation: pair.generation,
      verifiedAt: pair.verifiedAt,
      lastEchoAt: pair.lastEchoAt,
      rttMs: pair.rttMs,
    }))
  }

  async discoverMapping(server: StunServerTarget, options?: { readonly timeoutMs?: number; readonly signal?: AbortSignal }): Promise<ObservedNatMapping> {
    await this.bind()
    const generation = this.#generation
    const result = await this.#shared.queryBinding(server, {
      ...(options?.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options?.signal !== undefined ? { signal: options.signal } : {}),
    })
    if (this.#closed || generation !== this.#generation) {
      throw new StunQueryError('stun-cancelled', 'Mapping observation belongs to a cancelled generation')
    }
    const mapping: ObservedNatMapping = {
      address: result.mappedAddress.address,
      port: result.mappedAddress.port,
      family: result.mappedAddress.family,
      observedAt: Date.now(),
      stunServer: { address: normalizeStunIp(server.address), port: server.port },
      rttMs: result.rttMs,
    }
    this.#observedMapping = mapping
    return mapping
  }

  async punch(target: UdpPunchTarget, options?: UdpPunchOptions): Promise<UdpPunchResult> {
    const targetPort = target.port
    const targetAddress = normalizeStunIp(target.address)
    if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65_535) throw new RangeError('punch target port must be in 1..65535')
    if (targetAddress === '' || targetAddress === '0.0.0.0' || targetAddress === '::') throw new RangeError('punch target address must be a specific peer address')

    const requestedGeneration = options?.generation ?? this.#generation
    if (this.#closed || requestedGeneration < this.#generation) {
      return this.#cancelledResult(requestedGeneration, target, targetAddress, this.#closed ? 'closed' : 'generation-cancelled')
    }
    if (requestedGeneration > this.#generation) this.setGeneration(requestedGeneration)
    const generation = this.#generation
    if (options?.signal?.aborted) return this.#cancelledResult(generation, target, targetAddress, 'signal')

    const key = endpointKey(targetAddress, targetPort)
    const existing = this.#attempts.get(key)
    if (existing !== undefined && !existing.settled) return existing.promise

    const verifiedExisting = this.#verified.get(key)
    if (verifiedExisting !== undefined && verifiedExisting.generation === generation) {
      return {
        kind: 'udp-punch',
        transport: 'udp',
        experimental: true,
        status: 'verified',
        generation,
        target: { ...verifiedExisting.target },
        ...(verifiedExisting.candidateId !== undefined ? { candidateId: verifiedExisting.candidateId } : {}),
        verifiedAt: verifiedExisting.verifiedAt,
        rttMs: verifiedExisting.rttMs,
      }
    }

    if (this.#attempts.size >= this.#maxTrackedTargets) return this.#cancelledResult(generation, target, targetAddress, 'limit')

    const timeoutMs = options?.timeoutMs ?? this.#checkTimeoutMs
    const intervalMs = options?.intervalMs ?? this.#checkIntervalMs
    if (timeoutMs <= 0 || intervalMs <= 0) throw new RangeError('punch timeoutMs and intervalMs must be positive')

    const attempt: PunchAttempt = {
      key,
      target: { address: targetAddress, port: targetPort },
      ...(target.candidateId !== undefined ? { candidateId: target.candidateId } : {}),
      cookie: randomBytes(UDP_PUNCH_COOKIE_BYTES),
      generation,
      startedAt: Date.now(),
      intervalMs,
      ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      settled: false,
      resolve: () => undefined,
      promise: Promise.resolve(undefined as never),
    }

    attempt.promise = new Promise<UdpPunchResult>(resolve => {
      attempt.resolve = resolve
    })
    this.#attempts.set(key, attempt)
    this.#cookieToKey.set(attempt.cookie.toString('hex'), key)

    if (options?.signal !== undefined) {
      attempt.onAbort = () => {
        if (!attempt.settled) {
          this.#removeAttempt(attempt)
          attempt.settled = true
          attempt.resolve(this.#resultForCancelled(attempt, 'signal'))
        }
      }
      options.signal.addEventListener('abort', attempt.onAbort, { once: true })
    }

    attempt.deadlineTimer = setTimeout(() => {
      if (attempt.settled) return
      this.#removeAttempt(attempt)
      attempt.settled = true
      attempt.resolve(this.#resultForTimeout(attempt))
    }, timeoutMs)
    unrefTimer(attempt.deadlineTimer)

    try {
      await this.bind()
    } catch (error) {
      if (attempt.settled) return attempt.promise
      this.#removeAttempt(attempt)
      attempt.settled = true
      throw error
    }
    if (this.#closed || generation !== this.#generation) {
      if (!attempt.settled) {
        this.#removeAttempt(attempt)
        attempt.settled = true
        attempt.resolve(this.#resultForCancelled(attempt, this.#closed ? 'closed' : 'generation-cancelled'))
      }
    }
    if (attempt.settled) return attempt.promise

    const sendRound = (): void => {
      if (attempt.settled || this.#closed || attempt.generation !== this.#generation) return
      const packet = encodePunchPacket('check', attempt.cookie)
      this.#shared.send(packet, attempt.target.port, attempt.target.address).catch(() => undefined)
      attempt.retransmitTimer = setTimeout(sendRound, attempt.intervalMs)
      unrefTimer(attempt.retransmitTimer)
    }
    sendRound()
    return attempt.promise
  }

  cancel(target: UdpPunchTarget): boolean {
    const key = endpointKey(normalizeStunIp(target.address), target.port)
    let changed = false
    const attempt = this.#attempts.get(key)
    if (attempt !== undefined && !attempt.settled) {
      this.#removeAttempt(attempt)
      attempt.settled = true
      attempt.resolve(this.#resultForCancelled(attempt, 'cancelled'))
      changed = true
    }
    const pair = this.#verified.get(key)
    if (pair !== undefined) {
      this.#dropVerified(key, pair)
      changed = true
    }
    return changed
  }

  setGeneration(nextGeneration: number): void {
    if (!Number.isSafeInteger(nextGeneration) || nextGeneration < this.#generation) {
      throw new RangeError('punch generation must be a safe integer that never decreases')
    }
    if (nextGeneration === this.#generation) return
    this.#generation = nextGeneration
    for (const attempt of [...this.#attempts.values()]) {
      if (attempt.generation >= nextGeneration || attempt.settled) continue
      this.#removeAttempt(attempt)
      attempt.settled = true
      attempt.resolve(this.#resultForCancelled(attempt, 'generation-cancelled'))
    }
    for (const [key, pair] of [...this.#verified.entries()]) {
      if (pair.generation < nextGeneration) this.#dropVerified(key, pair)
    }
    for (const cookie of [...this.#keepaliveCookies.keys()]) this.#dropKeepaliveCookie(cookie)
  }

  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribePunch()
    for (const attempt of [...this.#attempts.values()]) {
      if (attempt.settled) continue
      this.#removeAttempt(attempt)
      attempt.settled = true
      attempt.resolve(this.#resultForCancelled(attempt, 'closed'))
    }
    for (const [key, pair] of [...this.#verified.entries()]) this.#dropVerified(key, pair)
    for (const cookie of [...this.#keepaliveCookies.keys()]) this.#dropKeepaliveCookie(cookie)
    this.#echoRateBuckets.clear()
    if (this.#ownsShared) await this.#shared.close()
  }

  #resultForTimeout(attempt: PunchAttempt): UdpPunchResult {
    return {
      kind: 'udp-punch',
      transport: 'udp',
      experimental: true,
      status: 'timeout',
      generation: attempt.generation,
      target: { ...attempt.target },
      ...(attempt.candidateId !== undefined ? { candidateId: attempt.candidateId } : {}),
      reason: 'timeout',
    }
  }

  #resultForCancelled(attempt: PunchAttempt, reason: UdpPunchCancelReason): UdpPunchResult {
    return {
      kind: 'udp-punch',
      transport: 'udp',
      experimental: true,
      status: 'cancelled',
      generation: attempt.generation,
      target: { ...attempt.target },
      ...(attempt.candidateId !== undefined ? { candidateId: attempt.candidateId } : {}),
      reason,
    }
  }

  #cancelledResult(generation: number, target: UdpPunchTarget, address: string, reason: UdpPunchCancelReason): UdpPunchResult {
    return {
      kind: 'udp-punch',
      transport: 'udp',
      experimental: true,
      status: 'cancelled',
      generation,
      target: { address, port: target.port },
      ...(target.candidateId !== undefined ? { candidateId: target.candidateId } : {}),
      reason,
    }
  }

  #removeAttempt(attempt: PunchAttempt): void {
    if (this.#attempts.get(attempt.key) === attempt) this.#attempts.delete(attempt.key)
    this.#cookieToKey.delete(attempt.cookie.toString('hex'))
    if (attempt.retransmitTimer !== undefined) clearTimeout(attempt.retransmitTimer)
    if (attempt.deadlineTimer !== undefined) clearTimeout(attempt.deadlineTimer)
    if (attempt.signal !== undefined && attempt.onAbort !== undefined) attempt.signal.removeEventListener('abort', attempt.onAbort)
  }

  #recordVerified(attempt: PunchAttempt, rttMs: number): VerifiedPairState {
    const now = Date.now()
    const existing = this.#verified.get(attempt.key)
    if (existing !== undefined && existing.generation === attempt.generation) {
      existing.lastEchoAt = now
      existing.rttMs = rttMs
      if (existing.keepAliveTimer === undefined) this.#scheduleKeepalive(existing)
      return existing
    }
    if (existing !== undefined) this.#dropVerified(attempt.key, existing)
    const pair: VerifiedPairState = {
      key: attempt.key,
      target: { ...attempt.target },
      ...(attempt.candidateId !== undefined ? { candidateId: attempt.candidateId } : {}),
      generation: attempt.generation,
      verifiedAt: now,
      lastEchoAt: now,
      rttMs,
    }
    while (this.#verified.size >= this.#maxTrackedTargets) {
      const oldestKey = this.#verified.keys().next().value
      if (oldestKey === undefined) break
      const oldest = this.#verified.get(oldestKey)
      if (oldest === undefined) break
      this.#dropVerified(oldestKey, oldest)
    }
    this.#verified.set(attempt.key, pair)
    this.#scheduleKeepalive(pair)
    return pair
  }

  #scheduleKeepalive(pair: VerifiedPairState): void {
    if (this.#keepAliveIntervalMs <= 0 || pair.generation !== this.#generation) return
    pair.keepAliveTimer = setTimeout(() => {
      if (this.#closed || pair.generation !== this.#generation || this.#verified.get(pair.key) !== pair) return
      const cookie = randomBytes(UDP_PUNCH_COOKIE_BYTES)
      const cookieHex = cookie.toString('hex')
      const ttl = Math.max(50, Math.min(this.#checkTimeoutMs, this.#keepAliveIntervalMs))
      const expiry = setTimeout(() => { this.#dropKeepaliveCookie(cookieHex) }, ttl)
      unrefTimer(expiry)
      this.#keepaliveCookies.set(cookieHex, { key: pair.key, timer: expiry })
      this.#shared.send(encodePunchPacket('check', cookie), pair.target.port, pair.target.address).catch(() => undefined)
      this.#scheduleKeepalive(pair)
    }, this.#keepAliveIntervalMs)
    unrefTimer(pair.keepAliveTimer)
  }

  #dropKeepaliveCookie(cookieHex: string): void {
    const entry = this.#keepaliveCookies.get(cookieHex)
    if (entry === undefined) return
    clearTimeout(entry.timer)
    this.#keepaliveCookies.delete(cookieHex)
  }

  #dropVerified(key: string, pair: VerifiedPairState): void {
    if (pair.keepAliveTimer !== undefined) clearTimeout(pair.keepAliveTimer)
    if (this.#verified.get(key) === pair) this.#verified.delete(key)
    for (const [cookieHex, cookie] of this.#keepaliveCookies) {
      if (cookie.key === key) this.#dropKeepaliveCookie(cookieHex)
    }
  }

  #allowEchoFrom(address: string): boolean {
    const now = Date.now()
    const existing = this.#echoRateBuckets.get(address)
    if (existing === undefined) {
      if (this.#echoRateBuckets.size >= 2048) {
        const oldestKey = this.#echoRateBuckets.keys().next().value
        if (oldestKey !== undefined) this.#echoRateBuckets.delete(oldestKey)
      }
      this.#echoRateBuckets.set(address, { tokens: 59, updatedAt: now })
      return true
    }
    const elapsedSec = Math.max(0, now - existing.updatedAt) / 1000
    existing.tokens = Math.min(60, existing.tokens + elapsedSec * 30)
    existing.updatedAt = now
    if (existing.tokens < 1) return false
    existing.tokens -= 1
    return true
  }
}
