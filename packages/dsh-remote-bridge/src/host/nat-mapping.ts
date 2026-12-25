import dgram from 'node:dgram'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'

export const NAT_PMP_PORT = 5351
export const PCP_PORT = 5351
export const SSDP_MULTICAST_ADDRESS = '239.255.255.250'
export const SSDP_PORT = 1900

const MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60
const DEFAULT_LIFETIME_SECONDS = 600
const MAX_DISCOVERY_TIMEOUT_MS = 30_000
const PCP_NONCE_BYTES = 12

export type NatMappingProtocol = 'upnp' | 'nat-pmp' | 'pcp'
export type MappingTransportProtocol = 'TCP' | 'UDP'

export interface MappingLease {
  protocol: NatMappingProtocol
  internalPort: number
  externalPort: number
  externalAddress: string
  expiresAt: number
  provider: string
}

export interface MappingRequest {
  internalPort: number
  externalPort?: number
  transportProtocol?: MappingTransportProtocol
  lifetimeSeconds?: number
  internalAddress?: string
  protocols?: readonly NatMappingProtocol[]
}

export interface PublishableEndpoint {
  host: string
  port: number
}

export interface DiscoveredIgd {
  location: string
  serviceType: string
  controlUrl: string
  gatewayAddress: string
}

export interface UdpRemoteInfo {
  address: string
  port: number
  family?: string
}

export interface UdpSocketLike {
  on(event: 'message', listener: (msg: Buffer, rinfo: UdpRemoteInfo) => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  removeListener(event: 'message', listener: (msg: Buffer, rinfo: UdpRemoteInfo) => void): unknown
  removeListener(event: 'error', listener: (error: Error) => void): unknown
  send(msg: Buffer, port: number, address: string, callback: (error?: Error | null) => void): unknown
  close(): void
}

export interface HttpRequestInput {
  url: string
  method: 'GET' | 'POST'
  headers: Record<string, string>
  body?: string
  timeoutMs: number
  maxBytes: number
}

export interface HttpResponseData {
  statusCode: number
  body: string
}

export type HttpRequestHandler = (input: HttpRequestInput) => Promise<HttpResponseData>

export interface NatMappingManagerOptions {
  /** Explicit opt-in manager; defaults to trying UPnP IGD, then NAT-PMP, then PCP. */
  protocols?: readonly NatMappingProtocol[]
  /** Gateway IPv4 addresses for NAT-PMP and PCP; unicast UDP port 5351 only. */
  gateways?: readonly string[]
  gatewayAddress?: string
  internalAddress?: string
  description?: string
  defaultLifetimeSeconds?: number
  requestTimeoutMs?: number
  discoveryTimeoutMs?: number
  /** Overall wall-clock budget for bounded provider attempts in mapPort/probe. */
  probeTimeoutMs?: number
  maxAttempts?: number
  maxGateways?: number
  maxSsdpResponses?: number
  maxHttpBodyBytes?: number
  renewBeforeMs?: number
  maxRenewFailures?: number
  ssdpAddress?: string
  ssdpPort?: number
  createUdpSocket?: () => UdpSocketLike
  httpRequest?: HttpRequestHandler
  /** External reachability evidence required before publishableEndpoint() yields anything. */
  verifyExternal?: (lease: MappingLease) => Promise<boolean>
  now?: () => number
}

interface NormalizedOptions {
  protocols: NatMappingProtocol[]
  gateways: string[]
  internalAddress?: string
  description: string
  defaultLifetimeSeconds: number
  requestTimeoutMs: number
  discoveryTimeoutMs: number
  probeTimeoutMs: number
  maxAttempts: number
  maxGateways: number
  maxSsdpResponses: number
  maxHttpBodyBytes: number
  renewBeforeMs: number
  maxRenewFailures: number
  ssdpAddress: string
  ssdpPort: number
}

interface ManagedMapping {
  key: string
  lease: MappingLease
  transportProtocol: MappingTransportProtocol
  lifetimeSeconds: number
  internalClient?: string
  serviceType?: string
  controlUrl?: string
  gateway?: string
  nonce?: Buffer
  externallyVerified: boolean
  renewFailures: number
  renewTimer?: ReturnType<typeof setTimeout>
  expiryTimer?: ReturnType<typeof setTimeout>
}

interface ProviderTarget {
  protocol: NatMappingProtocol
  provider: string
  controlUrl?: string
  serviceType?: string
  gateway?: string
}

export class NatMappingError extends Error {
  readonly code: string
  readonly upnpErrorCode?: number
  readonly cause?: unknown

  constructor(code: string, message: string, options: { upnpErrorCode?: number; cause?: unknown } = {}) {
    super(message)
    this.name = 'NatMappingError'
    this.code = code
    if (options.upnpErrorCode !== undefined) this.upnpErrorCode = options.upnpErrorCode
    if (options.cause !== undefined) this.cause = options.cause
  }
}

export function normalizeIpv4(address: string): string {
  const trimmed = address.trim()
  const unmapped = trimmed.toLowerCase().startsWith('::ffff:') ? trimmed.slice(7) : trimmed
  return net.isIPv4(unmapped) ? unmapped : ''
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function localTagPattern(name: string): string {
  return `<(?:[A-Za-z_][\\w.-]*:)?${escapeRegExp(name)}(?=[\\s>])[^>]*>`
}

function tagBlock(xml: string, name: string): string | undefined {
  const open = localTagPattern(name)
  const match = new RegExp(`${open}([\\s\\S]*?)<\\/(?:[A-Za-z_][\\w.-]*:)?${escapeRegExp(name)}\\s*>`, 'i').exec(xml)
  return match?.[1]
}

export function decodeXmlEntities(value: string): string {
  return value.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (whole, entity: string) => {
    if (entity === 'amp') return '&'
    if (entity === 'lt') return '<'
    if (entity === 'gt') return '>'
    if (entity === 'quot') return '"'
    if (entity === 'apos') return "'"
    const hex = entity.startsWith('#x') || entity.startsWith('#X')
    const codePoint = Number.parseInt(entity.slice(hex ? 2 : 1), hex ? 16 : 10)
    if (!Number.isFinite(codePoint) || codePoint < 0 || codePoint > 0x10ffff) return whole
    try {
      return String.fromCodePoint(codePoint)
    } catch {
      return whole
    }
  })
}

export function xmlTagValue(xml: string, name: string): string | undefined {
  const block = tagBlock(xml, name)
  return block === undefined ? undefined : decodeXmlEntities(block).trim()
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function soapResponseTag(body: string, action: string): boolean {
  return new RegExp(localTagPattern(`${action}Response`), 'i').test(body)
}

export function parseSoapFault(xml: string): { code: number; description: string } | undefined {
  const codeText = xmlTagValue(xml, 'errorCode')
  if (codeText === undefined || !/^\d+$/.test(codeText)) return undefined
  return { code: Number(codeText), description: xmlTagValue(xml, 'errorDescription') ?? '' }
}

export function parseSsdpHeaders(message: string | Buffer): Record<string, string> | undefined {
  const text = typeof message === 'string' ? message : message.toString('latin1')
  const lines = text.split(/\r?\n/)
  if (!/^HTTP\/1\.[01]\s+200\b/i.test(lines[0]?.trim() ?? '')) return undefined
  const headers: Record<string, string> = {}
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim()
  }
  return headers
}

export function isInternetGatewayTarget(value: string | undefined): boolean {
  if (!value) return false
  return /(?:InternetGatewayDevice|WANConnectionDevice|WANIPConnection)(?::\d+)?$/i.test(value)
}

export function parseIgdControlFromDescription(xml: string, descriptionUrl: string): { controlUrl: string; serviceType: string } | undefined {
  const services: Array<{ serviceType: string; controlUrl: string; priority: number }> = []
  const servicePattern = /<(?:[A-Za-z_][\w.-]*:)?service(?=[\s>])[^>]*>([\s\S]*?)<\/(?:[A-Za-z_][\w.-]*:)?service\s*>/gi
  for (const match of xml.matchAll(servicePattern)) {
    const block = match[1] ?? ''
    const serviceType = xmlTagValue(block, 'serviceType') ?? ''
    const controlPath = xmlTagValue(block, 'controlURL')
    if (!controlPath || !/^urn:schemas-upnp-org:service:WANIPConnection:[12]$/i.test(serviceType)) continue
    try {
      const url = new URL(controlPath, descriptionUrl)
      if (url.protocol !== 'http:' || url.username || url.password || !url.hostname) continue
      services.push({
        serviceType,
        controlUrl: url.toString(),
        priority: serviceType.endsWith(':2') ? 2 : 1,
      })
    } catch {
      // Ignore malformed control URLs from this device description.
    }
  }
  services.sort((a, b) => b.priority - a.priority)
  const best = services[0]
  return best ? { controlUrl: best.controlUrl, serviceType: best.serviceType } : undefined
}

function assertPort(port: number, name: string, allowZero = false): number {
  if (!Number.isInteger(port) || port < (allowZero ? 0 : 1) || port > 65535) {
    throw new NatMappingError('INVALID_PORT', `${name} must be an integer in ${allowZero ? '0' : '1'}..65535`)
  }
  return port
}

function assertLifetime(seconds: number): number {
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > MAX_LIFETIME_SECONDS) {
    throw new NatMappingError('INVALID_LIFETIME', `lifetimeSeconds must be in 1..${MAX_LIFETIME_SECONDS}`)
  }
  return seconds
}

function positiveTimeout(ms: number, fallback: number, max = MAX_DISCOVERY_TIMEOUT_MS): number {
  if (!Number.isFinite(ms) || ms <= 0) return fallback
  return Math.min(Math.floor(ms), max)
}

function boundedInt(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback
  return Math.max(min, Math.min(max, Math.floor(value)))
}

export function buildNatPmpExternalAddressRequest(): Buffer {
  return Buffer.from([0, 0])
}

export function buildNatPmpMappingRequest(protocol: MappingTransportProtocol, internalPort: number, externalPort: number, lifetimeSeconds: number): Buffer {
  assertPort(internalPort, 'internalPort')
  assertPort(externalPort, 'externalPort', true)
  if (!Number.isInteger(lifetimeSeconds) || lifetimeSeconds < 0 || lifetimeSeconds > 0xffffffff) {
    throw new NatMappingError('INVALID_LIFETIME', 'NAT-PMP lifetime must be a uint32 in seconds')
  }
  const packet = Buffer.alloc(12)
  packet[0] = 0
  packet[1] = protocol === 'TCP' ? 2 : 1
  packet.writeUInt16BE(internalPort, 4)
  packet.writeUInt16BE(externalPort, 6)
  packet.writeUInt32BE(lifetimeSeconds, 8)
  return packet
}

export function parseNatPmpExternalAddressResponse(msg: Buffer): string {
  if (msg.length < 12) throw new NatMappingError('NAT_PMP_SHORT_PACKET', 'NAT-PMP external address response shorter than 12 bytes')
  if (msg[0] !== 0 || msg[1] !== 128) throw new NatMappingError('NAT_PMP_OPCODE', 'Unexpected NAT-PMP version or opcode for external address')
  const result = msg.readUInt16BE(2)
  if (result !== 0) throw new NatMappingError('NAT_PMP_RESULT', `NAT-PMP external address failed with result ${result}`)
  const address = normalizeIpv4([...msg.subarray(8, 12)].join('.'))
  if (!address || address === '0.0.0.0') throw new NatMappingError('NAT_PMP_ADDRESS', 'NAT-PMP returned an unusable external address')
  return address
}

export function parseNatPmpMappingResponse(msg: Buffer, expectedProtocol: MappingTransportProtocol, expectedInternalPort: number, expectZeroLifetime = false): { internalPort: number; externalPort: number; lifetimeSeconds: number } {
  if (msg.length < 16) throw new NatMappingError('NAT_PMP_SHORT_PACKET', 'NAT-PMP mapping response shorter than 16 bytes')
  const opcode = expectedProtocol === 'TCP' ? 2 : 1
  if (msg[0] !== 0 || msg[1] !== 128 + opcode) {
    throw new NatMappingError('NAT_PMP_OPCODE', 'Unexpected NAT-PMP version or opcode for mapping')
  }
  const result = msg.readUInt16BE(2)
  if (result !== 0) throw new NatMappingError('NAT_PMP_RESULT', `NAT-PMP mapping failed with result ${result}`)
  const internalPort = msg.readUInt16BE(8)
  const externalPort = msg.readUInt16BE(10)
  const lifetimeSeconds = msg.readUInt32BE(12)
  if (internalPort !== expectedInternalPort) {
    throw new NatMappingError('NAT_PMP_MISMATCH', `NAT-PMP internal port mismatch: expected ${expectedInternalPort}, got ${internalPort}`)
  }
  if (expectZeroLifetime ? lifetimeSeconds !== 0 : lifetimeSeconds === 0) {
    throw new NatMappingError('NAT_PMP_LIFETIME', `Unexpected NAT-PMP granted lifetime ${lifetimeSeconds}`)
  }
  if (!expectZeroLifetime) assertPort(externalPort, 'externalPort')
  return { internalPort, externalPort, lifetimeSeconds }
}

function writeIpv4Mapped(target: Buffer, offset: number, ipv4: string): void {
  const normalized = normalizeIpv4(ipv4)
  if (!normalized) throw new NatMappingError('INVALID_ADDRESS', `Expected IPv4 address, got ${ipv4}`)
  target.fill(0, offset, offset + 10)
  target[offset + 10] = 0xff
  target[offset + 11] = 0xff
  const parts = normalized.split('.').map(Number)
  for (let i = 0; i < 4; i++) target[offset + 12 + i] = parts[i] ?? 0
}

function readIpv4From16(source: Buffer, offset: number): string {
  if (source.length < offset + 16) return ''
  for (let i = offset; i < offset + 10; i++) if (source[i] !== 0) return ''
  if (source[offset + 10] === 0xff && source[offset + 11] === 0xff) {
    return [...source.subarray(offset + 12, offset + 16)].join('.')
  }
  if (source.subarray(offset, offset + 12).every((byte) => byte === 0)) {
    return [...source.subarray(offset + 12, offset + 16)].join('.')
  }
  return ''
}

export function randomPcpNonce(): Buffer {
  const nonce = Buffer.alloc(PCP_NONCE_BYTES)
  const cryptoObject = (globalThis as { crypto?: { getRandomValues?: (array: Uint8Array) => Uint8Array } }).crypto
  if (cryptoObject?.getRandomValues) {
    cryptoObject.getRandomValues(nonce)
    return nonce
  }
  for (let i = 0; i < nonce.length; i++) nonce[i] = Math.floor(Math.random() * 256)
  return nonce
}

export function buildPcpMapRequest(options: {
  nonce: Buffer
  transportProtocol: MappingTransportProtocol
  internalPort: number
  suggestedExternalPort: number
  lifetimeSeconds: number
  clientAddress: string
  suggestedExternalAddress?: string
}): Buffer {
  if (options.nonce.length !== PCP_NONCE_BYTES) throw new NatMappingError('PCP_NONCE', 'PCP MAP nonce must be exactly 12 bytes')
  assertPort(options.internalPort, 'internalPort')
  assertPort(options.suggestedExternalPort, 'suggestedExternalPort', true)
  if (!Number.isInteger(options.lifetimeSeconds) || options.lifetimeSeconds < 0 || options.lifetimeSeconds > 0xffffffff) {
    throw new NatMappingError('INVALID_LIFETIME', 'PCP lifetime must be a uint32 in seconds')
  }
  const packet = Buffer.alloc(60)
  packet[0] = 2
  packet[1] = 1
  packet.writeUInt32BE(options.lifetimeSeconds, 4)
  writeIpv4Mapped(packet, 8, options.clientAddress)
  options.nonce.copy(packet, 24)
  packet[36] = options.transportProtocol === 'TCP' ? 6 : 17
  packet.writeUInt16BE(options.internalPort, 40)
  packet.writeUInt16BE(options.suggestedExternalPort, 42)
  if (options.suggestedExternalAddress) writeIpv4Mapped(packet, 44, options.suggestedExternalAddress)
  return packet
}

export function parsePcpMapResponse(msg: Buffer, expected: {
  nonce: Buffer
  transportProtocol: MappingTransportProtocol
  internalPort: number
  expectZeroLifetime?: boolean
}): { externalAddress: string; externalPort: number; lifetimeSeconds: number } {
  if (msg.length < 60) throw new NatMappingError('PCP_SHORT_PACKET', 'PCP MAP response shorter than 60 bytes')
  if (msg[0] !== 2 || msg[1] !== 0x81) throw new NatMappingError('PCP_OPCODE', 'Unexpected PCP version or MAP response opcode')
  const result = msg[3] ?? 255
  if (result !== 0) throw new NatMappingError('PCP_RESULT', `PCP MAP failed with result code ${result}`)
  const lifetimeSeconds = msg.readUInt32BE(4)
  const nonce = msg.subarray(24, 36)
  if (!nonce.equals(expected.nonce)) throw new NatMappingError('PCP_NONCE', 'PCP MAP response nonce mismatch')
  const expectedProtocolByte = expected.transportProtocol === 'TCP' ? 6 : 17
  if (msg[36] !== expectedProtocolByte) throw new NatMappingError('PCP_PROTOCOL', 'PCP MAP response protocol mismatch')
  const internalPort = msg.readUInt16BE(40)
  if (internalPort !== expected.internalPort) throw new NatMappingError('PCP_INTERNAL_PORT', 'PCP MAP response internal port mismatch')
  if (expected.expectZeroLifetime ? lifetimeSeconds !== 0 : lifetimeSeconds === 0) {
    throw new NatMappingError('PCP_LIFETIME', `Unexpected PCP lifetime ${lifetimeSeconds}`)
  }
  const externalPort = msg.readUInt16BE(42)
  const externalAddress = readIpv4From16(msg, 44)
  if (!expected.expectZeroLifetime) {
    assertPort(externalPort, 'externalPort')
    if (!externalAddress || externalAddress === '0.0.0.0') {
      throw new NatMappingError('PCP_ADDRESS', 'PCP MAP returned an unusable external address')
    }
  }
  return { externalAddress, externalPort, lifetimeSeconds }
}

async function defaultHttpRequest(input: HttpRequestInput): Promise<HttpResponseData> {
  return new Promise<HttpResponseData>((resolve, reject) => {
    let url: URL
    try {
      url = new URL(input.url)
    } catch (error) {
      reject(new NatMappingError('INVALID_URL', `Invalid HTTP URL: ${input.url}`, { cause: error }))
      return
    }
    if (url.protocol !== 'http:' || url.username || url.password || !url.hostname) {
      reject(new NatMappingError('INVALID_URL', `Only credential-free http: URLs are allowed for UPnP: ${input.url}`))
      return
    }
    const req = http.request({
      protocol: 'http:',
      hostname: url.hostname,
      port: url.port || 80,
      path: `${url.pathname}${url.search}`,
      method: input.method,
      headers: input.headers,
    }, (res) => {
      const chunks: Buffer[] = []
      let total = 0
      let settled = false
      const fail = (error: Error) => {
        if (settled) return
        settled = true
        req.destroy()
        reject(error)
      }
      res.on('data', (chunk: Buffer | string) => {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
        total += buffer.length
        if (total > input.maxBytes) {
          fail(new NatMappingError('HTTP_BODY_TOO_LARGE', `HTTP response exceeded ${input.maxBytes} bytes`))
          return
        }
        chunks.push(buffer)
      })
      res.once('error', fail)
      res.once('end', () => {
        if (settled) return
        settled = true
        resolve({ statusCode: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
      })
    })
    const timer = setTimeout(() => {
      req.destroy(new NatMappingError('HTTP_TIMEOUT', `HTTP request timed out after ${input.timeoutMs} ms`))
    }, input.timeoutMs)
    req.once('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
    req.once('close', () => clearTimeout(timer))
    if (input.body !== undefined) req.write(input.body)
    req.end()
  })
}

function mappingKey(protocol: NatMappingProtocol, provider: string, transportProtocol: MappingTransportProtocol, internalPort: number): string {
  return `${protocol}|${provider}|${transportProtocol}|${internalPort}`
}

function leaseMatches(a: MappingLease, b: MappingLease): boolean {
  return a.protocol === b.protocol
    && a.provider === b.provider
    && a.internalPort === b.internalPort
    && a.externalPort === b.externalPort
    && a.externalAddress === b.externalAddress
    && a.expiresAt === b.expiresAt
}

export class NatMappingManager {
  private readonly opts: NormalizedOptions
  private readonly createUdpSocket: () => UdpSocketLike
  private readonly httpHandler: HttpRequestHandler
  private readonly verifyExternal?: (lease: MappingLease) => Promise<boolean>
  private readonly now: () => number
  private readonly managed = new Map<string, ManagedMapping>()
  private closed = false

  constructor(options: NatMappingManagerOptions = {}) {
    const defaultProtocols: NatMappingProtocol[] = ['upnp', 'nat-pmp', 'pcp']
    const requestedProtocols = options.protocols ?? defaultProtocols
    const protocols = [...new Set(requestedProtocols)].filter((p): p is NatMappingProtocol => p === 'upnp' || p === 'nat-pmp' || p === 'pcp')
    if (protocols.length === 0) throw new NatMappingError('INVALID_PROTOCOLS', 'At least one NAT mapping protocol must be enabled')
    const gateways = [...(options.gateways ?? []), ...(options.gatewayAddress ? [options.gatewayAddress] : [])]
      .map((value) => normalizeIpv4(value))
      .filter((value) => value.length > 0 && value !== '0.0.0.0')
    const maxGateways = boundedInt(options.maxGateways, 3, 1, 16)
    const internalAddress = options.internalAddress !== undefined ? normalizeIpv4(options.internalAddress) : undefined
    if (options.internalAddress !== undefined && !internalAddress) {
      throw new NatMappingError('INVALID_ADDRESS', `internalAddress must be IPv4, got ${options.internalAddress}`)
    }
    this.opts = {
      protocols,
      gateways: [...new Set(gateways)].slice(0, maxGateways),
      ...(internalAddress ? { internalAddress } : {}),
      description: (options.description ?? 'Whale Remote').slice(0, 64),
      defaultLifetimeSeconds: assertLifetime(options.defaultLifetimeSeconds ?? DEFAULT_LIFETIME_SECONDS),
      requestTimeoutMs: positiveTimeout(options.requestTimeoutMs ?? 2000, 2000, 60_000),
      discoveryTimeoutMs: positiveTimeout(options.discoveryTimeoutMs ?? 1200, 1200),
      probeTimeoutMs: positiveTimeout(options.probeTimeoutMs ?? 10_000, 10_000, 120_000),
      maxAttempts: boundedInt(options.maxAttempts, 6, 1, 24),
      maxGateways,
      maxSsdpResponses: boundedInt(options.maxSsdpResponses, 16, 1, 64),
      maxHttpBodyBytes: boundedInt(options.maxHttpBodyBytes, 512 * 1024, 1024, 4 * 1024 * 1024),
      renewBeforeMs: positiveTimeout(options.renewBeforeMs ?? 30_000, 30_000, 10 * 60 * 1000),
      maxRenewFailures: boundedInt(options.maxRenewFailures, 3, 1, 10),
      ssdpAddress: options.ssdpAddress ?? SSDP_MULTICAST_ADDRESS,
      ssdpPort: assertPort(options.ssdpPort ?? SSDP_PORT, 'ssdpPort'),
    }
    this.createUdpSocket = options.createUdpSocket ?? (() => dgram.createSocket('udp4') as unknown as UdpSocketLike)
    this.httpHandler = options.httpRequest ?? defaultHttpRequest
    this.verifyExternal = options.verifyExternal
    this.now = options.now ?? (() => Date.now())
  }

  async discoverIgds(): Promise<DiscoveredIgd[]> {
    this.assertOpen()
    const responses = await this.collectSsdpResponses()
    const locations = [...new Set(responses)]
      .filter((location) => {
        try {
          const url = new URL(location)
          return url.protocol === 'http:' && !url.username && !url.password && Boolean(url.hostname)
        } catch {
          return false
        }
      })
      .slice(0, this.opts.maxGateways)
    const result: DiscoveredIgd[] = []
    for (const location of locations) {
      try {
        const response = await this.httpHandler({
          url: location,
          method: 'GET',
          headers: { Accept: 'application/xml, text/xml' },
          timeoutMs: this.opts.requestTimeoutMs,
          maxBytes: this.opts.maxHttpBodyBytes,
        })
        if (response.statusCode < 200 || response.statusCode >= 300) continue
        const control = parseIgdControlFromDescription(response.body, location)
        if (!control) continue
        result.push({
          location,
          serviceType: control.serviceType,
          controlUrl: control.controlUrl,
          gatewayAddress: normalizeIpv4(new URL(control.controlUrl).hostname),
        })
      } catch {
        // A failed description fetch only excludes that SSDP responder.
      }
    }
    return result
  }

  async mapPort(request: MappingRequest): Promise<MappingLease> {
    this.assertOpen()
    const normalized = this.validateRequest(request)
    const deadline = this.now() + this.opts.probeTimeoutMs
    const targets = await this.resolveTargets(normalized.protocols)
    let lastError: unknown
    let attempts = 0
    for (const target of targets) {
      if (attempts >= this.opts.maxAttempts || this.now() >= deadline) break
      attempts += 1
      try {
        return await this.createOnTarget(target, normalized, deadline)
      } catch (error) {
        lastError = error
      }
    }
    if (lastError instanceof NatMappingError) throw lastError
    throw new NatMappingError('NO_MAPPING_AVAILABLE', 'No configured NAT mapping target succeeded', { cause: lastError })
  }

  /** Bounded best-effort acquisition: returns null instead of throwing or yielding an unverified lease. */
  async probe(request: MappingRequest): Promise<MappingLease | null> {
    try {
      return await this.mapPort(request)
    } catch {
      return null
    }
  }

  async renew(lease: MappingLease, overrides: { lifetimeSeconds?: number } = {}): Promise<MappingLease> {
    this.assertOpen()
    const entry = this.findManaged(lease)
    if (!entry) throw new NatMappingError('NOT_MANAGED', 'Lease is not an active mapping owned by this manager')
    if (entry.lease.expiresAt <= this.now()) {
      this.removeManaged(entry)
      throw new NatMappingError('LEASE_EXPIRED', 'Lease has already expired')
    }
    const lifetimeSeconds = assertLifetime(overrides.lifetimeSeconds ?? entry.lifetimeSeconds)
    const next = await this.renewManaged(entry, lifetimeSeconds)
    return next.lease
  }

  async revoke(lease: MappingLease): Promise<void> {
    this.assertOpen()
    const entry = this.findManaged(lease)
    if (!entry) return
    const timeoutMs = this.opts.requestTimeoutMs
    if (entry.lease.protocol === 'upnp') {
      if (!entry.controlUrl || !entry.serviceType) throw new NatMappingError('UPNP_STATE', 'Missing UPnP control state for lease')
      await this.upnpSoap(entry.controlUrl, entry.serviceType, 'DeletePortMapping', {
        NewRemoteHost: '',
        NewExternalPort: entry.lease.externalPort,
        NewProtocol: entry.transportProtocol,
      }, timeoutMs)
    } else if (entry.lease.protocol === 'nat-pmp') {
      if (!entry.gateway) throw new NatMappingError('GATEWAY_MISSING', 'Missing NAT-PMP gateway')
      const packet = buildNatPmpMappingRequest(entry.transportProtocol, entry.lease.internalPort, entry.lease.externalPort, 0)
      const response = await this.udpExchange({
        address: entry.gateway,
        port: NAT_PMP_PORT,
        packet,
        timeoutMs,
        accept: (msg, rinfo) => rinfo.port === NAT_PMP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      parseNatPmpMappingResponse(response, entry.transportProtocol, entry.lease.internalPort, true)
    } else {
      if (!entry.gateway || !entry.nonce) throw new NatMappingError('GATEWAY_MISSING', 'Missing PCP gateway or nonce')
      const packet = buildPcpMapRequest({
        nonce: entry.nonce,
        transportProtocol: entry.transportProtocol,
        internalPort: entry.lease.internalPort,
        suggestedExternalPort: entry.lease.externalPort,
        lifetimeSeconds: 0,
        clientAddress: entry.internalClient ?? this.internalClientAddress(),
        suggestedExternalAddress: entry.lease.externalAddress,
      })
      const response = await this.udpExchange({
        address: entry.gateway,
        port: PCP_PORT,
        packet,
        timeoutMs,
        accept: (msg, rinfo) => rinfo.port === PCP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      parsePcpMapResponse(response, {
        nonce: entry.nonce,
        transportProtocol: entry.transportProtocol,
        internalPort: entry.lease.internalPort,
        expectZeroLifetime: true,
      })
    }
    this.removeManaged(entry)
  }

  async revokeAll(): Promise<void> {
    const entries = [...this.managed.values()]
    const results = await Promise.allSettled(entries.map((entry) => this.revoke(entry.lease)))
    const failure = results.find((result): result is PromiseRejectedResult => result.status === 'rejected')
    if (failure) throw failure.reason
  }

  /**
   * Requires external reachability evidence in addition to protocol ACKs before
   * publishableEndpoint() can return an address. Failed verification revokes the mapping.
   */
  async mapAndVerify(request: MappingRequest, verifier?: (lease: MappingLease) => Promise<boolean>): Promise<MappingLease> {
    const lease = await this.mapPort(request)
    const verified = await this.verifyLease(lease, verifier)
    if (!verified) {
      await this.revoke(lease).catch(() => undefined)
      throw new NatMappingError('VERIFICATION_FAILED', 'Mapping did not pass external reachability verification')
    }
    return this.findManaged(lease)?.lease ?? lease
  }

  async verifyLease(lease: MappingLease, verifier = this.verifyExternal): Promise<boolean> {
    const entry = this.findManaged(lease)
    if (!verifier || !entry || entry.lease.expiresAt <= this.now()) return false
    const snapshot = { ...entry.lease }
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const ok = await Promise.race([
        verifier(snapshot),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new NatMappingError('VERIFY_TIMEOUT', 'External verification timed out')), this.opts.requestTimeoutMs)
        }),
      ])
      const current = this.findManaged(snapshot)
      if (ok !== true || !current || current !== entry || !leaseMatches(current.lease, snapshot)) {
        if (current === entry && entry) entry.externallyVerified = false
        return false
      }
      current.externallyVerified = true
      return true
    } catch {
      if (this.managed.get(entry.key) === entry) entry.externallyVerified = false
      return false
    } finally {
      if (timer) clearTimeout(timer)
    }
  }

  /** Returns a publishable WAN endpoint only for an unexpired, externally verified lease. */
  publishableEndpoint(lease: MappingLease): PublishableEndpoint | null {
    const entry = this.findManaged(lease)
    if (!entry || !entry.externallyVerified || entry.lease.expiresAt <= this.now()) return null
    if (!leaseMatches(entry.lease, lease) || !normalizeIpv4(entry.lease.externalAddress)) return null
    return { host: entry.lease.externalAddress, port: entry.lease.externalPort }
  }

  activeLeases(): MappingLease[] {
    const now = this.now()
    for (const entry of [...this.managed.values()]) {
      if (entry.lease.expiresAt <= now) this.removeManaged(entry)
    }
    return [...this.managed.values()].map((entry) => ({ ...entry.lease }))
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    for (const entry of [...this.managed.values()]) this.clearTimers(entry)
    this.managed.clear()
  }

  private assertOpen(): void {
    if (this.closed) throw new NatMappingError('MANAGER_CLOSED', 'NatMappingManager is closed')
  }

  private validateRequest(request: MappingRequest): {
    internalPort: number
    externalPort: number
    transportProtocol: MappingTransportProtocol
    lifetimeSeconds: number
    protocols: NatMappingProtocol[]
    internalAddress?: string
  } {
    const internalPort = assertPort(request.internalPort, 'internalPort')
    const externalPort = assertPort(request.externalPort ?? internalPort, 'externalPort')
    const transportProtocol = request.transportProtocol ?? 'TCP'
    if (transportProtocol !== 'TCP' && transportProtocol !== 'UDP') {
      throw new NatMappingError('INVALID_TRANSPORT', `Unsupported mapping transport ${String(transportProtocol)}`)
    }
    const internalAddress = request.internalAddress === undefined ? undefined : normalizeIpv4(request.internalAddress)
    if (request.internalAddress !== undefined && internalAddress === undefined) {
      throw new NatMappingError('INVALID_ADDRESS', `internalAddress must be IPv4, got ${request.internalAddress}`)
    }
    const requested = request.protocols
    const protocols = requested
      ? this.opts.protocols.filter((protocol) => requested.includes(protocol))
      : this.opts.protocols
    return {
      internalPort,
      externalPort,
      transportProtocol,
      lifetimeSeconds: assertLifetime(request.lifetimeSeconds ?? this.opts.defaultLifetimeSeconds),
      protocols,
      ...(internalAddress !== undefined ? { internalAddress } : {}),
    }
  }

  private async resolveTargets(protocols: readonly NatMappingProtocol[]): Promise<ProviderTarget[]> {
    const groups: ProviderTarget[][] = []
    for (const protocol of protocols) {
      const group: ProviderTarget[] = []
      if (protocol === 'upnp') {
        const igds = await this.discoverIgds()
        for (const igd of igds.slice(0, this.opts.maxGateways)) {
          group.push({ protocol: 'upnp', provider: igd.controlUrl, controlUrl: igd.controlUrl, serviceType: igd.serviceType })
        }
      } else {
        for (const gateway of this.opts.gateways.slice(0, this.opts.maxGateways)) {
          group.push({ protocol, provider: gateway, gateway })
        }
      }
      if (group.length > 0) groups.push(group)
    }
    const targets: ProviderTarget[] = []
    for (let round = 0; targets.length < this.opts.maxAttempts; round++) {
      let added = false
      for (const group of groups) {
        const item = group[round]
        if (!item) continue
        targets.push(item)
        added = true
        if (targets.length >= this.opts.maxAttempts) break
      }
      if (!added) break
    }
    return targets
  }

  private collectSsdpResponses(): Promise<string[]> {
    const locations: string[] = []
    let socket: UdpSocketLike
    try {
      socket = this.createUdpSocket()
    } catch (error) {
      return Promise.reject(new NatMappingError('SSDP_SOCKET', 'Unable to create SSDP UDP socket', { cause: error }))
    }
    return new Promise<string[]>((resolve) => {
      let done = false
      const finish = () => {
        if (done) return
        done = true
        clearTimeout(timer)
        socket.removeListener('message', onMessage)
        socket.removeListener('error', onError)
        try { socket.close() } catch { /* already closed */ }
        resolve(locations)
      }
      const onMessage = (msg: Buffer) => {
        if (done || locations.length >= this.opts.maxSsdpResponses) return
        const headers = parseSsdpHeaders(msg)
        if (!headers || !isInternetGatewayTarget(headers.st ?? headers.nt)) return
        const location = headers.location
        if (location && !locations.includes(location)) locations.push(location)
      }
      const onError = () => finish()
      const timer = setTimeout(finish, this.opts.discoveryTimeoutMs)
      socket.on('message', onMessage)
      socket.on('error', onError)
      const mxSeconds = Math.max(1, Math.min(5, Math.floor(this.opts.discoveryTimeoutMs / 1000) || 1))
      const search = [
        'M-SEARCH * HTTP/1.1',
        `HOST: ${this.opts.ssdpAddress}:${this.opts.ssdpPort}`,
        'MAN: "ssdp:discover"',
        `MX: ${mxSeconds}`,
        'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1',
        '',
        '',
      ].join('\r\n')
      try {
        socket.send(Buffer.from(search, 'utf8'), this.opts.ssdpPort, this.opts.ssdpAddress, (error) => {
          if (error) finish()
        })
      } catch {
        finish()
      }
    })
  }

  private internalClientAddress(requested?: string): string {
    const override = requested ? normalizeIpv4(requested) : (this.opts.internalAddress ?? '')
    if (override) return override
    const candidates: string[] = []
    for (const addresses of Object.values(os.networkInterfaces())) {
      for (const address of addresses ?? []) {
        const ipv4 = normalizeIpv4(address.address)
        if (ipv4 && !address.internal && ipv4 !== '0.0.0.0' && !candidates.includes(ipv4)) candidates.push(ipv4)
      }
    }
    const privateCandidate = candidates.find((ip) => {
      const [a, b] = ip.split('.').map(Number)
      return a === 10 || (a === 172 && (b ?? 0) >= 16 && (b ?? 0) <= 31) || (a === 192 && b === 168)
    })
    const selected = privateCandidate ?? candidates[0]
    if (!selected) throw new NatMappingError('NO_INTERNAL_ADDRESS', 'Could not select a non-loopback IPv4 internal client address')
    return selected
  }

  private budgetTimeout(deadline: number): number {
    const remainingMs = Math.ceil(deadline - this.now())
    if (remainingMs <= 0) throw new NatMappingError('PROBE_TIMEOUT', 'Mapping probe time budget exhausted')
    return Math.max(1, Math.min(this.opts.requestTimeoutMs, remainingMs))
  }

  private async createOnTarget(target: ProviderTarget, request: {
    internalPort: number
    externalPort: number
    transportProtocol: MappingTransportProtocol
    lifetimeSeconds: number
    internalAddress?: string
  }, deadline: number): Promise<MappingLease> {
    const entry: ManagedMapping = {
      key: mappingKey(target.protocol, target.provider, request.transportProtocol, request.internalPort),
      lease: {
        protocol: target.protocol,
        internalPort: request.internalPort,
        externalPort: request.externalPort,
        externalAddress: '',
        expiresAt: 0,
        provider: target.provider,
      },
      transportProtocol: request.transportProtocol,
      lifetimeSeconds: request.lifetimeSeconds,
      externallyVerified: false,
      renewFailures: 0,
      ...(target.controlUrl ? { controlUrl: target.controlUrl } : {}),
      ...(target.serviceType ? { serviceType: target.serviceType } : {}),
      ...(target.gateway ? { gateway: target.gateway } : {}),
    }
    if (target.protocol === 'upnp') {
      if (!entry.controlUrl || !entry.serviceType) throw new NatMappingError('UPNP_STATE', 'Missing UPnP target')
      const internalClient = this.internalClientAddress(request.internalAddress)
      entry.internalClient = internalClient
      try {
        await this.upnpSoap(entry.controlUrl, entry.serviceType, 'AddPortMapping', {
          NewRemoteHost: '',
          NewExternalPort: request.externalPort,
          NewProtocol: request.transportProtocol,
          NewInternalPort: request.internalPort,
          NewInternalClient: internalClient,
          NewEnabled: 1,
          NewPortMappingDescription: this.opts.description,
          NewLeaseDuration: request.lifetimeSeconds,
        }, this.budgetTimeout(deadline))
      } catch (error) {
        if (!(error instanceof NatMappingError) || error.upnpErrorCode !== 718) throw error
        await this.upnpSoap(entry.controlUrl, entry.serviceType, 'AddPortMapping', {
          NewRemoteHost: '',
          NewExternalPort: request.externalPort,
          NewProtocol: request.transportProtocol,
          NewInternalPort: request.internalPort,
          NewInternalClient: internalClient,
          NewEnabled: 1,
          NewPortMappingDescription: this.opts.description,
          NewLeaseDuration: 0,
        }, this.budgetTimeout(deadline))
      }
      const ipBody = await this.upnpSoap(entry.controlUrl, entry.serviceType, 'GetExternalIPAddress', {}, this.budgetTimeout(deadline))
      const externalAddress = normalizeIpv4(xmlTagValue(ipBody, 'NewExternalIPAddress') ?? '')
      if (!externalAddress || externalAddress === '0.0.0.0') {
        throw new NatMappingError('UPNP_EXTERNAL_IP', 'UPnP GetExternalIPAddress returned no usable IPv4 address')
      }
      entry.lease = {
        protocol: 'upnp',
        internalPort: request.internalPort,
        externalPort: request.externalPort,
        externalAddress,
        expiresAt: this.now() + request.lifetimeSeconds * 1000,
        provider: target.provider,
      }
    } else if (target.protocol === 'nat-pmp') {
      if (!entry.gateway) throw new NatMappingError('GATEWAY_MISSING', 'Missing NAT-PMP gateway')
      const addressResponse = await this.udpExchange({
        address: entry.gateway,
        port: NAT_PMP_PORT,
        packet: buildNatPmpExternalAddressRequest(),
        timeoutMs: this.budgetTimeout(deadline),
        accept: (_msg, rinfo) => rinfo.port === NAT_PMP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      const externalAddress = parseNatPmpExternalAddressResponse(addressResponse)
      const mapResponse = await this.udpExchange({
        address: entry.gateway,
        port: NAT_PMP_PORT,
        packet: buildNatPmpMappingRequest(request.transportProtocol, request.internalPort, request.externalPort, request.lifetimeSeconds),
        timeoutMs: this.budgetTimeout(deadline),
        accept: (_msg, rinfo) => rinfo.port === NAT_PMP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      const parsed = parseNatPmpMappingResponse(mapResponse, request.transportProtocol, request.internalPort)
      entry.lease = {
        protocol: 'nat-pmp',
        internalPort: parsed.internalPort,
        externalPort: parsed.externalPort,
        externalAddress,
        expiresAt: this.now() + parsed.lifetimeSeconds * 1000,
        provider: target.provider,
      }
      entry.lifetimeSeconds = Math.min(request.lifetimeSeconds, parsed.lifetimeSeconds)
    } else {
      if (!entry.gateway) throw new NatMappingError('GATEWAY_MISSING', 'Missing PCP gateway')
      const nonce = randomPcpNonce()
      entry.nonce = nonce
      const internalClient = this.internalClientAddress(request.internalAddress)
      entry.internalClient = internalClient
      const response = await this.udpExchange({
        address: entry.gateway,
        port: PCP_PORT,
        packet: buildPcpMapRequest({
          nonce,
          transportProtocol: request.transportProtocol,
          internalPort: request.internalPort,
          suggestedExternalPort: request.externalPort,
          lifetimeSeconds: request.lifetimeSeconds,
          clientAddress: internalClient,
        }),
        timeoutMs: this.budgetTimeout(deadline),
        accept: (_msg, rinfo) => rinfo.port === PCP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      const parsed = parsePcpMapResponse(response, { nonce, transportProtocol: request.transportProtocol, internalPort: request.internalPort })
      entry.lease = {
        protocol: 'pcp',
        internalPort: request.internalPort,
        externalPort: parsed.externalPort,
        externalAddress: parsed.externalAddress,
        expiresAt: this.now() + parsed.lifetimeSeconds * 1000,
        provider: target.provider,
      }
      entry.lifetimeSeconds = Math.min(request.lifetimeSeconds, parsed.lifetimeSeconds)
    }
    this.managed.set(entry.key, entry)
    this.schedule(entry)
    return { ...entry.lease }
  }

  private async renewManaged(entry: ManagedMapping, lifetimeSeconds: number): Promise<ManagedMapping> {
    const previous = entry.lease
    let next: MappingLease
    if (entry.lease.protocol === 'upnp') {
      if (!entry.controlUrl || !entry.serviceType || !entry.internalClient) throw new NatMappingError('UPNP_STATE', 'Incomplete UPnP renewal state')
      const renewArgs = {
        NewRemoteHost: '',
        NewExternalPort: previous.externalPort,
        NewProtocol: entry.transportProtocol,
        NewInternalPort: previous.internalPort,
        NewInternalClient: entry.internalClient,
        NewEnabled: 1,
        NewPortMappingDescription: this.opts.description,
      }
      try {
        await this.upnpSoap(entry.controlUrl, entry.serviceType, 'AddPortMapping', {
          ...renewArgs,
          NewLeaseDuration: lifetimeSeconds,
        }, this.opts.requestTimeoutMs)
      } catch (error) {
        if (!(error instanceof NatMappingError) || error.upnpErrorCode !== 718) throw error
        await this.upnpSoap(entry.controlUrl, entry.serviceType, 'AddPortMapping', {
          ...renewArgs,
          NewLeaseDuration: 0,
        }, this.opts.requestTimeoutMs)
      }
      const ipBody = await this.upnpSoap(entry.controlUrl, entry.serviceType, 'GetExternalIPAddress', {}, this.opts.requestTimeoutMs)
      const externalAddress = normalizeIpv4(xmlTagValue(ipBody, 'NewExternalIPAddress') ?? '')
      if (!externalAddress || externalAddress === '0.0.0.0') throw new NatMappingError('UPNP_EXTERNAL_IP', 'UPnP renewal could not confirm external IP')
      next = { ...previous, externalAddress, expiresAt: this.now() + lifetimeSeconds * 1000 }
    } else if (entry.lease.protocol === 'nat-pmp') {
      if (!entry.gateway) throw new NatMappingError('GATEWAY_MISSING', 'Missing NAT-PMP gateway')
      const mapResponse = await this.udpExchange({
        address: entry.gateway,
        port: NAT_PMP_PORT,
        packet: buildNatPmpMappingRequest(entry.transportProtocol, previous.internalPort, previous.externalPort, lifetimeSeconds),
        timeoutMs: this.opts.requestTimeoutMs,
        accept: (_msg, rinfo) => rinfo.port === NAT_PMP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      const parsed = parseNatPmpMappingResponse(mapResponse, entry.transportProtocol, previous.internalPort)
      next = {
        ...previous,
        externalPort: parsed.externalPort,
        expiresAt: this.now() + parsed.lifetimeSeconds * 1000,
      }
      lifetimeSeconds = Math.min(lifetimeSeconds, parsed.lifetimeSeconds)
    } else {
      if (!entry.gateway || !entry.nonce) throw new NatMappingError('GATEWAY_MISSING', 'Missing PCP renewal state')
      const mapResponse = await this.udpExchange({
        address: entry.gateway,
        port: PCP_PORT,
        packet: buildPcpMapRequest({
          nonce: entry.nonce,
          transportProtocol: entry.transportProtocol,
          internalPort: previous.internalPort,
          suggestedExternalPort: previous.externalPort,
          lifetimeSeconds,
          clientAddress: entry.internalClient ?? this.internalClientAddress(),
          suggestedExternalAddress: previous.externalAddress,
        }),
        timeoutMs: this.opts.requestTimeoutMs,
        accept: (_msg, rinfo) => rinfo.port === PCP_PORT && normalizeIpv4(rinfo.address) === entry.gateway,
      })
      const parsed = parsePcpMapResponse(mapResponse, {
        nonce: entry.nonce,
        transportProtocol: entry.transportProtocol,
        internalPort: previous.internalPort,
      })
      next = {
        ...previous,
        externalPort: parsed.externalPort,
        externalAddress: parsed.externalAddress,
        expiresAt: this.now() + parsed.lifetimeSeconds * 1000,
      }
      lifetimeSeconds = Math.min(lifetimeSeconds, parsed.lifetimeSeconds)
    }
    const endpointUnchanged = next.externalAddress === previous.externalAddress && next.externalPort === previous.externalPort
    if (!endpointUnchanged) entry.externallyVerified = false
    this.managed.delete(entry.key)
    entry.lifetimeSeconds = lifetimeSeconds
    entry.lease = next
    entry.key = mappingKey(next.protocol, next.provider, entry.transportProtocol, next.internalPort)
    entry.renewFailures = 0
    this.managed.set(entry.key, entry)
    this.schedule(entry)
    return entry
  }

  private findManaged(lease: MappingLease): ManagedMapping | undefined {
    for (const entry of this.managed.values()) {
      if (entry.lease.protocol !== lease.protocol || entry.lease.provider !== lease.provider) continue
      if (entry.lease.internalPort !== lease.internalPort) continue
      return entry
    }
    return undefined
  }

  private clearTimers(entry: ManagedMapping): void {
    if (entry.renewTimer) clearTimeout(entry.renewTimer)
    if (entry.expiryTimer) clearTimeout(entry.expiryTimer)
    entry.renewTimer = undefined
    entry.expiryTimer = undefined
  }

  private removeManaged(entry: ManagedMapping): void {
    this.clearTimers(entry)
    if (this.managed.get(entry.key) === entry) this.managed.delete(entry.key)
    entry.externallyVerified = false
  }

  private schedule(entry: ManagedMapping): void {
    this.clearTimers(entry)
    const remainingMs = entry.lease.expiresAt - this.now()
    if (remainingMs <= 0) {
      this.removeManaged(entry)
      return
    }
    const leadMs = Math.min(this.opts.renewBeforeMs, remainingMs / 3)
    const renewDelayMs = Math.max(1, Math.floor(remainingMs - leadMs))
    entry.renewTimer = setTimeout(() => {
      this.runAutoRenew(entry)
    }, renewDelayMs)
    entry.renewTimer.unref?.()
    entry.expiryTimer = setTimeout(() => {
      if (this.managed.get(entry.key) === entry) this.removeManaged(entry)
    }, remainingMs)
    entry.expiryTimer.unref?.()
  }

  private runAutoRenew(entry: ManagedMapping): void {
    if (this.closed || this.managed.get(entry.key) !== entry) return
    if (entry.lease.expiresAt <= this.now()) {
      this.removeManaged(entry)
      return
    }
    void this.renewManaged(entry, entry.lifetimeSeconds).catch(() => {
      if (this.closed || this.managed.get(entry.key) !== entry) return
      entry.renewFailures += 1
      if (entry.renewFailures >= this.opts.maxRenewFailures || entry.lease.expiresAt <= this.now()) return
      const retryDelayMs = Math.max(1, Math.min(5000, entry.lease.expiresAt - this.now() - 1))
      entry.renewTimer = setTimeout(() => this.runAutoRenew(entry), retryDelayMs)
      entry.renewTimer.unref?.()
    })
  }

  private async upnpSoap(controlUrl: string, serviceType: string, action: string, args: Record<string, string | number>, timeoutMs: number): Promise<string> {
    const fields = Object.entries(args)
      .map(([key, value]) => `<${key}>${escapeXml(String(value))}</${key}>`)
      .join('')
    const envelope = [
      '<?xml version="1.0" encoding="utf-8"?>',
      '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">',
      '<s:Body>',
      `<u:${action} xmlns:u="${escapeXml(serviceType)}">${fields}</u:${action}>`,
      '</s:Body></s:Envelope>',
    ].join('')
    const response = await this.httpHandler({
      url: controlUrl,
      method: 'POST',
      headers: {
        'Content-Type': 'text/xml; charset="utf-8"',
        SOAPAction: `"${serviceType}#${action}"`,
        'Content-Length': String(Buffer.byteLength(envelope, 'utf8')),
      },
      body: envelope,
      timeoutMs,
      maxBytes: this.opts.maxHttpBodyBytes,
    })
    const fault = parseSoapFault(response.body)
    if (fault) {
      throw new NatMappingError('UPNP_FAULT', `UPnP ${action} failed: ${fault.code} ${fault.description}`, { upnpErrorCode: fault.code })
    }
    if (response.statusCode < 200 || response.statusCode >= 300 || !soapResponseTag(response.body, action)) {
      throw new NatMappingError('UPNP_RESPONSE', `UPnP ${action} returned HTTP ${response.statusCode} without a matching SOAP response`)
    }
    return response.body
  }

  private udpExchange(options: {
    address: string
    port: number
    packet: Buffer
    timeoutMs: number
    accept: (msg: Buffer, rinfo: UdpRemoteInfo) => boolean
  }): Promise<Buffer> {
    let socket: UdpSocketLike
    try {
      socket = this.createUdpSocket()
    } catch (error) {
      return Promise.reject(new NatMappingError('UDP_SOCKET', 'Unable to create UDP socket', { cause: error }))
    }
    return new Promise<Buffer>((resolve, reject) => {
      let settled = false
      const finish = (error?: unknown, value?: Buffer) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        socket.removeListener('message', onMessage)
        socket.removeListener('error', onError)
        try { socket.close() } catch { /* already closed */ }
        if (error !== undefined) reject(error)
        else resolve(value as Buffer)
      }
      const onMessage = (msg: Buffer, rinfo: UdpRemoteInfo) => {
        if (!options.accept(msg, rinfo)) return
        finish(undefined, msg)
      }
      const onError = (error: Error) => finish(new NatMappingError('UDP_ERROR', `UDP socket error: ${error.message}`, { cause: error }))
      const timer = setTimeout(() => {
        finish(new NatMappingError('UDP_TIMEOUT', `UDP response from ${options.address}:${options.port} timed out after ${options.timeoutMs} ms`))
      }, options.timeoutMs)
      socket.on('message', onMessage)
      socket.on('error', onError)
      try {
        socket.send(options.packet, options.port, options.address, (error) => {
          if (error) finish(new NatMappingError('UDP_SEND', `UDP send failed: ${error.message}`, { cause: error }))
        })
      } catch (error) {
        finish(new NatMappingError('UDP_SEND', 'UDP send threw', { cause: error }))
      }
    })
  }
}
