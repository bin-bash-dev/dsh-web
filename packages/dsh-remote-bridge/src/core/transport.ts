import { createHash } from 'node:crypto'
import { isIPv4, isIPv6 } from 'node:net'

export const CAP_TRANSPORT_P2P = 'transport.p2p.v1'
export const TRANSPORT_BUNDLE_VERSION = 1 as const
export const TRANSPORT_BUNDLE_TTL_MS = 60_000
export const TRANSPORT_BUNDLE_REFRESH_MS = 30_000
export const TRANSPORT_BUNDLE_MAX_TTL_MS = 120_000
export const TRANSPORT_SIGNING_PREFIX = 'WhaleTransportBundleV1\n'
export const TRANSPORT_MAX_CANDIDATES = 32
export const TRANSPORT_MAX_BUNDLE_BYTES = 32 * 1024

export type AddressFamily = 'ipv4' | 'ipv6' | 'any'
export type CandidateType = 'host' | 'server-reflexive' | 'relay'
export type TransportKind = 'tcp' | 'udp'
export type CarrierKind = 'websocket' | 'quic'
export type TcpMode = 'passive' | 'simultaneous-open'

export interface TransportCandidate {
  readonly candidateId: string
  readonly candidateType: CandidateType
  readonly addressFamily: AddressFamily
  readonly transport: TransportKind
  readonly carrier: CarrierKind
  readonly tcpMode?: TcpMode
  readonly tier: 0 | 1 | 2 | 3
  readonly origin: string
  readonly expiresAt?: number
}

export interface TransportBundle {
  readonly version: typeof TRANSPORT_BUNDLE_VERSION
  readonly hostIdentity: string
  readonly hostPublicKey: string
  readonly bootId: string
  readonly generation: number
  readonly issuedAt: number
  readonly expiresAt: number
  readonly capabilities: readonly string[]
  readonly candidates: readonly TransportCandidate[]
  readonly nonce: string
  readonly sig: string
}

export interface HostTransportFace {
  readonly available: () => boolean
  readonly bundle: (forceFresh?: boolean) => TransportBundle | undefined
}

export interface ParsedWsOrigin {
  readonly scheme: 'ws' | 'wss'
  readonly hostname: string
  readonly authorityHost: string
  readonly port: number
  readonly family: AddressFamily
}

function canonicalize(value: unknown): string {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('JCS numbers must be safe integers')
    return String(value)
  }
  if (Array.isArray(value)) return '[' + value.map(item => canonicalize(item)).join(',') + ']'
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value)
    if (proto !== Object.prototype && proto !== null) throw new Error('JCS objects must be plain records')
    const record = value as Record<string, unknown>
    const keys = Object.keys(record).sort()
    return '{' + keys.map(key => JSON.stringify(key) + ':' + canonicalize(record[key])).join(',') + '}'
  }
  throw new Error('unsupported JCS value')
}

export function canonicalTransportJson(value: unknown): string {
  return canonicalize(value)
}

export function transportSigningBytes(bundle: TransportBundle): Buffer {
  const unsigned: Record<string, unknown> = { ...bundle }
  delete unsigned.sig
  return Buffer.concat([
    Buffer.from(TRANSPORT_SIGNING_PREFIX, 'utf8'),
    Buffer.from(canonicalize(unsigned), 'utf8'),
  ])
}

function ipv4Octets(address: string): readonly number[] | undefined {
  if (!isIPv4(address)) return undefined
  return address.split('.').map(part => Number(part))
}

export function isLanIPv4Address(address: string): boolean {
  const octets = ipv4Octets(address)
  if (octets === undefined) return false
  const [a = 0, b = 0] = octets
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)
}

export function isLanIPv6Address(address: string): boolean {
  if (!isIPv6(address) || address.includes('.') || address.includes('%')) return false
  const first = address.split(':')[0]
  if (first === undefined || first === '') return false
  const hextet = Number.parseInt(first, 16)
  return (hextet & 0xfe00) === 0xfc00 || (hextet & 0xffc0) === 0xfe80
}

function isIpv6MulticastOrSpecial(address: string): boolean {
  if (!isIPv6(address) || address.includes('.') || address.includes('%')) return true
  if (address === '::' || address === '::1') return true
  const first = address.split(':')[0]
  const hextet = first === undefined || first === '' ? 0 : Number.parseInt(first, 16)
  return (hextet & 0xff00) === 0xff00
}

export function isPublishableDirectAddress(family: AddressFamily, hostname: string): boolean {
  if (family === 'ipv4') {
    const octets = ipv4Octets(hostname)
    if (octets === undefined) return false
    const [a = 0, b = 0] = octets
    if (a === 0 || a === 127 || a >= 224) return false
    if (a === 100 && b >= 64 && b <= 127) return false
    if (a === 198 && (b === 18 || b === 19)) return false
    return true
  }
  if (family === 'ipv6') return !isIpv6MulticastOrSpecial(hostname)
  return false
}

export function parseCanonicalWsOrigin(origin: string): ParsedWsOrigin | undefined {
  if (origin === '' || origin.length > 512 || /[\s@?#]/.test(origin)) return undefined
  const match = /^(ws|wss):\/\/(.+)$/.exec(origin)
  if (match === null) return undefined
  const scheme = match[1] as 'ws' | 'wss'
  const authority = match[2] ?? ''
  if (authority === '' || authority.includes('/')) return undefined
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return undefined
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') return undefined
  const portMatch = /:(\d+)$/.exec(authority)
  if (portMatch === null) return undefined
  const portText = portMatch[1] ?? ''
  if (!/^(?:[1-9]\d{0,4})$/.test(portText) || Number(portText) > 65_535) return undefined
  const rawHost = authority.slice(0, authority.length - portText.length - 1)
  if (url.hostname !== rawHost) return undefined
  if (rawHost.startsWith('[') && rawHost.endsWith(']')) {
    const inner = rawHost.slice(1, -1)
    if (!isIPv6(inner) || inner.includes('.') || inner.includes('%')) return undefined
    return { scheme, hostname: inner, authorityHost: rawHost, port: Number(portText), family: 'ipv6' }
  }
  if (isIPv4(rawHost)) return { scheme, hostname: rawHost, authorityHost: rawHost, port: Number(portText), family: 'ipv4' }
  if (rawHost.length > 253 || rawHost.endsWith('.')) return undefined
  const labels = rawHost.split('.')
  if (!labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return undefined
  return { scheme, hostname: rawHost, authorityHost: rawHost, port: Number(portText), family: 'any' }
}

export function canonicalHostTier(parsed: ParsedWsOrigin): 0 | 1 | undefined {
  const lan = parsed.family === 'ipv4'
    ? isLanIPv4Address(parsed.hostname)
    : parsed.family === 'ipv6' && isLanIPv6Address(parsed.hostname)
  if (lan) return 0
  return parsed.scheme === 'wss' ? 1 : undefined
}

export function candidateIdOf(candidate: Omit<TransportCandidate, 'candidateId'> | TransportCandidate): string {
  const parsed = parseCanonicalWsOrigin(candidate.origin)
  if (parsed === undefined) throw new Error('candidate origin is not canonical')
  const lowerAuthority = parsed.scheme + '://' + (parsed.family === 'ipv6' ? `[${parsed.hostname.toLowerCase()}]` : parsed.hostname.toLowerCase())
  const tuple = [
    candidate.candidateType,
    candidate.addressFamily,
    candidate.transport,
    candidate.carrier,
    candidate.tcpMode ?? '',
    lowerAuthority,
    parsed.port,
    candidate.tier,
  ]
  return createHash('sha256').update(JSON.stringify(tuple), 'utf8').digest('base64url').slice(0, 22)
}

export function hostCandidateForOrigin(origin: string): TransportCandidate | undefined {
  const parsed = parseCanonicalWsOrigin(origin)
  if (parsed === undefined) return undefined
  if (parsed.family === 'any') {
    if (parsed.scheme !== 'wss') return undefined
  } else if (!isPublishableDirectAddress(parsed.family, parsed.hostname)) {
    return undefined
  }
  const tier = canonicalHostTier(parsed)
  if (tier === undefined) return undefined
  const draft = {
    candidateType: 'host' as const,
    addressFamily: parsed.family,
    transport: 'tcp' as const,
    carrier: 'websocket' as const,
    tcpMode: 'passive' as const,
    tier,
    origin,
  }
  return { candidateId: candidateIdOf(draft), ...draft }
}
