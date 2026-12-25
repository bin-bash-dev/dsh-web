import dgram from 'node:dgram'
import { networkInterfaces, type NetworkInterfaceInfo } from 'node:os'
import { isIP } from 'node:net'
import { isUnadvertisableInterface } from './lan.ts'

export const MDNS_SERVICE_TYPE = '_whale-remote._tcp'
export const MDNS_SERVICE_FQDN = '_whale-remote._tcp.local'
export const MDNS_META_SERVICE_FQDN = '_services._dns-sd._udp.local'
export const MDNS_MULTICAST_ADDRESS = '224.0.0.251'
export const MDNS_DEFAULT_PORT = 5353
export const MDNS_RECORD_TTL_SECONDS = 120

const TYPE_A = 1
const TYPE_PTR = 12
const TYPE_TXT = 16
const TYPE_AAAA = 28
const TYPE_SRV = 33
const TYPE_ANY = 255
const CLASS_IN = 0x0001
const CLASS_IN_CACHE_FLUSH = 0x8001

export interface MdnsRemoteInfo {
  readonly address: string
  readonly port: number
}

export interface MdnsSocket {
  on(event: 'message', listener: (msg: Buffer, rinfo: MdnsRemoteInfo) => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  removeListener(event: 'message', listener: (msg: Buffer, rinfo: MdnsRemoteInfo) => void): unknown
  removeListener(event: 'error', listener: (error: Error) => void): unknown
  bind(port: number, address: string, callback?: () => void): void
  addMembership(multicastAddress: string): void
  dropMembership(multicastAddress: string): void
  setMulticastTTL?(ttl: number): void
  send(msg: Uint8Array, port: number, address: string, callback?: (error: Error | null) => void): void
  close(callback?: () => void): void
}

export interface MdnsTxtHints {
  readonly hostIdentity?: string | undefined
  readonly bootId?: string | undefined
  readonly version?: string | undefined
}

export function buildBonjourTxtEntries(hints: MdnsTxtHints): string[] {
  const entries: string[] = []
  if (typeof hints.hostIdentity === 'string' && /^[A-Za-z0-9_-]{43}$/.test(hints.hostIdentity)) {
    entries.push(`hostIdentity=${hints.hostIdentity}`)
  }
  if (typeof hints.bootId === 'string' && /^[A-Za-z0-9_-]{22}$/.test(hints.bootId)) {
    entries.push(`bootId=${hints.bootId}`)
  }
  const version = hints.version ?? '1'
  if (version.length >= 1 && version.length <= 32 && [...version].every(ch => {
    const code = ch.charCodeAt(0)
    return code >= 0x20 && code <= 0x7e
  })) {
    entries.push(`v=${version}`)
  }
  return entries
}

export function encodeDnsName(name: string): Buffer {
  const normalized = name.replace(/\.$/, '')
  if (normalized === '') return Buffer.from([0])
  const labels = normalized.split('.')
  const parts: Buffer[] = []
  for (const label of labels) {
    const bytes = Buffer.from(label, 'utf8')
    if (bytes.length < 1 || bytes.length > 63) throw new Error('mDNS label length out of range')
    parts.push(Buffer.from([bytes.length]), bytes)
  }
  parts.push(Buffer.from([0]))
  return Buffer.concat(parts)
}

export function decodeDnsName(packet: Buffer, startOffset: number): { name: string; nextOffset: number } | undefined {
  if (startOffset < 0 || startOffset >= packet.length) return undefined
  const labels: string[] = []
  let offset = startOffset
  let nextOffset = -1
  let jumps = 0
  while (offset < packet.length) {
    const length = packet[offset]!
    if (length === 0) {
      if (nextOffset === -1) nextOffset = offset + 1
      return { name: labels.join('.'), nextOffset }
    }
    if ((length & 0xc0) === 0xc0) {
      if (offset + 1 >= packet.length || jumps >= 16) return undefined
      const pointer = ((length & 0x3f) << 8) | packet[offset + 1]!
      if (pointer >= packet.length || pointer >= offset) return undefined
      if (nextOffset === -1) nextOffset = offset + 2
      offset = pointer
      jumps += 1
      continue
    }
    if ((length & 0xc0) !== 0 || offset + 1 + length > packet.length) return undefined
    labels.push(packet.subarray(offset + 1, offset + 1 + length).toString('latin1'))
    offset += 1 + length
  }
  return undefined
}

export function encodeTxtData(entries: readonly string[]): Buffer {
  const parts: Buffer[] = []
  for (const entry of entries) {
    const bytes = Buffer.from(entry, 'utf8')
    if (bytes.length < 1 || bytes.length > 255) throw new Error('mDNS TXT entry length out of range')
    parts.push(Buffer.from([bytes.length]), bytes)
  }
  return parts.length === 0 ? Buffer.from([0]) : Buffer.concat(parts)
}

export function decodeTxtData(data: Buffer): string[] {
  const entries: string[] = []
  let offset = 0
  while (offset < data.length) {
    const length = data[offset]!
    offset += 1
    if (length === 0 || offset + length > data.length) continue
    entries.push(data.subarray(offset, offset + length).toString('utf8'))
    offset += length
  }
  return entries
}

function encodeRr(name: string, type: number, rrClass: number, ttl: number, rdata: Buffer): Buffer {
  const header = Buffer.alloc(10)
  header.writeUInt16BE(type, 0)
  header.writeUInt16BE(rrClass, 2)
  header.writeUInt32BE(ttl, 4)
  header.writeUInt16BE(rdata.byteLength, 8)
  return Buffer.concat([encodeDnsName(name), header, rdata])
}

function encodePtr(name: string, target: string, ttl: number): Buffer {
  return encodeRr(name, TYPE_PTR, CLASS_IN, ttl, encodeDnsName(target))
}

interface MdnsAnswerRecord {
  readonly name: string
  readonly type: number
  readonly rdata: () => Buffer
  readonly target?: string
  readonly srvPort?: number
  readonly rrClass: number
}

function encodeIpv6Rdata(address: string): Buffer | undefined {
  const bare = address.replace(/^\[|\]$/g, '')
  if (bare.includes('%') || bare.includes('.') || isIP(bare) !== 6) return undefined
  const sections = bare.split('::')
  if (sections.length > 2) return undefined
  const left = sections[0] === '' || sections[0] === undefined ? [] : sections[0].split(':')
  const right = sections.length === 2
    ? (sections[1] === '' || sections[1] === undefined ? [] : sections[1].split(':'))
    : []
  if (sections.length === 1 && left.length !== 8) return undefined
  const missing = 8 - left.length - right.length
  if (sections.length === 2 && missing < 1) return undefined
  const groups = sections.length === 2 ? [...left, ...Array<string>(missing).fill('0'), ...right] : left
  if (groups.length !== 8) return undefined
  const bytes = Buffer.alloc(16)
  for (let index = 0; index < groups.length; index += 1) {
    const group = groups[index] ?? '0'
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return undefined
    bytes.writeUInt16BE(Number.parseInt(group, 16), index * 2)
  }
  return bytes
}

export interface MdnsRecordSetOptions {
  readonly instanceFqdn: string
  readonly hostFqdn: string
  readonly port: number
  readonly addresses: readonly string[]
  readonly txt: readonly string[]
  readonly serviceFqdn?: string
}

function collectRecords(input: MdnsRecordSetOptions): MdnsAnswerRecord[] {
  const serviceFqdn = input.serviceFqdn ?? MDNS_SERVICE_FQDN
  const records: MdnsAnswerRecord[] = [
    { name: serviceFqdn, type: TYPE_PTR, rrClass: CLASS_IN, rdata: () => Buffer.alloc(0), target: input.instanceFqdn },
    { name: MDNS_META_SERVICE_FQDN, type: TYPE_PTR, rrClass: CLASS_IN, rdata: () => Buffer.alloc(0), target: serviceFqdn },
    { name: input.instanceFqdn, type: TYPE_SRV, rrClass: CLASS_IN_CACHE_FLUSH, rdata: () => Buffer.alloc(0), target: input.hostFqdn, srvPort: input.port },
    { name: input.instanceFqdn, type: TYPE_TXT, rrClass: CLASS_IN_CACHE_FLUSH, rdata: () => encodeTxtData(input.txt) },
  ]
  for (const address of input.addresses) {
    if (isIP(address) === 4) {
      records.push({
        name: input.hostFqdn,
        type: TYPE_A,
        rrClass: CLASS_IN_CACHE_FLUSH,
        rdata: () => Buffer.from(address.split('.').map(part => Number(part))),
      })
    } else {
      const rdata = encodeIpv6Rdata(address)
      if (rdata !== undefined) {
        records.push({ name: input.hostFqdn, type: TYPE_AAAA, rrClass: CLASS_IN_CACHE_FLUSH, rdata: () => rdata })
      }
    }
  }
  return records
}

function encodeRecordSet(records: readonly MdnsAnswerRecord[], ttl: number): Buffer {
  const parts = records.map((record) => {
    let rdata: Buffer
    if (record.type === TYPE_PTR) rdata = encodeDnsName(record.target ?? '')
    else if (record.type === TYPE_SRV) {
      const fixed = Buffer.alloc(6)
      fixed.writeUInt16BE(0, 0)
      fixed.writeUInt16BE(0, 2)
      fixed.writeUInt16BE(record.srvPort ?? 0, 4)
      rdata = Buffer.concat([fixed, encodeDnsName(record.target ?? '')])
    } else rdata = record.rdata()
    return encodeRr(record.name, record.type, record.rrClass, ttl, rdata)
  })
  const header = Buffer.alloc(12)
  header.writeUInt16BE(0x8400, 2)
  header.writeUInt16BE(records.length, 6)
  return Buffer.concat([header, ...parts])
}

export function buildMdnsResponsePacket(input: MdnsRecordSetOptions & { readonly ttl?: number }): Buffer {
  return encodeRecordSet(collectRecords(input), input.ttl ?? MDNS_RECORD_TTL_SECONDS)
}

export interface MdnsQuestion {
  readonly name: string
  readonly type: number
  readonly qu: boolean
}

export interface ParsedMdnsQuery {
  readonly isQuery: boolean
  readonly questions: readonly MdnsQuestion[]
  readonly knownAnswers: ReadonlySet<string>
}

export function parseMdnsQuery(packet: Buffer): ParsedMdnsQuery | undefined {
  if (packet.length < 12) return undefined
  const flags = packet.readUInt16BE(2)
  const qdCount = packet.readUInt16BE(4)
  const anCount = packet.readUInt16BE(6)
  const questions: MdnsQuestion[] = []
  const known = new Set<string>()
  let offset = 12
  for (let index = 0; index < qdCount; index += 1) {
    const decoded = decodeDnsName(packet, offset)
    if (decoded === undefined || decoded.nextOffset + 4 > packet.length) return undefined
    const type = packet.readUInt16BE(decoded.nextOffset)
    const qclass = packet.readUInt16BE(decoded.nextOffset + 2)
    questions.push({ name: decoded.name.toLowerCase(), type, qu: (qclass & 0x8000) !== 0 })
    offset = decoded.nextOffset + 4
  }
  for (let index = 0; index < anCount; index += 1) {
    const decoded = decodeDnsName(packet, offset)
    if (decoded === undefined || decoded.nextOffset + 10 > packet.length) return undefined
    const type = packet.readUInt16BE(decoded.nextOffset)
    const rdLength = packet.readUInt16BE(decoded.nextOffset + 8)
    known.add(`${decoded.name.toLowerCase()}|${String(type)}`)
    offset = decoded.nextOffset + 10 + rdLength
    if (offset > packet.length) return undefined
  }
  return { isQuery: (flags & 0x8000) === 0 && (flags & 0x7800) === 0, questions, knownAnswers: known }
}

export function sanitizeMdnsLabel(value: string, fallback: string): string {
  const clean = value.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50)
  return clean === '' ? fallback : clean
}

export function isMdnsAdvertisableAddress(address: string, allowLoopback = false): boolean {
  const bare = address.trim().replace(/^\[|\]$/g, '')
  if (bare.includes('%') || bare === '0.0.0.0' || bare === '::') return false
  if (isIP(bare) === 4) {
    const first = Number(bare.split('.')[0])
    if (first === 169 || first >= 224) return false
    if (!allowLoopback && first === 127) return false
    return true
  }
  if (isIP(bare) === 6) {
    const lower = bare.toLowerCase()
    if (lower.includes('.') || lower.startsWith('fe80:') || lower.startsWith('ff')) return false
    if (!allowLoopback && lower === '::1') return false
    return encodeIpv6Rdata(lower) !== undefined
  }
  return false
}

export interface MdnsResponderOptions extends MdnsTxtHints {
  readonly port: number
  readonly bindHost?: string
  readonly instanceName?: string
  readonly hostName?: string
  readonly addresses?: readonly string[] | (() => readonly string[])
  readonly interfaces?: () => NodeJS.Dict<NetworkInterfaceInfo[]>
  readonly allowLoopback?: boolean
  readonly multicastAddress?: string
  readonly mdnsPort?: number
  readonly createSocket?: () => MdnsSocket
  readonly announceIntervalMs?: number
  readonly log?: (message: string) => void
}

export class MdnsResponder {
  readonly #options: MdnsResponderOptions
  readonly #serviceFqdn = MDNS_SERVICE_FQDN
  readonly #multicastAddress: string
  readonly #mdnsPort: number
  #socket: MdnsSocket | undefined
  #running = false
  #bound = false
  #reannounceTimer: ReturnType<typeof setInterval> | undefined
  #followUpTimer: ReturnType<typeof setTimeout> | undefined
  readonly instanceFqdn: string
  readonly hostFqdn: string

  constructor(options: MdnsResponderOptions) {
    this.#options = options
    this.#multicastAddress = options.multicastAddress ?? MDNS_MULTICAST_ADDRESS
    this.#mdnsPort = options.mdnsPort ?? MDNS_DEFAULT_PORT
    const fallback = `whale-${String(options.port)}`
    const baseLabel = sanitizeMdnsLabel(options.instanceName ?? (options.hostIdentity !== undefined ? `whale-${options.hostIdentity.slice(0, 8)}` : fallback), fallback)
    const hostLabel = sanitizeMdnsLabel(options.hostName ?? `${baseLabel}-local`, `${baseLabel}-local`)
    this.instanceFqdn = `${baseLabel}.${this.#serviceFqdn}`
    this.hostFqdn = `${hostLabel}.local`
  }

  get running(): boolean {
    return this.#running
  }

  get port(): number {
    return this.#options.port
  }

  txtEntries(): string[] {
    return buildBonjourTxtEntries({ hostIdentity: this.#options.hostIdentity, bootId: this.#options.bootId, version: this.#options.version })
  }

  addresses(): string[] {
    const raw = this.#options.addresses !== undefined
      ? (typeof this.#options.addresses === 'function' ? this.#options.addresses() : this.#options.addresses)
      : this.#defaultAddresses()
    const out: string[] = []
    for (const entry of raw) {
      const clean = entry.trim().replace(/^\[|\]$/g, '')
      if (!isMdnsAdvertisableAddress(clean, this.#options.allowLoopback === true)) continue
      if (!out.includes(clean)) out.push(clean)
    }
    return out
  }

  #defaultAddresses(): string[] {
    const bindHost = this.#options.bindHost
    const bareBind = bindHost?.trim().replace(/^\[|\]$/g, '')
    if (bareBind !== undefined && bareBind !== '' && bareBind !== '0.0.0.0' && bareBind !== '::' && bareBind !== '0:0:0:0:0:0:0:0') {
      return [bareBind]
    }
    const interfaces = (this.#options.interfaces ?? networkInterfaces)()
    const out: string[] = []
    for (const [name, entries] of Object.entries(interfaces)) {
      if (isUnadvertisableInterface(name)) continue
      for (const entry of entries ?? []) {
        if (entry.internal || entry.address.includes('%')) continue
        out.push(entry.address)
      }
    }
    return out
  }

  #recordOptions(): MdnsRecordSetOptions {
    return {
      instanceFqdn: this.instanceFqdn,
      hostFqdn: this.hostFqdn,
      port: this.#options.port,
      addresses: this.addresses(),
      txt: this.txtEntries(),
      serviceFqdn: this.#serviceFqdn,
    }
  }

  start(): boolean {
    if (this.#running) return true
    if (!Number.isInteger(this.#options.port) || this.#options.port < 1 || this.#options.port > 65_535) {
      throw new RangeError('mDNS responder requires a live TCP listener port in 1..65535')
    }
    if (this.addresses().length === 0) {
      this.#options.log?.('mDNS discovery skipped: direct listener has no non-loopback interface address to advertise')
      return false
    }
    const socket = this.#options.createSocket !== undefined
      ? this.#options.createSocket()
      : (dgram.createSocket({ type: 'udp4', reuseAddr: true }) as unknown as MdnsSocket)
    this.#socket = socket
    this.#running = true
    this.#bound = false
    socket.on('message', this.#onMessage)
    socket.on('error', this.#onError)
    try {
      socket.bind(this.#mdnsPort, '0.0.0.0', () => {
        if (this.#socket !== socket || !this.#running) return
        this.#bound = true
        try { socket.addMembership(this.#multicastAddress) } catch { /* membership unavailable on restricted networks */ }
        try { socket.setMulticastTTL?.(255) } catch { /* optional socket option */ }
        this.announce()
        this.#followUpTimer = setTimeout(() => {
          this.#followUpTimer = undefined
          this.announce()
        }, 1_000)
        this.#followUpTimer.unref?.()
        const interval = this.#options.announceIntervalMs ?? 60_000
        if (interval > 0) {
          this.#reannounceTimer = setInterval(() => {
            this.announce()
          }, interval)
          this.#reannounceTimer.unref?.()
        }
      })
    } catch (error) {
      this.#options.log?.('mDNS socket bind failed: ' + (error instanceof Error ? error.message : String(error)))
      this.stop()
      return false
    }
    return true
  }

  #onError = (error: Error): void => {
    this.#options.log?.('mDNS socket error: ' + (error?.message ?? 'unknown'))
    if (!this.#bound) this.stop()
  }

  #onMessage = (packet: Buffer, rinfo: MdnsRemoteInfo): void => {
    this.handleQuery(packet, rinfo)
  }

  handleQuery(packet: Buffer, rinfo: MdnsRemoteInfo): boolean {
    const socket = this.#socket
    if (socket === undefined || !this.#running) return false
    const query = parseMdnsQuery(packet)
    if (query === undefined || !query.isQuery || query.questions.length === 0) return false
    const instanceName = this.instanceFqdn.toLowerCase()
    const hostName = this.hostFqdn.toLowerCase()
    let answerService = false
    const names = new Set<string>()
    const types = new Set<number>()
    let unicastRequested = rinfo.port !== this.#mdnsPort
    for (const question of query.questions) {
      if (question.qu) unicastRequested = true
      if ((question.name === this.#serviceFqdn || question.name === MDNS_META_SERVICE_FQDN) && (question.type === TYPE_PTR || question.type === TYPE_ANY)) {
        answerService = true
      } else if (question.name === instanceName && (question.type === TYPE_SRV || question.type === TYPE_TXT || question.type === TYPE_ANY)) {
        names.add(instanceName)
        types.add(question.type)
        if (question.type === TYPE_ANY) answerService = true
      } else if (question.name === hostName && (question.type === TYPE_A || question.type === TYPE_AAAA || question.type === TYPE_ANY)) {
        names.add(hostName)
        types.add(question.type)
      }
    }
    if (!answerService && names.size === 0) return false
    const records = collectRecords(this.#recordOptions()).filter((record) => {
      if (!answerService && !names.has(record.name.toLowerCase())) return false
      if (!answerService && !types.has(TYPE_ANY) && !types.has(record.type)) return false
      return !query.knownAnswers.has(`${record.name.toLowerCase()}|${String(record.type)}`)
    })
    if (records.length === 0) return false
    const payload = encodeRecordSet(records, MDNS_RECORD_TTL_SECONDS)
    const destination = unicastRequested ? rinfo.address : this.#multicastAddress
    const port = unicastRequested ? rinfo.port : this.#mdnsPort
    this.#sendPayload(payload, port, destination)
    return true
  }

  announce(ttl = MDNS_RECORD_TTL_SECONDS): void {
    if (this.#socket === undefined || !this.#running) return
    this.#sendPayload(buildMdnsResponsePacket({ ...this.#recordOptions(), ttl }), this.#mdnsPort, this.#multicastAddress)
  }

  #sendPayload(payload: Buffer, port: number, address: string): void {
    const socket = this.#socket
    if (socket === undefined) return
    try {
      socket.send(payload, port, address, () => {})
    } catch { /* best-effort multicast */
    }
  }

  stop(): void {
    const socket = this.#socket
    const wasBound = this.#bound
    this.#running = false
    this.#bound = false
    this.#socket = undefined
    if (this.#followUpTimer !== undefined) {
      clearTimeout(this.#followUpTimer)
      this.#followUpTimer = undefined
    }
    if (this.#reannounceTimer !== undefined) {
      clearInterval(this.#reannounceTimer)
      this.#reannounceTimer = undefined
    }
    if (socket === undefined) return
    socket.removeListener('message', this.#onMessage)
    socket.removeListener('error', this.#onError)
    if (wasBound) {
      try { socket.send(buildMdnsResponsePacket({ ...this.#recordOptions(), ttl: 0 }), this.#mdnsPort, this.#multicastAddress, () => {}) } catch { /* socket already gone */ }
      try { socket.dropMembership(this.#multicastAddress) } catch { /* already dropped */ }
    }
    try { socket.close() } catch { /* already closed */ }
  }
}
