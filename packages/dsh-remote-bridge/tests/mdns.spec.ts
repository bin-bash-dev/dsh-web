import { describe, expect, it, vi } from 'vitest'
import type { NetworkInterfaceInfo } from 'node:os'
import {
  MDNS_DEFAULT_PORT,
  MDNS_META_SERVICE_FQDN,
  MDNS_MULTICAST_ADDRESS,
  MDNS_RECORD_TTL_SECONDS,
  MDNS_SERVICE_FQDN,
  MdnsResponder,
  buildBonjourTxtEntries,
  decodeDnsName,
  decodeTxtData,
  encodeDnsName,
  encodeTxtData,
  isMdnsAdvertisableAddress,
  parseMdnsQuery,
  type MdnsRemoteInfo,
  type MdnsSocket,
} from '../src/host/mdns.ts'

interface SentPacket { readonly msg: Buffer; readonly port: number; readonly address: string }

class FakeMdnsSocket implements MdnsSocket {
  readonly sent: SentPacket[] = []
  readonly memberships: string[] = []
  readonly droppedMemberships: string[] = []
  bindArgs: { port: number; address: string } | undefined
  closed = false
  autoBind = true
  private bindCallback: (() => void) | undefined
  private readonly messageListeners: Array<(msg: Buffer, rinfo: MdnsRemoteInfo) => void> = []
  private readonly errorListeners: Array<(error: Error) => void> = []
  private readonly packetWaiters: Array<() => void> = []

  on(event: 'message' | 'error', listener: ((msg: Buffer, rinfo: MdnsRemoteInfo) => void) | ((error: Error) => void)): void {
    if (event === 'message') this.messageListeners.push(listener as (msg: Buffer, rinfo: MdnsRemoteInfo) => void)
    else this.errorListeners.push(listener as (error: Error) => void)
  }
  removeListener(event: 'message' | 'error', listener: ((msg: Buffer, rinfo: MdnsRemoteInfo) => void) | ((error: Error) => void)): void {
    const list = event === 'message' ? this.messageListeners : this.errorListeners
    const index = list.indexOf(listener as never)
    if (index !== -1) list.splice(index, 1)
  }
  bind(port: number, address: string, callback?: () => void): void {
    this.bindArgs = { port, address }
    this.bindCallback = callback
    if (this.autoBind) queueMicrotask(() => { if (!this.closed) callback?.() })
  }
  triggerBind(): void { if (!this.closed) this.bindCallback?.() }
  addMembership(multicastAddress: string): void { this.memberships.push(multicastAddress) }
  dropMembership(multicastAddress: string): void { this.droppedMemberships.push(multicastAddress) }
  send(msg: Uint8Array, port: number, address: string, callback?: (error: Error | null) => void): void {
    this.sent.push({ msg: Buffer.from(msg), port, address })
    for (const resolve of this.packetWaiters.splice(0)) resolve()
    callback?.(null)
  }
  waitForPacket(): Promise<void> {
    if (this.sent.length > 0) return Promise.resolve()
    return new Promise(resolve => this.packetWaiters.push(resolve))
  }
  close(callback?: () => void): void { this.closed = true; callback?.() }
  emitMessage(msg: Buffer, rinfo: MdnsRemoteInfo): void { for (const fn of [...this.messageListeners]) fn(msg, rinfo) }
  emitError(error: Error): void { for (const fn of [...this.errorListeners]) fn(error) }
  listenerCount(): number { return this.messageListeners.length + this.errorListeners.length }
}

function interfacesWith(ip: string): NodeJS.Dict<NetworkInterfaceInfo[]> {
  return {
    eth0: [{ address: ip, netmask: '255.255.255.0', family: 'IPv4', mac: '00:11:22:33:44:55', internal: false, cidr: ip + '/24' }],
  }
}

function queryPacket(name: string, type: number, qu = false, pointerTo12 = false): Buffer {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(0x0100, 2)
  header.writeUInt16BE(1, 4)
  const qname = pointerTo12 ? Buffer.from([0xc0, 0x0c]) : encodeDnsName(name)
  const tail = Buffer.alloc(4)
  tail.writeUInt16BE(type, 0)
  tail.writeUInt16BE(qu ? 0x8001 : 0x0001, 2)
  return Buffer.concat([header, qname, tail])
}

interface ParsedRr { readonly name: string; readonly type: number; readonly ttl: number; readonly rdata: Buffer }

function parseAnswerRrs(packet: Buffer): ParsedRr[] {
  const count = packet.readUInt16BE(6)
  let offset = 12
  const out: ParsedRr[] = []
  for (let i = 0; i < count; i += 1) {
    const decoded = decodeDnsName(packet, offset)
    if (decoded === undefined) throw new Error('bad rr name')
    const type = packet.readUInt16BE(decoded.nextOffset)
    const ttl = packet.readUInt32BE(decoded.nextOffset + 4)
    const rdLength = packet.readUInt16BE(decoded.nextOffset + 8)
    const rdata = packet.subarray(decoded.nextOffset + 10, decoded.nextOffset + 10 + rdLength)
    out.push({ name: decoded.name, type, ttl, rdata })
    offset = decoded.nextOffset + 10 + rdLength
  }
  return out
}

describe('mDNS Bonjour responder', () => {
  it('operator mDNS responder uses the IANA mDNS port 5353 and filters TXT hints to valid base64url identities', () => {
    // Given valid and malformed TXT hint identities
    // When Bonjour TXT entries and DNS TXT payloads are built and decoded
    // Then only valid base64url hints survive and round-trip
    expect(MDNS_DEFAULT_PORT).toBe(5353)
    expect(buildBonjourTxtEntries({ hostIdentity: 'a'.repeat(43), bootId: 'B'.repeat(22), version: '1' })).toEqual([
      'hostIdentity=' + 'a'.repeat(43),
      'bootId=' + 'B'.repeat(22),
      'v=1',
    ])
    expect(buildBonjourTxtEntries({ hostIdentity: 'too-short', bootId: 'bad!chars', version: 'x\u0001y' })).toEqual([])
    expect(buildBonjourTxtEntries({})).toEqual(['v=1'])
    expect(decodeTxtData(encodeTxtData(['a=1', 'b=two']))).toEqual(['a=1', 'b=two'])
  })

  it('operator mDNS responder parses compressed DNS names, QU questions, and refuses non-query opcodes or bad pointers', () => {
    // Given DNS query packets with compression pointers, QU flag, bad opcode, and self-pointer
    const name = '_whale-remote._tcp.local'
    // When each query is parsed
    const single = queryPacket(name, 12, true)
    // Then valid questions decode and malformed opcodes or pointers are rejected
    expect(parseMdnsQuery(single)).toEqual({ isQuery: true, questions: [{ name, type: 12, qu: true }], knownAnswers: new Set() })
    const second = Buffer.concat([queryPacket(name, 12, false), queryPacket(name, 33, false, true).subarray(12)])
    second.writeUInt16BE(2, 4)
    expect(parseMdnsQuery(second)?.questions.map(q => q.name)).toEqual([name, name])
    const badOpcode = Buffer.from(single); badOpcode.writeUInt16BE(0x2800, 2)
    expect(parseMdnsQuery(badOpcode)?.isQuery).toBe(false)
    const selfPointer = queryPacket(name, 12); selfPointer[12] = 0xc0; selfPointer[13] = 12
    expect(parseMdnsQuery(selfPointer)).toBeUndefined()
  })

  it('operator mDNS responder gates advertisable addresses against wildcard, link-local, multicast, and loopback by default', () => {
    // Given global, wildcard, loopback, link-local, and multicast addresses
    // When advertisable filtering runs by default and with allowLoopback
    // Then only publishable addresses pass default gating
    expect(isMdnsAdvertisableAddress('192.168.1.20')).toBe(true)
    expect(isMdnsAdvertisableAddress('2001:db8::20')).toBe(true)
    for (const bad of ['0.0.0.0', '::', '127.0.0.1', '::1', '169.254.1.2', '224.0.0.251', 'fe80::1', 'ff02::1', 'fe80::1%eth0']) {
      expect(isMdnsAdvertisableAddress(bad)).toBe(false)
    }
    expect(isMdnsAdvertisableAddress('127.0.0.1', true)).toBe(true)
  })

  it('operator mDNS responder does not open a multicast socket before a real port and a publishable address exist', () => {
    // Given a responder with port 0 and another bound only to loopback interfaces
    const factory = vi.fn(() => new FakeMdnsSocket())
    const zeroPort = new MdnsResponder({ port: 0, createSocket: factory })
    // When both responders try to start
    expect(() => zeroPort.start()).toThrow(RangeError)
    const loopbackOnly = new MdnsResponder({ port: 4400, interfaces: () => interfacesWith('127.0.0.1'), createSocket: factory })
    // Then neither opens a multicast socket
    expect(loopbackOnly.start()).toBe(false)
    expect(loopbackOnly.running).toBe(false)
    expect(factory).not.toHaveBeenCalled()
  })

  it('operator mDNS responder binds on start, answers PTR queries with SRV/TXT/A records on the real port, and stops cleanly', async () => {
    // Given a fake multicast socket on a host with a publishable IPv4 interface
    const socket = new FakeMdnsSocket()
    const responder = new MdnsResponder({
      port: 45231,
      hostIdentity: 'h'.repeat(43),
      bootId: 'b'.repeat(22),
      interfaces: () => interfacesWith('192.168.31.50'),
      createSocket: () => socket,
      announceIntervalMs: 0,
    })
    // When the responder starts and finishes its initial announcement
    expect(responder.start()).toBe(true)
    expect(responder.start()).toBe(true)
    await socket.waitForPacket()
    // Then it bound to mDNS port 5353, joined the multicast group, and announced SRV/TXT/A records
    expect(socket.bindArgs).toEqual({ port: 5353, address: '0.0.0.0' })
    expect(socket.memberships).toEqual([MDNS_MULTICAST_ADDRESS])
    expect(socket.sent.length).toBeGreaterThan(0)
    const rrs = parseAnswerRrs(socket.sent[0]!.msg)
    const srv = rrs.find(rr => rr.type === 33)
    expect(srv?.name.toLowerCase()).toBe(responder.instanceFqdn.toLowerCase())
    expect(srv?.rdata.readUInt16BE(4)).toBe(45231)
    expect(srv?.ttl).toBe(MDNS_RECORD_TTL_SECONDS)
    const txt = rrs.find(rr => rr.type === 16)
    expect(txt?.ttl).toBe(MDNS_RECORD_TTL_SECONDS)
    expect(decodeTxtData(txt!.rdata)).toContain('hostIdentity=' + 'h'.repeat(43))
    const a = rrs.find(rr => rr.type === 1)
    expect([...a!.rdata]).toEqual([192, 168, 31, 50])

    // When a PTR query arrives from a unicast port and an unrelated query follows
    socket.sent.length = 0
    const answered = responder.handleQuery(queryPacket(MDNS_SERVICE_FQDN, 12), { address: '192.168.31.99', port: 62000 })
    // Then the matching query is answered unicast and the unrelated one ignored
    expect(answered).toBe(true)
    expect(socket.sent[0]?.port).toBe(62000)
    expect(socket.sent[0]?.address).toBe('192.168.31.99')
    expect(responder.handleQuery(queryPacket('unrelated.local', 255), { address: '192.168.31.99', port: 5353 })).toBe(false)
    expect(MDNS_META_SERVICE_FQDN.endsWith('.local')).toBe(true)

    // When the responder is stopped twice
    socket.sent.length = 0
    responder.stop()
    responder.stop()
    // Then it closes the socket, drops membership, and sends TTL-0 goodbye records
    expect(responder.running).toBe(false)
    expect(socket.closed).toBe(true)
    expect(socket.listenerCount()).toBe(0)
    expect(socket.droppedMemberships).toEqual([MDNS_MULTICAST_ADDRESS])
    const goodbye = parseAnswerRrs(socket.sent[0]!.msg)
    expect(goodbye.length).toBeGreaterThan(0)
    expect(goodbye.every(rr => rr.ttl === 0)).toBe(true)
    expect(responder.handleQuery(queryPacket(MDNS_SERVICE_FQDN, 12), { address: '192.168.31.99', port: 5353 })).toBe(false)
  })

  it('operator mDNS responder cleans up the socket when bind fails asynchronously via socket error or when stopped before bind completes', async () => {
    // Given a socket that fails before bind completes
    const failed = new FakeMdnsSocket()
    failed.autoBind = false
    const responder = new MdnsResponder({ port: 4401, addresses: ['192.168.1.5'], createSocket: () => failed, announceIntervalMs: 0 })
    expect(responder.start()).toBe(true)
    expect(responder.running).toBe(true)
    // When an EADDRINUSE error arrives before bind completes
    failed.emitError(new Error('EADDRINUSE'))
    // Then the responder stops and closes the failed socket
    expect(responder.running).toBe(false)
    expect(failed.closed).toBe(true)
    expect(failed.listenerCount()).toBe(0)

    // Given a second socket whose bind callback arrives after stop
    const pending = new FakeMdnsSocket()
    pending.autoBind = false
    const cancelled = new MdnsResponder({ port: 4402, addresses: ['192.168.1.5'], createSocket: () => pending, announceIntervalMs: 0 })
    expect(cancelled.start()).toBe(true)
    cancelled.stop()
    // When the late bind callback fires
    pending.triggerBind()
    await Promise.resolve()
    // Then the cancelled responder stays stopped with no membership or traffic
    expect(cancelled.running).toBe(false)
    expect(pending.sent).toHaveLength(0)
    expect(pending.memberships).toHaveLength(0)
  })
})
