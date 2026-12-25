import { randomBytes } from 'node:crypto'
import { createSocket, type RemoteInfo, type Socket } from 'node:dgram'
import { afterEach, describe, expect, it } from 'vitest'
import {
  STUN_ATTR_FINGERPRINT,
  STUN_ATTR_XOR_MAPPED_ADDRESS,
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_SUCCESS_RESPONSE,
  STUN_HEADER_BYTES,
  STUN_MAGIC_COOKIE,
  STUN_TRANSACTION_ID_BYTES,
  UDP_PUNCH_CAPABILITIES,
  UDP_PUNCH_CHECK,
  UDP_PUNCH_COOKIE_BYTES,
  UDP_PUNCH_ECHO,
  UDP_PUNCH_MAGIC,
  UDP_PUNCH_PACKET_BYTES,
  SharedUdpSocket,
  StunQueryError,
  UdpPunchCoordinator,
  createStunBindingRequest,
  createStunBindingResponse,
  decodeXorMappedAddress,
  encodePunchPacket,
  encodeXorMappedAddress,
  isStunDatagram,
  normalizeStunIp,
  parsePunchPacket,
  parseStunMessage,
  stunCrc32,
  type SharedUdpSocketOptions,
  type UdpPunchCoordinatorOptions,
} from '../src/host/stun.ts'

const cleanups: Array<() => void | Promise<void>> = []

afterEach(async () => {
  for (const dispose of cleanups.splice(0).reverse()) {
    await dispose()
  }
})

function tlv(type: number, value: Uint8Array): Buffer {
  const bytes = Buffer.from(value)
  const padded = (bytes.byteLength + 3) & ~3
  const out = Buffer.alloc(4 + padded)
  out.writeUInt16BE(type, 0)
  out.writeUInt16BE(bytes.byteLength, 2)
  bytes.copy(out, 4)
  return out
}

function frameStun(
  type: number,
  transactionId: Uint8Array,
  body: Buffer,
  fingerprint: 'valid' | 'none' | 'corrupt' = 'valid',
): Buffer {
  const fpBytes = fingerprint === 'none' ? 0 : 8
  const header = Buffer.alloc(STUN_HEADER_BYTES)
  header.writeUInt16BE(type, 0)
  header.writeUInt16BE(body.byteLength + fpBytes, 2)
  header.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
  Buffer.from(transactionId).copy(header, 8)
  const base = Buffer.concat([header, body])
  if (fingerprint === 'none') return base
  const value = Buffer.alloc(4)
  const crc = (stunCrc32(base) ^ 0x5354554e) >>> 0
  value.writeUInt32BE(fingerprint === 'corrupt' ? (crc ^ 0x01) >>> 0 : crc, 0)
  return Buffer.concat([base, tlv(STUN_ATTR_FINGERPRINT, value)])
}

function bindingSuccessPacket(
  transactionId: Uint8Array,
  mapped: { readonly address: string; readonly port: number },
  fingerprint: 'valid' | 'none' | 'corrupt' = 'valid',
): Buffer {
  return frameStun(
    STUN_BINDING_SUCCESS_RESPONSE,
    transactionId,
    tlv(STUN_ATTR_XOR_MAPPED_ADDRESS, encodeXorMappedAddress(mapped, transactionId)),
    fingerprint,
  )
}

function closeRawSocket(socket: Socket): Promise<void> {
  return new Promise(resolve => {
    try {
      socket.close(() => resolve())
    } catch {
      resolve()
    }
  })
}

async function bindRawSocket(): Promise<Socket> {
  const socket = createSocket('udp4')
  cleanups.push(() => closeRawSocket(socket))
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => {
      socket.off('listening', onListening)
      reject(error)
    }
    const onListening = (): void => {
      socket.off('error', onError)
      resolve()
    }
    socket.once('error', onError)
    socket.once('listening', onListening)
    socket.bind({ port: 0, address: '127.0.0.1' })
  })
  return socket
}

function rawPort(socket: Socket): number {
  const address = socket.address()
  if (typeof address === 'string') throw new Error('expected an IP socket address')
  return address.port
}

function udpSend(socket: Socket, packet: Uint8Array, port: number, address = '127.0.0.1'): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.send(Buffer.from(packet), port, address, error => {
      if (error !== null && error !== undefined) reject(error)
      else resolve()
    })
  })
}

interface InboxEntry {
  readonly packet: Buffer
  readonly rinfo: RemoteInfo
}

function makeInbox(socket: Socket): {
  readonly size: () => number
  readonly all: () => InboxEntry[]
  readonly clear: () => void
  readonly next: (timeoutMs?: number) => Promise<InboxEntry>
  readonly nextMatching: (predicate: (entry: InboxEntry) => boolean, timeoutMs?: number) => Promise<InboxEntry>
} {
  const items: InboxEntry[] = []
  const listeners = new Set<() => void>()
  socket.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
    items.push({ packet: Buffer.from(packet), rinfo })
    for (const notify of [...listeners]) notify()
  })

  async function nextMatching(
    predicate: (entry: InboxEntry) => boolean = () => true,
    timeoutMs = 2000,
  ): Promise<InboxEntry> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const index = items.findIndex(predicate)
      if (index !== -1) return items.splice(index, 1)[0]!
      const remaining = deadline - Date.now()
      if (remaining <= 0) throw new Error('timed out waiting for matching loopback UDP datagram')
      await new Promise<void>(resolve => {
        const done = (): void => {
          clearTimeout(timer)
          listeners.delete(done)
          resolve()
        }
        const timer = setTimeout(done, Math.min(remaining, 25))
        listeners.add(done)
      })
    }
  }

  return {
    size: () => items.length,
    all: () => [...items],
    clear: () => { items.length = 0 },
    next: (timeoutMs?: number) => nextMatching(() => true, timeoutMs),
    nextMatching,
  }
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms))
}

async function waitFor(predicate: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('condition was not met before deadline')
    await delay(10)
  }
}

async function captureError(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise
  } catch (error) {
    return error
  }
  throw new Error('expected promise to reject')
}

function trackShared(options: SharedUdpSocketOptions = {}): SharedUdpSocket {
  const shared = new SharedUdpSocket(options)
  cleanups.push(() => shared.close())
  return shared
}

function trackCoordinator(options: UdpPunchCoordinatorOptions = {}): UdpPunchCoordinator {
  const coordinator = new UdpPunchCoordinator(options)
  cleanups.push(() => coordinator.close())
  return coordinator
}

describe('STUN wire codec (framing, XOR-MAPPED-ADDRESS, FINGERPRINT)', () => {
  it('computes standard CRC-32/IEEE values and builds a valid default Binding Request', () => {
    expect(stunCrc32(Buffer.from('123456789', 'ascii'))).toBe(0xcbf43926)
    expect(stunCrc32(Buffer.alloc(0))).toBe(0)

    const tx = Buffer.from('00112233445566778899aabb', 'hex')
    const request = createStunBindingRequest(tx)
    expect(request.byteLength).toBe(STUN_HEADER_BYTES + 8)
    expect(request.readUInt16BE(0)).toBe(STUN_BINDING_REQUEST)
    expect(request.readUInt16BE(2)).toBe(8)
    expect(request.readUInt32BE(4)).toBe(STUN_MAGIC_COOKIE)

    const parsed = parseStunMessage(request)
    expect(parsed).toBeDefined()
    expect(parsed?.type).toBe(STUN_BINDING_REQUEST)
    expect(parsed?.transactionId.equals(tx)).toBe(true)
    expect(parsed?.hasFingerprint).toBe(true)
    expect(parsed?.fingerprintValid).toBe(true)
    expect(parsed?.mappedAddress).toBeUndefined()
  })

  it('encodes and decodes IPv4 XOR-MAPPED-ADDRESS to exact wire bytes', () => {
    const tx = Buffer.from('00112233445566778899aabb', 'hex')
    const encoded = encodeXorMappedAddress({ address: '192.0.2.1', port: 32853 }, tx)
    expect(encoded.toString('hex')).toBe('0001a147e112a643')
    expect(decodeXorMappedAddress(encoded, tx)).toEqual({ address: '192.0.2.1', port: 32853, family: 'ipv4' })

    const response = createStunBindingResponse(tx, { address: '192.0.2.1', port: 32853 })
    const parsed = parseStunMessage(response, { requireFingerprint: true })
    expect(parsed?.type).toBe(STUN_BINDING_SUCCESS_RESPONSE)
    expect(parsed?.mappedAddress).toEqual({ address: '192.0.2.1', port: 32853, family: 'ipv4' })
    expect(parsed?.hasFingerprint).toBe(true)
    expect(parsed?.fingerprintValid).toBe(true)
  })

  it('encodes and decodes IPv6 XOR-MAPPED-ADDRESS with cookie+transactionId mask and canonical formatting', () => {
    const tx = Buffer.from('00112233445566778899aabb', 'hex')
    const encoded = encodeXorMappedAddress({ address: '[2001:0DB8:0:0:0:0:0:1]', port: 32853 }, tx)
    expect(encoded.toString('hex')).toBe('0002a1470113a9fa00112233445566778899aaba')
    expect(decodeXorMappedAddress(encoded, tx)).toEqual({ address: '2001:db8::1', port: 32853, family: 'ipv6' })

    const response = createStunBindingResponse(tx, { address: '2001:db8::1', port: 443 })
    expect(parseStunMessage(response)?.mappedAddress).toEqual({ address: '2001:db8::1', port: 443, family: 'ipv6' })
    expect(normalizeStunIp('::ffff:192.0.2.1')).toBe('192.0.2.1')
    expect(normalizeStunIp('[2001:0db8:0:0::1]')).toBe('2001:db8::1')
    expect(normalizeStunIp('not-an-ip')).toBe('not-an-ip')
  })

  it('rejects invalid XOR-MAPPED-ADDRESS inputs and preserves TLV padding/length in attributes', () => {
    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    expect(() => encodeXorMappedAddress({ address: '192.0.2.1', port: -1 }, tx)).toThrow(RangeError)
    expect(() => encodeXorMappedAddress({ address: '192.0.2.1', port: 65_536 }, tx)).toThrow(RangeError)
    expect(() => encodeXorMappedAddress({ address: '192.0.2.1', port: 1.5 }, tx)).toThrow(RangeError)
    expect(() => encodeXorMappedAddress({ address: 'example.com', port: 3478 }, tx)).toThrow(TypeError)
    expect(() => encodeXorMappedAddress({ address: '192.0.2.1', port: 3478 }, randomBytes(11))).toThrow(RangeError)

    expect(decodeXorMappedAddress(Buffer.alloc(7), tx)).toBeUndefined()
    expect(decodeXorMappedAddress(Buffer.from([1, 0x01, 0, 0, 0, 0, 0, 0]), tx)).toBeUndefined()
    expect(decodeXorMappedAddress(Buffer.from([0, 0x01, 0, 0, 0, 0, 0, 0, 0]), tx)).toBeUndefined()
    expect(decodeXorMappedAddress(Buffer.from([0, 0x03, 0, 0, 0, 0, 0, 0]), tx)).toBeUndefined()
    expect(decodeXorMappedAddress(encodeXorMappedAddress({ address: '2001:db8::1', port: 80 }, tx).subarray(0, 19), tx)).toBeUndefined()

    const oddValue = Buffer.from([0xde, 0xad, 0xbe])
    const packet = frameStun(STUN_BINDING_REQUEST, tx, tlv(0x8055, oddValue), 'none')
    const parsed = parseStunMessage(packet)
    expect(parsed?.attributes).toHaveLength(1)
    expect(parsed?.attributes[0]?.type).toBe(0x8055)
    expect(parsed?.attributes[0]?.value.equals(oddValue)).toBe(true)
  })

  it('handles optional, corrupt, misplaced, and duplicate FINGERPRINT attributes strictly', () => {
    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const noFp = createStunBindingRequest(tx, { fingerprint: false })
    expect(parseStunMessage(noFp)).toMatchObject({ hasFingerprint: false, fingerprintValid: false })
    expect(parseStunMessage(noFp, { requireFingerprint: true })).toBeUndefined()

    const badCrc = bindingSuccessPacket(tx, { address: '127.0.0.1', port: 9999 }, 'corrupt')
    expect(isStunDatagram(badCrc)).toBe(true)
    expect(parseStunMessage(badCrc)).toBeUndefined()

    const tampered = bindingSuccessPacket(tx, { address: '127.0.0.1', port: 9999 })
    tampered[24] = tampered[24]! ^ 0x01
    expect(parseStunMessage(tampered)).toBeUndefined()

    const fpValue = randomBytes(4)
    const duplicateFp = frameStun(STUN_BINDING_REQUEST, tx, Buffer.concat([tlv(STUN_ATTR_FINGERPRINT, fpValue), tlv(STUN_ATTR_FINGERPRINT, fpValue)]), 'none')
    expect(parseStunMessage(duplicateFp)).toBeUndefined()

    const notLastFp = frameStun(STUN_BINDING_REQUEST, tx, Buffer.concat([tlv(STUN_ATTR_FINGERPRINT, fpValue), tlv(0x8055, Buffer.alloc(4))]), 'none')
    expect(parseStunMessage(notLastFp)).toBeUndefined()

    const shortFp = frameStun(STUN_BINDING_REQUEST, tx, tlv(STUN_ATTR_FINGERPRINT, Buffer.alloc(3)), 'none')
    expect(parseStunMessage(shortFp)).toBeUndefined()

    expect(parseStunMessage(bindingSuccessPacket(tx, { address: '127.0.0.1', port: 9999 }, 'none'), { requireFingerprint: true })).toBeUndefined()
    expect(parseStunMessage(bindingSuccessPacket(tx, { address: '127.0.0.1', port: 9999 }, 'none'), { requireFingerprint: false })?.mappedAddress)
      .toEqual({ address: '127.0.0.1', port: 9999, family: 'ipv4' })
  })

  it('rejects malformed STUN framing, truncated TLVs, invalid mapped attributes, and non-STUN datagrams', () => {
    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const unaligned = Buffer.alloc(STUN_HEADER_BYTES + 1)
    unaligned.writeUInt16BE(STUN_BINDING_REQUEST, 0)
    unaligned.writeUInt16BE(1, 2)
    unaligned.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
    expect(isStunDatagram(unaligned)).toBe(true)
    expect(parseStunMessage(unaligned)).toBeUndefined()

    const base = createStunBindingRequest(tx, { fingerprint: false })
    expect(parseStunMessage(Buffer.concat([base, Buffer.alloc(4)]))).toBeUndefined()
    expect(parseStunMessage(base.subarray(0, 19))).toBeUndefined()
    expect(parseStunMessage(base.subarray(0, base.byteLength - 1))).toBeUndefined()

    const badMagic = Buffer.from(base)
    badMagic[6] = 0x00
    expect(isStunDatagram(badMagic)).toBe(false)
    expect(parseStunMessage(badMagic)).toBeUndefined()

    const badTypeBits = Buffer.from(base)
    badTypeBits[0] = 0x80
    expect(isStunDatagram(badTypeBits)).toBe(false)

    const truncatedAttrBody = Buffer.alloc(8)
    truncatedAttrBody.writeUInt16BE(STUN_ATTR_XOR_MAPPED_ADDRESS, 0)
    truncatedAttrBody.writeUInt16BE(8, 2)
    expect(parseStunMessage(frameStun(STUN_BINDING_REQUEST, tx, truncatedAttrBody, 'none'))).toBeUndefined()

    const badMappedValue = frameStun(
      STUN_BINDING_SUCCESS_RESPONSE,
      tx,
      tlv(STUN_ATTR_XOR_MAPPED_ADDRESS, Buffer.from([0, 0x03, 0, 1, 0, 0, 0, 0])),
      'valid',
    )
    expect(parseStunMessage(badMappedValue)).toBeUndefined()
    expect(isStunDatagram(Buffer.from([0x57, 0x48, 0x4c, 0x50, 1, 1, 0, 0]))).toBe(false)
  })
})

describe('real loopback UDP Binding and SharedUdpSocket demultiplexing', () => {
  it('performs real loopback Binding with XOR-MAPPED source port and matching transactionId', async () => {
    const server = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    const client = trackShared({ bindAddress: '127.0.0.1', bindPort: 0, respondToBindingRequests: false })
    const serverEndpoint = await server.bind()
    const clientEndpoint = await client.bind()

    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const businessSeen: Buffer[] = []
    client.onBusinessMessage(packet => businessSeen.push(packet))

    const result = await client.queryBinding(serverEndpoint, { transactionId: tx, timeoutMs: 1500 })
    expect(result.transactionId.equals(tx)).toBe(true)
    expect(result.mappedAddress).toEqual({ address: '127.0.0.1', port: clientEndpoint.port, family: 'ipv4' })
    expect(result.source.address).toBe('127.0.0.1')
    expect(result.source.port).toBe(serverEndpoint.port)
    expect(result.rttMs).toBeGreaterThanOrEqual(0)
    expect(businessSeen).toHaveLength(0)

    expect(server.stats().stunRequestsReceived).toBe(1)
    await waitFor(() => server.stats().stunResponsesSent === 1)
    expect(client.stats().stunResponsesMatched).toBe(1)
    expect(client.stats().stunResponsesUnmatched).toBe(0)

    const second = await client.queryBinding(serverEndpoint, { timeoutMs: 1500 })
    expect(second.transactionId.equals(tx)).toBe(false)
    expect(second.transactionId.byteLength).toBe(STUN_TRANSACTION_ID_BYTES)
    expect(second.mappedAddress.port).toBe(clientEndpoint.port)
  })

  it('ignores wrong transactionIds, rogue source ports, and corrupt fingerprints until the authentic reply arrives', async () => {
    const server = await bindRawSocket()
    const rogue = await bindRawSocket()
    const serverPort = rawPort(server)
    const roguePort = rawPort(rogue)

    const client = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await client.bind()

    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const wrongTx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    server.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const reqTx = packet.subarray(8, 20)
      void udpSend(server, bindingSuccessPacket(wrongTx, { address: '127.0.0.1', port: 1111 }), rinfo.port, rinfo.address)
      void udpSend(rogue, bindingSuccessPacket(reqTx, { address: '127.0.0.1', port: 2222 }), rinfo.port, rinfo.address)
      void udpSend(server, bindingSuccessPacket(reqTx, { address: '127.0.0.1', port: 3333 }, 'corrupt'), rinfo.port, rinfo.address)
      setTimeout(() => {
        void udpSend(server, bindingSuccessPacket(reqTx, { address: '127.0.0.1', port: 4444 }), rinfo.port, rinfo.address)
      }, 60)
    })

    const result = await client.queryBinding({ address: '127.0.0.1', port: serverPort }, { transactionId: tx, timeoutMs: 1500 })
    expect(result.mappedAddress).toEqual({ address: '127.0.0.1', port: 4444, family: 'ipv4' })
    expect(result.source.port).toBe(serverPort)
    expect(result.source.port).not.toBe(roguePort)
    await waitFor(() => client.stats().stunResponsesUnmatched === 3)
    expect(client.stats().stunResponsesMatched).toBe(1)
    expect(client.stats().stunResponsesUnmatched).toBe(3)
  })

  it('enforces requireFingerprint by default but allows opting out explicitly', async () => {
    const server = await bindRawSocket()
    const serverPort = rawPort(server)
    server.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const tx = packet.subarray(8, 20)
      void udpSend(server, bindingSuccessPacket(tx, { address: '127.0.0.1', port: 23456 }, 'none'), rinfo.port, rinfo.address)
    })

    const strictClient = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await strictClient.bind()
    const strictErr = await captureError(strictClient.queryBinding({ address: '127.0.0.1', port: serverPort }, { timeoutMs: 120 }))
    expect(strictErr).toBeInstanceOf(StunQueryError)
    expect((strictErr as StunQueryError).code).toBe('stun-timeout')
    expect(strictClient.stats().stunResponsesMatched).toBe(0)
    expect(strictClient.stats().stunResponsesUnmatched).toBeGreaterThanOrEqual(1)

    const relaxedClient = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await relaxedClient.bind()
    const relaxed = await relaxedClient.queryBinding({ address: '127.0.0.1', port: serverPort }, { requireFingerprint: false, timeoutMs: 1500 })
    expect(relaxed.mappedAddress).toEqual({ address: '127.0.0.1', port: 23456, family: 'ipv4' })
    expect(relaxedClient.stats().stunResponsesMatched).toBe(1)
  })

  it('rejects Binding Error responses and validates query parameters', async () => {
    const server = await bindRawSocket()
    const serverPort = rawPort(server)
    server.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const tx = packet.subarray(8, 20)
      const errorCode = Buffer.from([0, 0, 4, 0])
      const body = tlv(0x0009, errorCode)
      void udpSend(server, frameStun(STUN_BINDING_ERROR_RESPONSE, tx, body, 'valid'), rinfo.port, rinfo.address)
    })

    const client = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await client.bind()
    await expect(client.queryBinding({ address: '127.0.0.1', port: 0 })).rejects.toThrow(RangeError)
    await expect(client.queryBinding({ address: '', port: serverPort })).rejects.toThrow(RangeError)
    await expect(client.queryBinding({ address: '127.0.0.1', port: serverPort }, { timeoutMs: 0 })).rejects.toThrow(RangeError)
    await expect(client.queryBinding({ address: '127.0.0.1', port: serverPort }, { transactionId: Buffer.alloc(4) })).rejects.toThrow(RangeError)

    const err = await captureError(client.queryBinding({ address: '127.0.0.1', port: serverPort }, { timeoutMs: 1500 }))
    expect(err).toBeInstanceOf(StunQueryError)
    expect((err as StunQueryError).code).toBe('stun-error-response')
    expect(client.stats().stunResponsesUnmatched).toBe(0)
  })

  it('rejects duplicate in-flight transactionIds, and cancels/times out pending queries cleanly', async () => {
    const silent = await bindRawSocket()
    const silentPort = rawPort(silent)
    const client = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await client.bind()

    const fixedTx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const firstErrP = captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { transactionId: fixedTx, timeoutMs: 250 }))
    const duplicate = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { transactionId: fixedTx, timeoutMs: 250 }))
    expect(duplicate).toBeInstanceOf(Error)
    expect((duplicate as Error).message).toContain('already in flight')
    expect(((await firstErrP) as StunQueryError).code).toBe('stun-timeout')

    const ac = new AbortController()
    const abortErrP = captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { timeoutMs: 1500, signal: ac.signal }))
    setTimeout(() => ac.abort(), 20)
    expect(((await abortErrP) as StunQueryError).code).toBe('stun-cancelled')

    const preAborted = new AbortController()
    preAborted.abort()
    const preErr = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { signal: preAborted.signal }))
    expect((preErr as StunQueryError).code).toBe('stun-cancelled')

    const timeoutErr = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { timeoutMs: 70 }))
    expect((timeoutErr as StunQueryError).code).toBe('stun-timeout')

    const closingErrP = captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { timeoutMs: 2000 }))
    await client.close()
    expect(((await closingErrP) as StunQueryError).code).toBe('stun-socket-closed')
    expect(client.closed).toBe(true)
    const afterClose = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }))
    expect((afterClose as StunQueryError).code).toBe('stun-socket-closed')
  })

  it('drops oversized and malformed STUN packets without leaking them to business listeners', async () => {
    const server = trackShared({ bindAddress: '127.0.0.1', bindPort: 0, maxStunPacketBytes: 64 })
    const serverEndpoint = await server.bind()
    const sender = await bindRawSocket()
    const business: Buffer[] = []
    server.onBusinessMessage(packet => business.push(packet))

    const oversized = frameStun(STUN_BINDING_REQUEST, randomBytes(12), tlv(0x8055, Buffer.alloc(80)))
    expect(oversized.byteLength).toBeGreaterThan(64)
    const malformed = createStunBindingRequest(randomBytes(12))
    malformed.writeUInt16BE(4, 2)

    await udpSend(sender, oversized, serverEndpoint.port)
    await udpSend(sender, malformed, serverEndpoint.port)
    await delay(60)

    expect(business).toHaveLength(0)
    expect(server.stats().invalidStunDropped).toBe(2)
    expect(server.stats().stunRequestsReceived).toBe(0)
    expect(server.stats().stunResponsesSent).toBe(0)

    await udpSend(sender, Buffer.from('ordinary-business-datagram'), serverEndpoint.port)
    await waitFor(() => business.length === 1)
    expect(business[0]?.toString('utf8')).toBe('ordinary-business-datagram')
  })

  it('demultiplexes STUN Binding, WHLP punch, and business probes on one shared UDP socket', async () => {
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    const endpoint = await coordinator.bind()
    const shared = coordinator.shared
    const business: Buffer[] = []
    const punches: string[] = []
    const offBusiness = shared.onBusinessMessage(packet => business.push(packet))
    const offPunch = shared.onPunchMessage(message => punches.push(message.kind))

    const peer = await bindRawSocket()
    const peerInbox = makeInbox(peer)

    const stunTx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    await udpSend(peer, createStunBindingRequest(stunTx), endpoint.port)
    const stunReply = await peerInbox.next()
    expect(parseStunMessage(stunReply.packet)?.mappedAddress).toEqual({ address: '127.0.0.1', port: rawPort(peer), family: 'ipv4' })

    const cookie = randomBytes(UDP_PUNCH_COOKIE_BYTES)
    await udpSend(peer, encodePunchPacket('check', cookie), endpoint.port)
    const echoReply = await peerInbox.nextMatching(entry => parsePunchPacket(entry.packet)?.kind === 'echo')
    expect(parsePunchPacket(echoReply.packet)?.cookie.equals(cookie)).toBe(true)
    expect(punches).toEqual(['check'])

    const probes = [
      Buffer.from('business-probe:hello', 'utf8'),
      Buffer.alloc(UDP_PUNCH_PACKET_BYTES, 0x41),
      (() => {
        const wrongVersion = encodePunchPacket('check', randomBytes(32))
        wrongVersion[5] = 2
        return wrongVersion
      })(),
    ]
    for (const probe of probes) await udpSend(peer, probe, endpoint.port)

    const malformedStun = createStunBindingRequest()
    malformedStun.writeUInt16BE(20, 2)
    await udpSend(peer, malformedStun, endpoint.port)

    await waitFor(() => business.length === probes.length)
    expect(business.map(packet => packet.toString('hex'))).toEqual(probes.map(packet => packet.toString('hex')))
    expect(punches).toEqual(['check'])
    expect(peerInbox.size()).toBe(0)
    expect(shared.stats().punchPacketsReceived).toBe(1)
    expect(shared.stats().businessPacketsReceived).toBe(probes.length)
    expect(shared.stats().invalidStunDropped).toBe(1)
    expect(shared.stats().stunRequestsReceived).toBe(1)

    offBusiness()
    offPunch()
    await udpSend(peer, Buffer.from('after-unsubscribe'), endpoint.port)
    await delay(40)
    expect(business).toHaveLength(probes.length)
    expect(punches).toHaveLength(1)
  })

  it('honors respondToBindingRequests: false while still counting Binding requests', async () => {
    const server = trackShared({ bindAddress: '127.0.0.1', bindPort: 0, respondToBindingRequests: false })
    const endpoint = await server.bind()
    const peer = await bindRawSocket()
    const inbox = makeInbox(peer)
    await udpSend(peer, createStunBindingRequest(), endpoint.port)
    await delay(50)
    expect(server.stats().stunRequestsReceived).toBe(1)
    expect(server.stats().stunResponsesSent).toBe(0)
    expect(inbox.size()).toBe(0)
  })
})

describe('UDP punch cookie authorization and wire format', () => {
  it('encodes and parses WHLP check/echo frames and rejects malformed or non-32-byte cookies', () => {
    const cookie = randomBytes(UDP_PUNCH_COOKIE_BYTES)
    const check = encodePunchPacket('check', cookie)
    const echo = encodePunchPacket('echo', cookie)
    expect(check.byteLength).toBe(UDP_PUNCH_PACKET_BYTES)
    expect(check.subarray(0, 4).equals(UDP_PUNCH_MAGIC)).toBe(true)
    expect(check[4]).toBe(UDP_PUNCH_CHECK)
    expect(echo[4]).toBe(UDP_PUNCH_ECHO)
    expect(check[5]).toBe(1)
    expect(check[6]).toBe(0)
    expect(check[7]).toBe(0)
    expect(check.subarray(8).equals(cookie)).toBe(true)

    const parsed = parsePunchPacket(check)
    expect(parsed?.kind).toBe('check')
    expect(parsed?.cookie.equals(cookie)).toBe(true)
    parsed?.cookie.fill(0)
    expect(check.subarray(8).equals(cookie)).toBe(true)
    expect(parsePunchPacket(echo)?.kind).toBe('echo')

    expect(() => encodePunchPacket('check', randomBytes(31))).toThrow(RangeError)
    expect(() => encodePunchPacket('check', randomBytes(33))).toThrow(RangeError)

    expect(parsePunchPacket(cookie)).toBeUndefined()
    expect(parsePunchPacket(Buffer.alloc(UDP_PUNCH_PACKET_BYTES - 1))).toBeUndefined()
    expect(parsePunchPacket(Buffer.alloc(UDP_PUNCH_PACKET_BYTES + 1))).toBeUndefined()

    const badMagic = Buffer.from(check)
    badMagic[0] = 0x58
    expect(parsePunchPacket(badMagic)).toBeUndefined()

    for (const code of [0, 3, 255]) {
      const badCode = Buffer.from(check)
      badCode[4] = code
      expect(parsePunchPacket(badCode)).toBeUndefined()
    }
    for (const [offset, value] of [[5, 0], [5, 2], [6, 1], [7, 1]] as const) {
      const badHeader = Buffer.from(check)
      badHeader[offset] = value
      expect(parsePunchPacket(badHeader)).toBeUndefined()
    }
  })

  it('verifies only an echo with the authorized 32-byte cookie from the exact target address and port', async () => {
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, checkIntervalMs: 50 })
    await coordinator.bind()
    const peer = await bindRawSocket()
    const attacker = await bindRawSocket()
    const peerInbox = makeInbox(peer)
    const peerPort = rawPort(peer)

    const attempt = coordinator.punch({ address: '127.0.0.1', port: peerPort, candidateId: 'authorized-peer' }, { timeoutMs: 1500, intervalMs: 80 })
    let outcome: string | undefined
    void attempt.then(result => { outcome = result.status })

    const firstCheckEntry = await peerInbox.nextMatching(entry => parsePunchPacket(entry.packet)?.kind === 'check')
    const firstCheck = parsePunchPacket(firstCheckEntry.packet)
    const authorizedCookie = firstCheck!.cookie
    expect(authorizedCookie.byteLength).toBe(UDP_PUNCH_COOKIE_BYTES)

    await udpSend(peer, encodePunchPacket('echo', randomBytes(32)), coordinator.localEndpoint().port)
    await udpSend(attacker, encodePunchPacket('echo', authorizedCookie), coordinator.localEndpoint().port)
    await delay(80)

    expect(outcome).toBeUndefined()
    expect(coordinator.verifiedTargets()).toEqual([])

    await udpSend(peer, encodePunchPacket('echo', authorizedCookie), coordinator.localEndpoint().port)
    const result = await attempt
    expect(result.kind).toBe('udp-punch')
    expect(result.transport).toBe('udp')
    expect(result.experimental).toBe(true)
    expect(result.status).toBe('verified')
    expect(result.generation).toBe(coordinator.generation)
    expect(result.candidateId).toBe('authorized-peer')
    expect(result.target).toEqual({ address: '127.0.0.1', port: peerPort })
    expect(result.rttMs).toBeGreaterThanOrEqual(0)

    const verified = coordinator.verifiedTargets()
    expect(verified).toHaveLength(1)
    expect(verified[0]).toMatchObject({ target: { address: '127.0.0.1', port: peerPort }, candidateId: 'authorized-peer', generation: coordinator.generation })

    const again = await coordinator.punch({ address: '127.0.0.1', port: peerPort, candidateId: 'authorized-peer' })
    expect(again.status).toBe('verified')
    expect(again.verifiedAt).toBe(result.verifiedAt)
  })

  it('auto-echoes peer checks without mistaking an incoming check for reachability verification', async () => {
    const host = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, autoEcho: true, checkIntervalMs: 40 })
    const caller = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, autoEcho: true, checkIntervalMs: 40 })
    await host.bind()
    await caller.bind()

    const result = await caller.punch({ address: '127.0.0.1', port: host.localEndpoint().port }, { timeoutMs: 1500, intervalMs: 40 })
    expect(result.status).toBe('verified')
    expect(caller.verifiedTargets()).toHaveLength(1)
    expect(host.verifiedTargets()).toHaveLength(0)
  })
})

describe('UDP punch lifecycle: keepalive, generation cancellation, close, and timeout', () => {
  it('sends periodic keepalive checks with fresh cookies and updates lastEchoAt on keepalive echo', async () => {
    const coordinator = trackCoordinator({
      bindAddress: '127.0.0.1',
      bindPort: 0,
      keepAliveIntervalMs: 200,
      checkTimeoutMs: 2000,
      checkIntervalMs: 40,
    })
    await coordinator.bind()
    const peer = await bindRawSocket()
    const inbox = makeInbox(peer)
    const peerPort = rawPort(peer)

    const attempt = coordinator.punch({ address: '127.0.0.1', port: peerPort }, { timeoutMs: 1500, intervalMs: 40 })
    const firstCheckEntry = await inbox.nextMatching(entry => parsePunchPacket(entry.packet)?.kind === 'check')
    const firstCheck = parsePunchPacket(firstCheckEntry.packet)!
    await udpSend(peer, encodePunchPacket('echo', firstCheck.cookie), coordinator.localEndpoint().port)
    await attempt

    const pair0 = coordinator.verifiedTargets()[0]!
    expect(pair0).toBeDefined()

    const keepaliveEntry = await inbox.nextMatching(entry => {
      const message = parsePunchPacket(entry.packet)
      return message?.kind === 'check' && !message.cookie.equals(firstCheck.cookie)
    }, 1500)
    const keepaliveCheck = parsePunchPacket(keepaliveEntry.packet)!
    expect(keepaliveCheck.cookie.byteLength).toBe(UDP_PUNCH_COOKIE_BYTES)
    expect(coordinator.verifiedTargets()[0]?.lastEchoAt).toBe(pair0.lastEchoAt)

    await udpSend(peer, encodePunchPacket('echo', keepaliveCheck.cookie), coordinator.localEndpoint().port)
    await waitFor(() => (coordinator.verifiedTargets()[0]?.lastEchoAt ?? 0) > pair0.lastEchoAt)
    expect(coordinator.verifiedTargets()[0]?.verifiedAt).toBe(pair0.verifiedAt)
    expect(coordinator.verifiedTargets()).toHaveLength(1)

    expect(coordinator.cancel({ address: '127.0.0.1', port: peerPort })).toBe(true)
    expect(coordinator.cancel({ address: '127.0.0.1', port: peerPort })).toBe(false)
    expect(coordinator.verifiedTargets()).toEqual([])
    await delay(20)
    inbox.clear()
    await delay(260)
    expect(inbox.size()).toBe(0)
  })

  it('cancels in-flight attempts and clears verified pairs on generation advance, and rejects older generations', async () => {
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, keepAliveIntervalMs: 5000, checkIntervalMs: 40 })
    await coordinator.bind()
    expect(coordinator.generation).toBe(1)

    const peer1 = await bindRawSocket()
    const inbox1 = makeInbox(peer1)
    const peer1Target = { address: '127.0.0.1', port: rawPort(peer1) }
    const p1 = coordinator.punch(peer1Target, { timeoutMs: 1500, intervalMs: 40 })
    const check1 = await inbox1.nextMatching(entry => parsePunchPacket(entry.packet)?.kind === 'check')
    await udpSend(peer1, encodePunchPacket('echo', parsePunchPacket(check1.packet)!.cookie), coordinator.localEndpoint().port)
    expect((await p1).status).toBe('verified')
    expect(coordinator.verifiedTargets()).toHaveLength(1)

    const silentPeer = await bindRawSocket()
    const pendingP = coordinator.punch({ address: '127.0.0.1', port: rawPort(silentPeer) }, { timeoutMs: 2000, intervalMs: 40 })
    coordinator.setGeneration(2)
    expect(coordinator.generation).toBe(2)

    const cancelled = await pendingP
    expect(cancelled.status).toBe('cancelled')
    expect(cancelled.reason).toBe('generation-cancelled')
    expect(cancelled.generation).toBe(1)
    expect(coordinator.verifiedTargets()).toEqual([])

    const staleRequest = await coordinator.punch({ address: '127.0.0.1', port: rawPort(silentPeer) }, { generation: 1, timeoutMs: 500 })
    expect(staleRequest.status).toBe('cancelled')
    expect(staleRequest.reason).toBe('generation-cancelled')
    expect(staleRequest.generation).toBe(1)

    expect(() => coordinator.setGeneration(1)).toThrow(RangeError)
    coordinator.setGeneration(2)
    expect(coordinator.generation).toBe(2)
  })

  it('discards an in-flight mapping discovery whose generation was cancelled before the STUN reply', async () => {
    const stunServer = await bindRawSocket()
    stunServer.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const tx = Buffer.from(packet.subarray(8, 20))
      setTimeout(() => {
        void udpSend(stunServer, createStunBindingResponse(tx, { address: '127.0.0.1', port: rinfo.port }), rinfo.port, rinfo.address)
      }, 150)
    })

    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    const discoveryErrP = captureError(coordinator.discoverMapping({ address: '127.0.0.1', port: rawPort(stunServer) }, { timeoutMs: 1500 }))
    setTimeout(() => coordinator.setGeneration(2), 30)
    const err = await discoveryErrP
    expect(err).toBeInstanceOf(StunQueryError)
    expect((err as StunQueryError).code).toBe('stun-cancelled')
    expect(coordinator.observedMapping()).toBeUndefined()
  })

  it('cancels pending punches with signal, explicit cancel, and coordinator close reasons', async () => {
    const signalCoordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    const silent = await bindRawSocket()
    const silentTarget = { address: '127.0.0.1', port: rawPort(silent) }

    const ac = new AbortController()
    const signalP = signalCoordinator.punch(silentTarget, { timeoutMs: 2000, signal: ac.signal })
    setTimeout(() => ac.abort(), 20)
    const signalResult = await signalP
    expect(signalResult.status).toBe('cancelled')
    expect(signalResult.reason).toBe('signal')

    const manualP = signalCoordinator.punch(silentTarget, { timeoutMs: 2000 })
    expect(signalCoordinator.cancel(silentTarget)).toBe(true)
    const manualResult = await manualP
    expect(manualResult.status).toBe('cancelled')
    expect(manualResult.reason).toBe('cancelled')

    const closeP = signalCoordinator.punch(silentTarget, { timeoutMs: 2000 })
    await signalCoordinator.close()
    const closeResult = await closeP
    expect(closeResult.status).toBe('cancelled')
    expect(closeResult.reason).toBe('closed')
    const afterClose = await signalCoordinator.punch(silentTarget, { timeoutMs: 500 })
    expect(afterClose.status).toBe('cancelled')
    expect(afterClose.reason).toBe('closed')
  })

  it('times out unverified punches with bounded retransmission and ignores late echoes', async () => {
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, checkIntervalMs: 30 })
    const silentPeer = await bindRawSocket()
    const inbox = makeInbox(silentPeer)
    const target = { address: '127.0.0.1', port: rawPort(silentPeer) }

    const result = await coordinator.punch({ ...target, candidateId: 'silent-peer' }, { timeoutMs: 140, intervalMs: 30 })
    expect(result).toMatchObject({
      kind: 'udp-punch',
      transport: 'udp',
      experimental: true,
      status: 'timeout',
      reason: 'timeout',
      generation: coordinator.generation,
      candidateId: 'silent-peer',
      target,
    })
    const checks = inbox.all().filter(entry => parsePunchPacket(entry.packet)?.kind === 'check')
    expect(checks.length).toBeGreaterThanOrEqual(2)
    expect(coordinator.verifiedTargets()).toEqual([])

    const oldCookie = parsePunchPacket(checks[0]!.packet)!.cookie
    await udpSend(silentPeer, encodePunchPacket('echo', oldCookie), coordinator.localEndpoint().port)
    await delay(40)
    expect(coordinator.verifiedTargets()).toEqual([])

    await expect(coordinator.punch({ address: '0.0.0.0', port: 12345 })).rejects.toThrow(RangeError)
    await expect(coordinator.punch({ address: '127.0.0.1', port: 0 })).rejects.toThrow(RangeError)
    await expect(coordinator.punch({ address: '127.0.0.1', port: target.port }, { timeoutMs: 0 })).rejects.toThrow(RangeError)
  })
})

describe('observed NAT mapping boundary and capability honesty', () => {
  it('records loopback STUN observed mapping without creating verified targets or changing the listen endpoint', async () => {
    const stunServer = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await stunServer.bind()
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    expect(coordinator.observedMapping()).toBeUndefined()
    const local = await coordinator.bind()

    const mapping = await coordinator.discoverMapping(stunServer.localEndpoint(), { timeoutMs: 1500 })
    expect(mapping.address).toBe('127.0.0.1')
    expect(mapping.port).toBe(local.port)
    expect(mapping.family).toBe('ipv4')
    expect(mapping.stunServer).toEqual(stunServer.localEndpoint())
    expect(mapping.rttMs).toBeGreaterThanOrEqual(0)
    expect(mapping.observedAt).toBeGreaterThan(0)

    expect(coordinator.observedMapping()).toEqual(mapping)
    expect(coordinator.observedMapping()).not.toBe(mapping)
    expect(coordinator.localEndpoint()).toEqual(local)
    expect(coordinator.verifiedTargets()).toEqual([])
  })

  it('keeps external server-reflexive observations strictly diagnostic and never masquerades them as listen candidates', async () => {
    const stunServer = await bindRawSocket()
    stunServer.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const tx = packet.subarray(8, 20)
      void udpSend(stunServer, createStunBindingResponse(tx, { address: '198.51.100.23', port: 45678 }), rinfo.port, rinfo.address)
    })

    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    const local = await coordinator.bind()
    const mapping = await coordinator.discoverMapping({ address: '127.0.0.1', port: rawPort(stunServer) })

    expect(mapping).toMatchObject({ address: '198.51.100.23', port: 45678, family: 'ipv4' })
    expect(coordinator.localEndpoint()).toEqual(local)
    expect(coordinator.localEndpoint().address).not.toBe(mapping.address)
    expect(coordinator.verifiedTargets()).toEqual([])

    expect(Object.keys(mapping).sort()).toEqual(['address', 'family', 'observedAt', 'port', 'rttMs', 'stunServer'].sort())
    expect('origin' in mapping).toBe(false)
    expect('candidateId' in mapping).toBe(false)
    expect('candidateType' in mapping).toBe(false)
    expect('tier' in mapping).toBe(false)
    expect('transport' in mapping).toBe(false)
    expect('carrier' in mapping).toBe(false)
  })

  it('never advertises QUIC or standard hole-punch capabilities on experimental UDP primitives', () => {
    expect(UDP_PUNCH_CAPABILITIES).toEqual([])
    expect(Object.isFrozen(UDP_PUNCH_CAPABILITIES)).toBe(true)

    const coordinator = trackCoordinator()
    expect(coordinator.capabilities).toEqual([])
    for (const forbidden of ['transport.quic.v1', 'transport.nat-hole-punch.v1', 'transport.p2p.v1', 'quic', 'udp']) {
      expect(coordinator.capabilities).not.toContain(forbidden)
      expect(UDP_PUNCH_CAPABILITIES).not.toContain(forbidden)
    }
  })
})

