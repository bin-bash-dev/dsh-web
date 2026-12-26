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
        const signal = AbortSignal.timeout(remaining)
        const done = (): void => {
          listeners.delete(done)
          signal.removeEventListener('abort', done)
          resolve()
        }
        listeners.add(done)
        signal.addEventListener('abort', done, { once: true })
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

function nextEventLoopTurn(): Promise<void> {
  return new Promise(resolve => setImmediate(resolve))
}

async function waitFor(predicate: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('condition was not met before deadline')
    await nextEventLoopTurn()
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
  it('user STUN codec computes standard CRC-32/IEEE values and builds a valid default Binding Request', () => {
    // Given standard CRC vectors and a 12-byte transaction ID
    // When CRC and a default Binding Request are computed and parsed
    // Then CRC matches the IEEE reference and the request carries cookie and one valid FINGERPRINT TLV
    expect(stunCrc32(Buffer.from('123456789', 'ascii'))).toBe(0xcbf43926)
    expect(stunCrc32(Buffer.alloc(0))).toBe(0)

    const tx = Buffer.from('00112233445566778899aabb', 'hex')
    const request = createStunBindingRequest(tx)
    expect(request.byteLength).toBe(STUN_HEADER_BYTES + 8)
    expect(request.readUInt16BE(0)).toBe(STUN_BINDING_REQUEST)
    expect(request.readUInt16BE(2)).toBe(8)
    expect(request.readUInt32BE(4)).toBe(STUN_MAGIC_COOKIE)

    const parsed = parseStunMessage(request)
    expect(parsed?.attributes).toHaveLength(1)
    expect(parsed?.type).toBe(STUN_BINDING_REQUEST)
    expect(parsed?.transactionId.equals(tx)).toBe(true)
    expect(parsed?.hasFingerprint).toBe(true)
    expect(parsed?.fingerprintValid).toBe(true)
    expect(parsed?.mappedAddress).toBeUndefined()
  })

  it('user STUN codec encodes and decodes IPv4 XOR-MAPPED-ADDRESS to exact wire bytes', () => {
    // Given a fixed transaction ID and IPv4 endpoint
    const tx = Buffer.from('00112233445566778899aabb', 'hex')
    const encoded = encodeXorMappedAddress({ address: '192.0.2.1', port: 32853 }, tx)
    // When IPv4 XOR-MAPPED-ADDRESS is encoded, decoded, and embedded in a Binding response
    // Then wire hex and decoded address match exactly
    expect(encoded.toString('hex')).toBe('0001a147e112a643')
    expect(decodeXorMappedAddress(encoded, tx)).toEqual({ address: '192.0.2.1', port: 32853, family: 'ipv4' })

    const response = createStunBindingResponse(tx, { address: '192.0.2.1', port: 32853 })
    const parsed = parseStunMessage(response, { requireFingerprint: true })
    expect(parsed?.type).toBe(STUN_BINDING_SUCCESS_RESPONSE)
    expect(parsed?.mappedAddress).toEqual({ address: '192.0.2.1', port: 32853, family: 'ipv4' })
    expect(parsed?.hasFingerprint).toBe(true)
    expect(parsed?.fingerprintValid).toBe(true)
  })

  it('user STUN codec encodes and decodes IPv6 XOR-MAPPED-ADDRESS with cookie+transactionId mask and canonical formatting', () => {
    // Given IPv6 addresses with brackets and uppercase hex groups
    const tx = Buffer.from('00112233445566778899aabb', 'hex')
    const encoded = encodeXorMappedAddress({ address: '[2001:0DB8:0:0:0:0:0:1]', port: 32853 }, tx)
    // When encoded and decoded
    // Then the wire mask and canonical IPv6 normalization match
    expect(encoded.toString('hex')).toBe('0002a1470113a9fa00112233445566778899aaba')
    expect(decodeXorMappedAddress(encoded, tx)).toEqual({ address: '2001:db8::1', port: 32853, family: 'ipv6' })

    const response = createStunBindingResponse(tx, { address: '2001:db8::1', port: 443 })
    expect(parseStunMessage(response)?.mappedAddress).toEqual({ address: '2001:db8::1', port: 443, family: 'ipv6' })
    expect(normalizeStunIp('::ffff:192.0.2.1')).toBe('192.0.2.1')
    expect(normalizeStunIp('[2001:0db8:0:0::1]')).toBe('2001:db8::1')
    expect(normalizeStunIp('not-an-ip')).toBe('not-an-ip')
  })

  it('user STUN codec rejects invalid XOR-MAPPED-ADDRESS inputs and preserves TLV padding/length in attributes', () => {
    // Given out-of-range ports, non-IP hostnames, and truncated XOR-MAPPED values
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

    // And a 3-byte odd-length custom attribute padded to 4-byte boundary without FINGERPRINT
    const oddValue = Buffer.from([0xde, 0xad, 0xbe])
    const packet = frameStun(STUN_BINDING_REQUEST, tx, tlv(0x8055, oddValue), 'none')
    // When invalid values are rejected and the padded TLV is parsed
    const parsed = parseStunMessage(packet)
    // Then only the exact unpadded attribute value is exposed
    expect(parsed?.attributes).toHaveLength(1)
    expect(parsed?.attributes[0]?.type).toBe(0x8055)
    expect(parsed?.attributes[0]?.value.equals(oddValue)).toBe(true)
  })

  it('user STUN codec handles optional, corrupt, misplaced, and duplicate FINGERPRINT attributes strictly', () => {
    // Given a request without FINGERPRINT and responses with corrupt CRC, tampered body, or misplaced/duplicate/short TLVs
    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const noFp = createStunBindingRequest(tx, { fingerprint: false })
    // When each message is parsed with and without requireFingerprint
    // Then strict mode requires valid trailing FINGERPRINT while opt-out accepts unsigned valid messages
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

  it('user STUN codec rejects malformed STUN framing, truncated TLVs, invalid mapped attributes, and non-STUN datagrams', () => {
    // Given unaligned length, trailing garbage, bad magic cookie, bad type bits, truncated TLVs, and non-STUN bytes
    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const unaligned = Buffer.alloc(STUN_HEADER_BYTES + 1)
    unaligned.writeUInt16BE(STUN_BINDING_REQUEST, 0)
    unaligned.writeUInt16BE(1, 2)
    unaligned.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
    // When framing checks and message parsing run
    // Then isStunDatagram still flags STUN-shaped bytes while parseStunMessage rejects every malformed case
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
  it('user STUN client performs real loopback Binding with XOR-MAPPED source port and matching transactionId', async () => {
    // Given a loopback STUN responder and a non-responding client socket
    const server = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    const client = trackShared({ bindAddress: '127.0.0.1', bindPort: 0, respondToBindingRequests: false })
    const serverEndpoint = await server.bind()
    const clientEndpoint = await client.bind()

    const tx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const businessSeen: Buffer[] = []
    client.onBusinessMessage(packet => businessSeen.push(packet))

    // When a Binding query completes
    const result = await client.queryBinding(serverEndpoint, { transactionId: tx, timeoutMs: 1500 })
    expect(result.transactionId.equals(tx)).toBe(true)
    // Then the mapped port matches the client socket and server stats record one reply
    expect(result.mappedAddress).toEqual({ address: '127.0.0.1', port: clientEndpoint.port, family: 'ipv4' })
    expect(result.source.address).toBe('127.0.0.1')
    expect(result.source.port).toBe(serverEndpoint.port)
    expect(result.rttMs).toBeGreaterThanOrEqual(0)
    expect(businessSeen).toHaveLength(0)

    expect(server.stats().stunRequestsReceived).toBe(1)
    await waitFor(() => server.stats().stunResponsesSent === 1)
    expect(client.stats().stunResponsesMatched).toBe(1)
    expect(client.stats().stunResponsesUnmatched).toBe(0)

    // When a second query uses a random transaction ID
    const second = await client.queryBinding(serverEndpoint, { timeoutMs: 1500 })
    // Then its transaction ID differs from the first and maps the same local port
    expect(second.transactionId.equals(tx)).toBe(false)
    expect(second.transactionId.byteLength).toBe(STUN_TRANSACTION_ID_BYTES)
    expect(second.mappedAddress.port).toBe(clientEndpoint.port)
  })

  it('user STUN client ignores wrong transactionIds, rogue source ports, and corrupt fingerprints until the authentic reply arrives', async () => {
    // Given separate raw server and rogue sockets answering each request with bogus replies first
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
      void (async () => {
        await Promise.all([
          udpSend(server, bindingSuccessPacket(wrongTx, { address: '127.0.0.1', port: 1111 }), rinfo.port, rinfo.address),
          udpSend(rogue, bindingSuccessPacket(reqTx, { address: '127.0.0.1', port: 2222 }), rinfo.port, rinfo.address),
          udpSend(server, bindingSuccessPacket(reqTx, { address: '127.0.0.1', port: 3333 }, 'corrupt'), rinfo.port, rinfo.address),
        ])
        await udpSend(server, bindingSuccessPacket(reqTx, { address: '127.0.0.1', port: 4444 }), rinfo.port, rinfo.address)
      })()
    })

    // When the client queries and eventually resolves
    const result = await client.queryBinding({ address: '127.0.0.1', port: serverPort }, { transactionId: tx, timeoutMs: 1500 })
    // Then only the authentic server reply resolves the query and the three bogus replies count as unmatched
    expect(result.mappedAddress).toEqual({ address: '127.0.0.1', port: 4444, family: 'ipv4' })
    expect(result.source.port).toBe(serverPort)
    expect(result.source.port).not.toBe(roguePort)
    await waitFor(() => client.stats().stunResponsesUnmatched === 3)
    expect(client.stats().stunResponsesMatched).toBe(1)
    expect(client.stats().stunResponsesUnmatched).toBe(3)
  })

  it('user STUN client enforces requireFingerprint by default but allows opting out explicitly', async () => {
    // Given a raw server replying without FINGERPRINT
    const server = await bindRawSocket()
    const serverPort = rawPort(server)
    server.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const tx = packet.subarray(8, 20)
      void udpSend(server, bindingSuccessPacket(tx, { address: '127.0.0.1', port: 23456 }, 'none'), rinfo.port, rinfo.address)
    })

    // When a strict client queries then a relaxed client opts out of FINGERPRINT
    // When a strict client queries then a relaxed client opts out of FINGERPRINT
    const strictClient = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await strictClient.bind()
    const strictErr = await captureError(strictClient.queryBinding({ address: '127.0.0.1', port: serverPort }, { timeoutMs: 120 }))
    expect(strictErr).toBeInstanceOf(StunQueryError)
    expect((strictErr as StunQueryError).code).toBe('stun-timeout')
    expect(strictClient.stats().stunResponsesMatched).toBe(0)
    // Then strict mode times out with unmatched response while relaxed mode accepts the mapped address
    // Then strict mode times out with unmatched response while relaxed mode accepts the mapped address
    expect(strictClient.stats().stunResponsesUnmatched).toBeGreaterThanOrEqual(1)

    const relaxedClient = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await relaxedClient.bind()
    const relaxed = await relaxedClient.queryBinding({ address: '127.0.0.1', port: serverPort }, { requireFingerprint: false, timeoutMs: 1500 })
    expect(relaxed.mappedAddress).toEqual({ address: '127.0.0.1', port: 23456, family: 'ipv4' })
    expect(relaxedClient.stats().stunResponsesMatched).toBe(1)
  })

  it('user STUN client rejects Binding Error responses and validates query parameters', async () => {
    // Given a raw server replying with a STUN Binding Error code 400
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
    // When invalid query parameters and an error-response query run
    // When invalid query parameters and an error-response query run
    await expect(client.queryBinding({ address: '127.0.0.1', port: 0 })).rejects.toThrow(RangeError)
    await expect(client.queryBinding({ address: '', port: serverPort })).rejects.toThrow(RangeError)
    await expect(client.queryBinding({ address: '127.0.0.1', port: serverPort }, { timeoutMs: 0 })).rejects.toThrow(RangeError)
    await expect(client.queryBinding({ address: '127.0.0.1', port: serverPort }, { transactionId: Buffer.alloc(4) })).rejects.toThrow(RangeError)

    const err = await captureError(client.queryBinding({ address: '127.0.0.1', port: serverPort }, { timeoutMs: 1500 }))
    expect(err).toBeInstanceOf(StunQueryError)
    expect((err as StunQueryError).code).toBe('stun-error-response')
    // Then parameter errors throw RangeError, Binding Error maps to stun-error-response, and no unmatched count accrues
    expect(client.stats().stunResponsesUnmatched).toBe(0)
  })

  it('user STUN client rejects duplicate in-flight transactionIds, and cancels/times out pending queries cleanly', async () => {
    const silent = await bindRawSocket()
    const silentPort = rawPort(silent)
    const client = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await client.bind()

    // Given a silent server and an initial query in flight with a fixed transaction ID
    // Given a silent server and an initial query in flight with a fixed transaction ID
    const fixedTx = randomBytes(STUN_TRANSACTION_ID_BYTES)
    const firstErrP = captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { transactionId: fixedTx, timeoutMs: 250 }))
    const duplicate = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { transactionId: fixedTx, timeoutMs: 250 }))
    expect(duplicate).toBeInstanceOf(Error)
    expect((duplicate as Error).message).toContain('already in flight')
    expect(((await firstErrP) as StunQueryError).code).toBe('stun-timeout')

    const ac = new AbortController()
    const abortErrP = captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { timeoutMs: 1500, signal: ac.signal }))
    // When abort fires while the query is pending
    ac.abort()
    // Then the in-flight query cancels cleanly with stun-cancelled
    expect(((await abortErrP) as StunQueryError).code).toBe('stun-cancelled')

    // Given pre-aborted signal, short timeout, and socket close paths
    const preAborted = new AbortController()
    preAborted.abort()
    const preErr = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { signal: preAborted.signal }))
    expect((preErr as StunQueryError).code).toBe('stun-cancelled')

    // When those three cancellation paths complete
    const timeoutErr = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { timeoutMs: 70 }))
    // Then each reports its precise terminal code and closed socket rejects further queries
    expect((timeoutErr as StunQueryError).code).toBe('stun-timeout')

    const closingErrP = captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }, { timeoutMs: 2000 }))
    await client.close()
    expect(((await closingErrP) as StunQueryError).code).toBe('stun-socket-closed')
    expect(client.closed).toBe(true)
    const afterClose = await captureError(client.queryBinding({ address: '127.0.0.1', port: silentPort }))
    expect((afterClose as StunQueryError).code).toBe('stun-socket-closed')
  })

  it('user STUN socket drops oversized and malformed STUN packets without leaking them to business listeners', async () => {
    // Given a STUN socket with maxStunPacketBytes 64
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
    // When oversized and malformed STUN packets arrive
    await udpSend(sender, malformed, serverEndpoint.port)
    await waitFor(() => server.stats().invalidStunDropped === 2)
    // Then both are counted invalid and neither reaches business listeners
    expect(business).toHaveLength(0)
    expect(server.stats().invalidStunDropped).toBe(2)
    expect(server.stats().stunRequestsReceived).toBe(0)
    expect(server.stats().stunResponsesSent).toBe(0)

    // When a non-STUN business datagram arrives
    await udpSend(sender, Buffer.from('ordinary-business-datagram'), serverEndpoint.port)
    // Then it is delivered verbatim to the business listener
    await waitFor(() => business.length === 1)
    expect(business[0]?.toString('utf8')).toBe('ordinary-business-datagram')
  })

  it('user STUN socket demultiplexes STUN Binding, WHLP punch, and business probes on one shared UDP socket', async () => {
    // Given a coordinator sharing one UDP socket with business and punch listeners attached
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
    // When a STUN Binding request arrives from the peer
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
    // When three business probes and one malformed STUN request arrive
    for (const probe of probes) await udpSend(peer, probe, endpoint.port)

    const malformedStun = createStunBindingRequest()
    malformedStun.writeUInt16BE(20, 2)
    await udpSend(peer, malformedStun, endpoint.port)

    // Then probes reach business listeners and counters stay exact without cross-protocol leakage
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
    // When a business datagram arrives after both listeners unsubscribe
    await udpSend(peer, Buffer.from('after-unsubscribe'), endpoint.port)
    await waitFor(() => shared.stats().businessPacketsReceived === probes.length + 1)
    // Then business and punch arrays receive nothing new
    expect(business).toHaveLength(probes.length)
    expect(punches).toHaveLength(1)
  })

  it('user STUN socket honors respondToBindingRequests: false while still counting Binding requests', async () => {
    // Given a STUN socket configured with respondToBindingRequests false
    const server = trackShared({ bindAddress: '127.0.0.1', bindPort: 0, respondToBindingRequests: false })
    const endpoint = await server.bind()
    const peer = await bindRawSocket()
    const inbox = makeInbox(peer)
    // When a Binding request arrives and is counted
    await udpSend(peer, createStunBindingRequest(), endpoint.port)
    await waitFor(() => server.stats().stunRequestsReceived === 1)
    await nextEventLoopTurn()
    // Then no Binding response is sent back to the peer
    expect(server.stats().stunRequestsReceived).toBe(1)
    expect(server.stats().stunResponsesSent).toBe(0)
    expect(inbox.size()).toBe(0)
  })
})

describe('UDP punch cookie authorization and wire format', () => {
  it('user punch codec encodes and parses WHLP check/echo frames and rejects malformed or non-32-byte cookies', () => {
    // Given a random 32-byte cookie encoded into WHLP check and echo packets
    const cookie = randomBytes(UDP_PUNCH_COOKIE_BYTES)
    const check = encodePunchPacket('check', cookie)
    const echo = encodePunchPacket('echo', cookie)
    // When packets are encoded and parsed
    // Then valid frames round-trip cookie bytes without mutating the source buffer and malformed ones return undefined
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

  it('operator UDP punch verifies only an echo with the authorized 32-byte cookie from the exact target address and port', async () => {
    // Given a coordinator punching a loopback peer with an outstanding attempt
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
    // When a wrong-cookie echo from the peer and a right-cookie echo from an attacker arrive
    await udpSend(attacker, encodePunchPacket('echo', authorizedCookie), coordinator.localEndpoint().port)
    await waitFor(() => coordinator.shared.stats().punchPacketsReceived === 2)
    // Then neither completes nor verifies the punch

    expect(outcome).toBeUndefined()
    expect(coordinator.verifiedTargets()).toEqual([])

    // When the authorized peer echoes the authorized cookie, then a duplicate punch call is made
    await udpSend(peer, encodePunchPacket('echo', authorizedCookie), coordinator.localEndpoint().port)
    const result = await attempt
    expect(result.kind).toBe('udp-punch')
    expect(result.transport).toBe('udp')
    expect(result.experimental).toBe(true)
    // Then the attempt resolves verified and a repeat punch returns the cached verification
    expect(result.status).toBe('verified')
    expect(result.generation).toBe(coordinator.generation)
    expect(result.candidateId).toBe('authorized-peer')
    expect(result.target).toEqual({ address: '127.0.0.1', port: peerPort })
    expect(result.rttMs).toBeGreaterThanOrEqual(0)

    const verified = coordinator.verifiedTargets()
    expect(verified).toHaveLength(1)
    expect(verified[0]).toMatchObject({ target: { address: '127.0.0.1', port: peerPort }, candidateId: 'authorized-peer', generation: coordinator.generation })
    expect(verified[0]?.verifiedAt).toBe(result.verifiedAt)

    const again = await coordinator.punch({ address: '127.0.0.1', port: peerPort, candidateId: 'authorized-peer' })
    expect(again.status).toBe('verified')
    expect(again.verifiedAt).toBe(result.verifiedAt)
    expect(coordinator.verifiedTargets()[0]?.verifiedAt).toBe(result.verifiedAt)
  })

  it('operator UDP punch auto-echoes peer checks without mistaking an incoming check for reachability verification', async () => {
    // Given two auto-echo coordinators bound on loopback
    const host = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, autoEcho: true, checkIntervalMs: 40 })
    const caller = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, autoEcho: true, checkIntervalMs: 40 })
    await host.bind()
    await caller.bind()

    // When caller punches host and host auto-echoes
    const result = await caller.punch({ address: '127.0.0.1', port: host.localEndpoint().port }, { timeoutMs: 1500, intervalMs: 40 })
    // Then caller verifies the peer while host records no verified target of its own
    expect(result.status).toBe('verified')
    expect(caller.verifiedTargets()).toHaveLength(1)
    expect(host.verifiedTargets()).toHaveLength(0)
  })
})

describe('UDP punch lifecycle: keepalive, generation cancellation, close, and timeout', () => {
  it('operator UDP punch sends periodic keepalive checks with fresh cookies and updates lastEchoAt on keepalive echo', async () => {
    // Given a verified punch pair with keepAliveIntervalMs 200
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

    // When the pair has been verified once
    const pair0 = coordinator.verifiedTargets()[0]!
    // Then exactly one verified target exists
    expect(coordinator.verifiedTargets()).toHaveLength(1)

    // And a periodic keepalive check with a fresh cookie arrives
    const keepaliveEntry = await inbox.nextMatching(entry => {
      const message = parsePunchPacket(entry.packet)
      return message?.kind === 'check' && !message.cookie.equals(firstCheck.cookie)
    }, 1500)
    const keepaliveCheck = parsePunchPacket(keepaliveEntry.packet)!
    expect(keepaliveCheck.cookie.byteLength).toBe(UDP_PUNCH_COOKIE_BYTES)
    expect(coordinator.verifiedTargets()[0]?.lastEchoAt).toBe(pair0.lastEchoAt)

    // When the peer echoes the keepalive cookie
    await udpSend(peer, encodePunchPacket('echo', keepaliveCheck.cookie), coordinator.localEndpoint().port)
    // Then lastEchoAt advances without resetting verifiedAt or duplicating the pair
    await waitFor(() => (coordinator.verifiedTargets()[0]?.lastEchoAt ?? 0) > pair0.lastEchoAt)
    expect(coordinator.verifiedTargets()[0]?.verifiedAt).toBe(pair0.verifiedAt)
    expect(coordinator.verifiedTargets()).toHaveLength(1)

    expect(coordinator.cancel({ address: '127.0.0.1', port: peerPort })).toBe(true)
    expect(coordinator.cancel({ address: '127.0.0.1', port: peerPort })).toBe(false)
    expect(coordinator.verifiedTargets()).toEqual([])
    // When cancellation clears the verified pair, no keepalive checks arrive over a full keepalive interval
    inbox.clear()
    await expect(inbox.next(260)).rejects.toThrow(/timed out/)
    expect(inbox.size()).toBe(0)
  })

  it('operator UDP punch keeps first verifiedAt across duplicate echo responses and repeat punches', async () => {
    // Given a verified punch pair on generation 1 with periodic keepalive active
    const coordinator = trackCoordinator({
      bindAddress: '127.0.0.1',
      bindPort: 0,
      keepAliveIntervalMs: 120,
      checkTimeoutMs: 2000,
      checkIntervalMs: 40,
    })
    await coordinator.bind()
    const peer = await bindRawSocket()
    const inbox = makeInbox(peer)
    const target = { address: '127.0.0.1', port: rawPort(peer) }
    const attempt = coordinator.punch(target, { timeoutMs: 1500, intervalMs: 40 })
    const firstCheckEntry = await inbox.nextMatching(entry => parsePunchPacket(entry.packet)?.kind === 'check')
    const firstCheck = parsePunchPacket(firstCheckEntry.packet)!
    await udpSend(peer, encodePunchPacket('echo', firstCheck.cookie), coordinator.localEndpoint().port)
    const firstResult = await attempt
    const verifiedOnce = coordinator.verifiedTargets()
    expect(firstResult.status).toBe('verified')
    expect(verifiedOnce).toHaveLength(1)
    const firstVerifiedAt = verifiedOnce[0]!.verifiedAt
    expect(firstResult.verifiedAt).toBe(firstVerifiedAt)

    // When duplicate echoes of the authorized cookie arrive and the same target is punched again
    const receivedBefore = coordinator.shared.stats().punchPacketsReceived
    await udpSend(peer, encodePunchPacket('echo', firstCheck.cookie), coordinator.localEndpoint().port)
    await udpSend(peer, encodePunchPacket('echo', firstCheck.cookie), coordinator.localEndpoint().port)
    await waitFor(() => coordinator.shared.stats().punchPacketsReceived >= receivedBefore + 2)
    const again = await coordinator.punch(target)

    // Then both duplicate responses and repeat punches preserve the original verifiedAt and single pair
    expect(again.status).toBe('verified')
    expect(again.verifiedAt).toBe(firstVerifiedAt)
    expect(coordinator.verifiedTargets()).toHaveLength(1)
    expect(coordinator.verifiedTargets()[0]?.verifiedAt).toBe(firstVerifiedAt)
  })

  it('operator UDP punch cancels in-flight attempts and clears verified pairs on generation advance, and rejects older generations', async () => {
    // Given a coordinator at generation 1 with one verified pair and one pending punch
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
    // When a pending punch is interrupted by generation 2
    const pendingP = coordinator.punch({ address: '127.0.0.1', port: rawPort(silentPeer) }, { timeoutMs: 2000, intervalMs: 40 })
    coordinator.setGeneration(2)
    expect(coordinator.generation).toBe(2)

    // Then the pending punch is cancelled with generation-cancelled and verified pairs clear
    const cancelled = await pendingP
    expect(cancelled.status).toBe('cancelled')
    expect(cancelled.reason).toBe('generation-cancelled')
    expect(cancelled.generation).toBe(1)
    expect(coordinator.verifiedTargets()).toEqual([])

    // When a stale generation-1 punch or a backwards generation change is requested
    const staleRequest = await coordinator.punch({ address: '127.0.0.1', port: rawPort(silentPeer) }, { generation: 1, timeoutMs: 500 })
    expect(staleRequest.status).toBe('cancelled')
    // Then stale requests are cancelled and generation cannot decrease
    expect(staleRequest.reason).toBe('generation-cancelled')
    expect(staleRequest.generation).toBe(1)

    expect(() => coordinator.setGeneration(1)).toThrow(RangeError)
    coordinator.setGeneration(2)
    expect(coordinator.generation).toBe(2)
  })

  it('operator UDP punch discards an in-flight mapping discovery whose generation was cancelled before the STUN reply', async () => {
    // Given a raw STUN server that captures the incoming query instead of answering immediately
    const stunServer = await bindRawSocket()
    let notifyRequest!: (request: { tx: Buffer; rinfo: RemoteInfo }) => void
    const requestReceived = new Promise<{ tx: Buffer; rinfo: RemoteInfo }>(resolve => { notifyRequest = resolve })
    stunServer.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      notifyRequest({ tx: Buffer.from(packet.subarray(8, 20)), rinfo })
    })

    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    // When generation advances before the STUN reply is sent and the delayed reply arrives afterwards
    const discoveryErrP = captureError(coordinator.discoverMapping({ address: '127.0.0.1', port: rawPort(stunServer) }, { timeoutMs: 1500 }))
    const { tx, rinfo } = await requestReceived
    coordinator.setGeneration(2)
    await udpSend(stunServer, createStunBindingResponse(tx, { address: '127.0.0.1', port: rinfo.port }), rinfo.port, rinfo.address)
    const err = await discoveryErrP
    await nextEventLoopTurn()
    // Then discovery rejects stun-cancelled and the late reply never records an observed mapping
    expect(err).toBeInstanceOf(StunQueryError)
    expect((err as StunQueryError).code).toBe('stun-cancelled')
    expect(coordinator.observedMapping()).toBeUndefined()
  })

  it('operator UDP punch cancels pending punches with signal, explicit cancel, and coordinator close reasons', async () => {
    // Given a silent target for pending punch attempts
    const signalCoordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    const silent = await bindRawSocket()
    const silentTarget = { address: '127.0.0.1', port: rawPort(silent) }

    const ac = new AbortController()
    // When the abort signal fires for an in-flight punch
    const signalP = signalCoordinator.punch(silentTarget, { timeoutMs: 2000, signal: ac.signal })
    ac.abort()
    const signalResult = await signalP
    expect(signalResult.status).toBe('cancelled')
    expect(signalResult.reason).toBe('signal')

    // And explicit cancel and coordinator close are each applied to pending punches
    const manualP = signalCoordinator.punch(silentTarget, { timeoutMs: 2000 })
    expect(signalCoordinator.cancel(silentTarget)).toBe(true)
    const manualResult = await manualP
    expect(manualResult.status).toBe('cancelled')
    expect(manualResult.reason).toBe('cancelled')

    const closeP = signalCoordinator.punch(silentTarget, { timeoutMs: 2000 })
    await signalCoordinator.close()
    // Then each punch resolves cancelled with its own precise reason
    const closeResult = await closeP
    expect(closeResult.status).toBe('cancelled')
    expect(closeResult.reason).toBe('closed')
    const afterClose = await signalCoordinator.punch(silentTarget, { timeoutMs: 500 })
    expect(afterClose.status).toBe('cancelled')
    expect(afterClose.reason).toBe('closed')
  })

  it('operator UDP punch times out unverified punches with bounded retransmission and ignores late echoes', async () => {
    // Given a coordinator punching a silent peer with 140ms timeout and 30ms retransmit interval
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0, checkIntervalMs: 30 })
    const silentPeer = await bindRawSocket()
    const inbox = makeInbox(silentPeer)
    const target = { address: '127.0.0.1', port: rawPort(silentPeer) }

    // When the punch times out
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
    // Then it reports timeout and sent multiple retransmitted checks
    const checks = inbox.all().filter(entry => parsePunchPacket(entry.packet)?.kind === 'check')
    expect(checks.length).toBeGreaterThanOrEqual(2)
    expect(coordinator.verifiedTargets()).toEqual([])

    const oldCookie = parsePunchPacket(checks[0]!.packet)!.cookie
    // When a late echo carrying the old cookie arrives after timeout
    await udpSend(silentPeer, encodePunchPacket('echo', oldCookie), coordinator.localEndpoint().port)
    await waitFor(() => coordinator.shared.stats().punchPacketsReceived === 1)
    // Then it is ignored and no target becomes verified
    expect(coordinator.verifiedTargets()).toEqual([])

    // When invalid target addresses or zero timeout are requested, they reject with RangeError
    await expect(coordinator.punch({ address: '0.0.0.0', port: 12345 })).rejects.toThrow(RangeError)
    await expect(coordinator.punch({ address: '127.0.0.1', port: 0 })).rejects.toThrow(RangeError)
    await expect(coordinator.punch({ address: '127.0.0.1', port: target.port }, { timeoutMs: 0 })).rejects.toThrow(RangeError)
  })
})

describe('observed NAT mapping boundary and capability honesty', () => {
  it('user STUN mapping records loopback STUN observed mapping without creating verified targets or changing the listen endpoint', async () => {
    // Given a loopback STUN server and a coordinator with no mapping yet
    const stunServer = trackShared({ bindAddress: '127.0.0.1', bindPort: 0 })
    await stunServer.bind()
    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    expect(coordinator.observedMapping()).toBeUndefined()
    const local = await coordinator.bind()

    // When loopback STUN mapping discovery runs
    const mapping = await coordinator.discoverMapping(stunServer.localEndpoint(), { timeoutMs: 1500 })
    // Then observed mapping is recorded diagnostically without altering local endpoint or verified targets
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

  it('operator STUN mapping keeps external server-reflexive observations strictly diagnostic and never masquerades them as listen candidates', async () => {
    // Given a STUN server reflecting public-looking 198.51.100.23:45678
    const stunServer = await bindRawSocket()
    stunServer.on('message', (packet: Buffer, rinfo: RemoteInfo) => {
      const tx = packet.subarray(8, 20)
      void udpSend(stunServer, createStunBindingResponse(tx, { address: '198.51.100.23', port: 45678 }), rinfo.port, rinfo.address)
    })

    const coordinator = trackCoordinator({ bindAddress: '127.0.0.1', bindPort: 0 })
    const local = await coordinator.bind()
    // When mapping discovery completes
    const mapping = await coordinator.discoverMapping({ address: '127.0.0.1', port: rawPort(stunServer) })
    // Then only the observed mapping changes and it carries no candidate/listen fields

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

  it('operator UDP punch never advertises QUIC or standard hole-punch capabilities on experimental UDP primitives', () => {
    // Given the exported UDP_PUNCH_CAPABILITIES constant
    // When capabilities are exposed on the constant and a fresh coordinator
    // Then they are a frozen empty list with no QUIC or hole-punch capability tags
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

