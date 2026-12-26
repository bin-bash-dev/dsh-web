import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  NAT_PMP_PORT,
  PCP_PORT,
  NatMappingError,
  NatMappingManager,
  buildNatPmpExternalAddressRequest,
  buildNatPmpMappingRequest,
  buildPcpMapRequest,
  isInternetGatewayTarget,
  parseIgdControlFromDescription,
  parseNatPmpExternalAddressResponse,
  parseNatPmpMappingResponse,
  parsePcpMapResponse,
  parseSoapFault,
  parseSsdpHeaders,
  type HttpRequestHandler,
  type HttpRequestInput,
  type MappingLease,
  type UdpRemoteInfo,
  type UdpSocketLike,
} from '../src/host/nat-mapping.ts'

// All gateways below are in-memory fakes. No test opens a real socket, scans a LAN, or claims real-router evidence.

interface SentDatagram {
  packet: Buffer
  port: number
  address: string
  socket: FakeUdpSocket
}

type UdpHandler = (packet: Buffer, socket: FakeUdpSocket, port: number, address: string) => void

class FakeUdpSocket implements UdpSocketLike {
  readonly sent: SentDatagram[] = []
  closed = false
  private readonly messageListeners = new Set<(msg: Buffer, rinfo: UdpRemoteInfo) => void>()
  private readonly errorListeners = new Set<(error: Error) => void>()

  constructor(private readonly network: FakeUdpNetwork) {}

  on(event: 'message', listener: (msg: Buffer, rinfo: UdpRemoteInfo) => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  on(event: 'message' | 'error', listener: ((msg: Buffer, rinfo: UdpRemoteInfo) => void) | ((error: Error) => void)): unknown {
    if (event === 'message') this.messageListeners.add(listener as (msg: Buffer, rinfo: UdpRemoteInfo) => void)
    else this.errorListeners.add(listener as (error: Error) => void)
    return this
  }

  removeListener(event: 'message', listener: (msg: Buffer, rinfo: UdpRemoteInfo) => void): unknown
  removeListener(event: 'error', listener: (error: Error) => void): unknown
  removeListener(event: 'message' | 'error', listener: ((msg: Buffer, rinfo: UdpRemoteInfo) => void) | ((error: Error) => void)): unknown {
    if (event === 'message') this.messageListeners.delete(listener as (msg: Buffer, rinfo: UdpRemoteInfo) => void)
    else this.errorListeners.delete(listener as (error: Error) => void)
    return this
  }

  send(msg: Buffer, port: number, address: string, callback: (error?: Error | null) => void): unknown {
    if (this.closed) {
      callback(new Error('socket closed'))
      return this
    }
    const copy = Buffer.from(msg)
    const sent = { packet: copy, port, address, socket: this }
    this.sent.push(sent)
    this.network.sent.push(sent)
    try {
      this.network.onSend(copy, this, port, address)
      callback(null)
    } catch (error) {
      callback(error as Error)
    }
    return this
  }

  reply(msg: Buffer, address: string, port: number): void {
    if (this.closed) return
    for (const listener of [...this.messageListeners]) listener(Buffer.from(msg), { address, port, family: 'IPv4' })
  }

  fail(error: Error): void {
    for (const listener of [...this.errorListeners]) listener(error)
  }

  close(): void {
    if (this.closed) return
    this.closed = true
    this.network.closedCount += 1
  }
}

class FakeUdpNetwork {
  readonly sockets: FakeUdpSocket[] = []
  readonly sent: SentDatagram[] = []
  closedCount = 0
  onSend: UdpHandler = () => undefined

  readonly createSocket = (): UdpSocketLike => {
    const socket = new FakeUdpSocket(this)
    this.sockets.push(socket)
    return socket
  }
}

function ipv4Bytes(ip: string): number[] {
  return ip.split('.').map((part) => Number(part))
}

function natPmpExternalReply(ip: string, resultCode = 0): Buffer {
  const packet = Buffer.alloc(12)
  packet[0] = 0
  packet[1] = 128
  packet.writeUInt16BE(resultCode, 2)
  packet.writeUInt32BE(42, 4)
  ipv4Bytes(ip).forEach((byte, index) => { packet[8 + index] = byte })
  return packet
}

function natPmpMapReply(request: Buffer, externalPort: number, lifetimeSeconds: number, resultCode = 0): Buffer {
  const packet = Buffer.alloc(16)
  packet[0] = 0
  packet[1] = 128 + (request[1] ?? 0)
  packet.writeUInt16BE(resultCode, 2)
  packet.writeUInt32BE(42, 4)
  packet.writeUInt16BE(request.readUInt16BE(4), 8)
  packet.writeUInt16BE(externalPort, 10)
  packet.writeUInt32BE(lifetimeSeconds, 12)
  return packet
}

function pcpMapReply(request: Buffer, options: {
  externalPort?: number
  externalAddress?: string
  lifetimeSeconds?: number
  resultCode?: number
  nonceOverride?: Buffer
} = {}): Buffer {
  const response = Buffer.alloc(60)
  response[0] = 2
  response[1] = 0x81
  response[3] = options.resultCode ?? 0
  response.writeUInt32BE(options.lifetimeSeconds ?? request.readUInt32BE(4), 4)
  response.writeUInt32BE(777, 8)
  ;(options.nonceOverride ?? request.subarray(24, 36)).copy(response, 24)
  response[36] = request[36] ?? 6
  response.writeUInt16BE(request.readUInt16BE(40), 40)
  response.writeUInt16BE(options.externalPort ?? request.readUInt16BE(42), 42)
  const ip = options.externalAddress ?? '203.0.113.50'
  response[54] = 0xff
  response[55] = 0xff
  ipv4Bytes(ip).forEach((byte, index) => { response[56 + index] = byte })
  return response
}

const IGD_DESCRIPTION = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
        <controlURL>/wrong-control</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>/igd/control?x=1&amp;y=2</controlURL>
      </service>
    </serviceList>
  </device>
</root>`

function soapOk(action: string, inner = ''): string {
  return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:${action}Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">${inner}</u:${action}Response></s:Body></s:Envelope>`
}

function soapFault(code: number, description: string): string {
  return `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>${code}</errorCode><errorDescription>${description}</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`
}

class FakeUpnpGateway {
  readonly inputs: HttpRequestInput[] = []
  readonly soapActions: string[] = []
  externalAddress = '203.0.113.20'
  addFaults: Array<{ code: number; description: string }> = []
  descriptionXml = IGD_DESCRIPTION
  controlUrl = 'http://192.168.1.1:1900/igd/control?x=1&y=2'

  readonly httpRequest: HttpRequestHandler = async (input) => {
    this.inputs.push(input)
    if (input.method === 'GET') return { statusCode: 200, body: this.descriptionXml }
    const soapAction = input.headers.SOAPAction ?? ''
    const action = /#(\w+)"?$/.exec(soapAction)?.[1] ?? ''
    this.soapActions.push(action)
    if (action === 'AddPortMapping') {
      const fault = this.addFaults.shift()
      if (fault) return { statusCode: 500, body: soapFault(fault.code, fault.description) }
      return { statusCode: 200, body: soapOk('AddPortMapping') }
    }
    if (action === 'GetExternalIPAddress') {
      return { statusCode: 200, body: soapOk('GetExternalIPAddress', `<NewExternalIPAddress>${this.externalAddress}</NewExternalIPAddress>`) }
    }
    if (action === 'DeletePortMapping') return { statusCode: 200, body: soapOk('DeletePortMapping') }
    return { statusCode: 500, body: soapFault(401, 'Invalid Action') }
  }

  handleSsdp(packet: Buffer, socket: FakeUdpSocket): void {
    if (!packet.toString('utf8').startsWith('M-SEARCH')) return
    socket.reply(Buffer.from([
      'HTTP/1.1 200 OK',
      'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1',
      'LOCATION: http://192.168.1.1:1900/rootDesc.xml',
      '',
      '',
    ].join('\r\n')), '192.168.1.1', 1900)
    socket.reply(Buffer.from('HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://192.168.1.99/other.xml\r\n\r\n'), '192.168.1.99', 1900)
  }
}

afterEach(() => {
  vi.useRealTimers()
})

describe('NAT protocol packet and XML parsers', () => {
  it('user NAT-PMP codec builds and parses RFC 6886 packets with exact offsets', () => {
    // Given RFC 6886 request and response fixtures
    // When requests are built and replies parsed or rejected by result code and length
    // Then exact byte offsets and decoded fields match the RFC
    expect([...buildNatPmpExternalAddressRequest()]).toEqual([0, 0])
    const req = buildNatPmpMappingRequest('TCP', 8080, 41000, 600)
    expect(req.length).toBe(12)
    expect([req[0], req[1]]).toEqual([0, 2])
    expect(req.readUInt16BE(2)).toBe(0)
    expect(req.readUInt16BE(4)).toBe(8080)
    expect(req.readUInt16BE(6)).toBe(41000)
    expect(req.readUInt32BE(8)).toBe(600)
    expect(parseNatPmpExternalAddressResponse(natPmpExternalReply('100.64.1.2'))).toBe('100.64.1.2')
    expect(parseNatPmpMappingResponse(natPmpMapReply(req, 42000, 500), 'TCP', 8080)).toEqual({
      internalPort: 8080, externalPort: 42000, lifetimeSeconds: 500,
    })
    expect(() => parseNatPmpExternalAddressResponse(natPmpExternalReply('203.0.113.1', 2))).toThrow(/result 2/)
    expect(() => parseNatPmpMappingResponse(Buffer.alloc(10), 'TCP', 8080)).toThrow(/shorter/)
  })

  it('user PCP MAP codec builds 60-byte packets with nonce, lifetime, ports, and protocol byte', () => {
    // Given a 12-byte PCP nonce and a 60-byte MAP request
    const nonce = Buffer.alloc(12, 0x5a)
    const request = buildPcpMapRequest({
      nonce,
      transportProtocol: 'UDP',
      internalPort: 9000,
      suggestedExternalPort: 39000,
      lifetimeSeconds: 450,
      clientAddress: '192.168.1.20',
    })
    expect(request.length).toBe(60)
    expect([request[0], request[1]]).toEqual([2, 1])
    expect(request.readUInt32BE(4)).toBe(450)
    expect(request.subarray(18, 20).toString('hex')).toBe('ffff')
    expect([...request.subarray(20, 24)]).toEqual([192, 168, 1, 20])
    expect(request.subarray(24, 36).equals(nonce)).toBe(true)
    expect(request[36]).toBe(17)
    expect(request.readUInt16BE(40)).toBe(9000)
    expect(request.readUInt16BE(42)).toBe(39000)

    // When a matching MAP reply and mismatched replies are parsed
    const parsed = parsePcpMapResponse(pcpMapReply(request, { externalPort: 45500 }), {
      nonce, transportProtocol: 'UDP', internalPort: 9000,
    })
    // Then the valid reply decodes and nonce/result mismatches throw
    expect(parsed).toEqual({ externalAddress: '203.0.113.50', externalPort: 45500, lifetimeSeconds: 450 })
    expect(() => parsePcpMapResponse(pcpMapReply(request, { nonceOverride: Buffer.alloc(12, 1) }), {
      nonce, transportProtocol: 'UDP', internalPort: 9000,
    })).toThrow(/nonce mismatch/)
    expect(() => parsePcpMapResponse(pcpMapReply(request, { resultCode: 8 }), {
      nonce, transportProtocol: 'UDP', internalPort: 9000,
    })).toThrow(/result code 8/)
  })

  it('operator SSDP and SOAP parser parses headers, faults, and WANIPConnection control URLs safely', () => {
    // Given SSDP headers, a SOAP fault, and a two-service IGD description XML
    // When headers, fault details, target kinds, and control URLs are parsed
    // Then only valid WANIPConnection metadata resolves
    expect(parseSsdpHeaders('HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1/d.xml\r\nST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n')).toEqual({
      location: 'http://192.168.1.1/d.xml',
      st: 'urn:schemas-upnp-org:service:WANIPConnection:1',
    })
    expect(parseSsdpHeaders('HTTP/1.1 404 Not Found\r\nLOCATION: http://192.168.1.1/d.xml')).toBeUndefined()
    expect(isInternetGatewayTarget('urn:schemas-upnp-org:service:WANIPConnection:1')).toBe(true)
    expect(isInternetGatewayTarget('upnp:rootdevice')).toBe(false)
    expect(parseSoapFault(soapFault(725, 'OnlyPermanentLeasesSupported'))).toEqual({ code: 725, description: 'OnlyPermanentLeasesSupported' })
    expect(parseIgdControlFromDescription(IGD_DESCRIPTION, 'http://192.168.1.1:1900/rootDesc.xml')).toEqual({
      serviceType: 'urn:schemas-upnp-org:service:WANIPConnection:1',
      controlUrl: 'http://192.168.1.1:1900/igd/control?x=1&y=2',
    })
  })
})

describe('NatMappingManager UPnP IGD (fake HTTP + fake SSDP only)', () => {
  it('operator UPnP manager maps, externally verifies before publishing, and revokes a lease', async () => {
    // Given a fake UPnP IGD answering SSDP and SOAP over fake UDP/HTTP
    const udp = new FakeUdpNetwork()
    const upnp = new FakeUpnpGateway()
    udp.onSend = (packet, socket) => upnp.handleSsdp(packet, socket)
    const manager = new NatMappingManager({
      protocols: ['upnp'],
      discoveryTimeoutMs: 15,
      description: 'Whale <A&B>',
      httpRequest: upnp.httpRequest,
      createUdpSocket: udp.createSocket,
    })
    try {
      // When a lease is mapped and its SOAP payload inspected
      const lease = await manager.mapPort({ internalPort: 8080, internalAddress: '192.168.1.20', lifetimeSeconds: 600 })
      expect(lease).toEqual({
        protocol: 'upnp',
        internalPort: 8080,
        externalPort: 8080,
        externalAddress: '203.0.113.20',
        expiresAt: expect.any(Number),
        provider: upnp.controlUrl,
      })
      const addBody = upnp.inputs.find((input) => input.headers.SOAPAction?.includes('AddPortMapping'))?.body ?? ''
      expect(addBody).toContain('<NewPortMappingDescription>Whale &lt;A&amp;B&gt;</NewPortMappingDescription>')
      expect(addBody).toContain('<NewInternalClient>192.168.1.20</NewInternalClient>')

      // Protocol ACK alone never yields a publishable WAN endpoint.
      expect(manager.publishableEndpoint(lease)).toBeNull()
      expect(await manager.verifyLease(lease, async () => false)).toBe(false)
      expect(manager.publishableEndpoint(lease)).toBeNull()
      expect(await manager.verifyLease(lease, async () => true)).toBe(true)
      expect(manager.publishableEndpoint(lease)).toEqual({ host: '203.0.113.20', port: 8080 })

      // When the lease is revoked
      await manager.revoke(lease)
      // Then DeletePortMapping omits NewInternalClient and local state and sockets are cleaned up
      expect(upnp.soapActions).toContain('DeletePortMapping')
      const deleteBody = upnp.inputs.find((input) => input.headers.SOAPAction?.includes('DeletePortMapping'))?.body ?? ''
      expect(deleteBody).toContain('<NewExternalPort>8080</NewExternalPort>')
      expect(deleteBody).not.toContain('NewInternalClient')
      expect(manager.activeLeases()).toEqual([])
      expect(manager.publishableEndpoint(lease)).toBeNull()
      expect(udp.closedCount).toBe(udp.sockets.length)
    } finally {
      manager.close()
    }
  })

  it('operator UPnP manager retries permanent lease duration on UPnP 718 and rejects SOAP faults without returning a lease', async () => {
    // Given a gateway that faults 718 on non-permanent leases then faults 725 on conflict
    const udp = new FakeUdpNetwork()
    const upnp = new FakeUpnpGateway()
    udp.onSend = (packet, socket) => upnp.handleSsdp(packet, socket)
    upnp.addFaults.push({ code: 718, description: 'OnlyPermanentLeasesSupported' })
    const manager = new NatMappingManager({
      protocols: ['upnp'],
      discoveryTimeoutMs: 10,
      httpRequest: upnp.httpRequest,
      createUdpSocket: udp.createSocket,
    })
    try {
      // When a mapping is retried with lifetime 0 and a later conflict occurs
      const lease = await manager.mapPort({ internalPort: 8081, internalAddress: '192.168.1.21' })
      const addBodies = upnp.inputs
        .filter((input) => input.headers.SOAPAction?.includes('AddPortMapping'))
        .map((input) => input.body ?? '')
      expect(addBodies).toHaveLength(2)
      expect(addBodies[0]).toContain('<NewLeaseDuration>600</NewLeaseDuration>')
      expect(addBodies[1]).toContain('<NewLeaseDuration>0</NewLeaseDuration>')
      await manager.revoke(lease)

      // Then the retry sends NewLeaseDuration 0 and conflict errors leave no active lease
      upnp.addFaults.push({ code: 725, description: 'Conflict' })
      await expect(manager.mapPort({ internalPort: 8082, internalAddress: '192.168.1.21' })).rejects.toMatchObject({
        code: 'UPNP_FAULT',
        upnpErrorCode: 725,
      })
      expect(manager.activeLeases()).toEqual([])
    } finally {
      manager.close()
    }
  })

  it('operator UPnP manager does not accept malformed external IP responses or unverified mapAndVerify results', async () => {
    // Given a fake gateway initially reporting 0.0.0.0 as external IP
    const udp = new FakeUdpNetwork()
    const upnp = new FakeUpnpGateway()
    upnp.externalAddress = '0.0.0.0'
    udp.onSend = (packet, socket) => upnp.handleSsdp(packet, socket)
    const manager = new NatMappingManager({
      protocols: ['upnp'],
      discoveryTimeoutMs: 10,
      httpRequest: upnp.httpRequest,
      createUdpSocket: udp.createSocket,
    })
    try {
      // When probe and mapAndVerify run against malformed or unreachable external endpoints
      expect(await manager.probe({ internalPort: 8083, internalAddress: '192.168.1.22' })).toBeNull()
      expect(manager.activeLeases()).toEqual([])

      // Then neither yields a publishable candidate or retained lease
      upnp.externalAddress = '203.0.113.21'
      await expect(manager.mapAndVerify({
        internalPort: 8084,
        internalAddress: '192.168.1.22',
      }, async () => false)).rejects.toMatchObject({ code: 'VERIFICATION_FAILED' })
      expect(manager.activeLeases()).toEqual([])
      expect(manager.publishableEndpoint({
        protocol: 'upnp', internalPort: 8084, externalPort: 8084, externalAddress: '203.0.113.21', expiresAt: Date.now() + 60_000, provider: upnp.controlUrl,
      })).toBeNull()
    } finally {
      manager.close()
    }
  })
})

describe('NatMappingManager NAT-PMP (fake UDP only)', () => {
  it('operator NAT-PMP manager maps external address and TCP port, renews, and revokes with lifetime 0', async () => {
    // Given a fake NAT-PMP gateway answering external-address and map requests on 192.168.1.1
    const udp = new FakeUdpNetwork()
    const externalRequests: Buffer[] = []
    const mapRequests: Buffer[] = []
    udp.onSend = (packet, socket, port, address) => {
      expect(port).toBe(NAT_PMP_PORT)
      expect(address).toBe('192.168.1.1')
      if (packet[1] === 0) {
        externalRequests.push(packet)
        socket.reply(natPmpExternalReply('203.0.113.77'), '192.168.1.1', NAT_PMP_PORT)
      } else {
        mapRequests.push(packet)
        const lifetime = packet.readUInt32BE(8) === 0 ? 0 : 300
        socket.reply(natPmpMapReply(packet, 45001, lifetime), '192.168.1.1', NAT_PMP_PORT)
      }
    }
    const manager = new NatMappingManager({
      protocols: ['nat-pmp'],
      gateways: ['192.168.1.1'],
      createUdpSocket: udp.createSocket,
    })
    try {
      // When a port is mapped and renewed
      const lease = await manager.mapPort({ internalPort: 9000, externalPort: 9000, lifetimeSeconds: 600 })
      expect(lease.externalAddress).toBe('203.0.113.77')
      expect(lease.externalPort).toBe(45001)
      expect(lease.protocol).toBe('nat-pmp')
      expect(externalRequests).toHaveLength(1)

      // Then renewal reuses the external port and expiry advances
      const renewed = await manager.renew(lease)
      expect(mapRequests.at(-1)?.readUInt16BE(6)).toBe(45001)
      expect(renewed.externalPort).toBe(45001)
      expect(renewed.expiresAt).toBeGreaterThan(lease.expiresAt - 1000)
      // When revoked, a lifetime-0 map request is sent and leases clear
      await manager.revoke(renewed)
      expect(mapRequests.at(-1)?.readUInt32BE(8)).toBe(0)
      expect(manager.activeLeases()).toEqual([])
    } finally {
      manager.close()
    }
  })

  it('operator NAT-PMP manager rejects NAT-PMP error codes and ignores spoofed-source packets until timeout', async () => {
    // Given a gateway returning NAT-PMP result code 1 and a spoofed-source responder
    const udp = new FakeUdpNetwork()
    udp.onSend = (packet, socket) => {
      if (packet[1] === 0) socket.reply(natPmpExternalReply('0.0.0.0', 1), '192.168.1.1', NAT_PMP_PORT)
    }
    const manager = new NatMappingManager({
      protocols: ['nat-pmp'],
      gateways: ['192.168.1.1'],
      requestTimeoutMs: 25,
      createUdpSocket: udp.createSocket,
    })
    try {
      // When mapping and probing run
      await expect(manager.mapPort({ internalPort: 9001 })).rejects.toMatchObject({ code: 'NAT_PMP_RESULT' })
      expect(await manager.probe({ internalPort: 9001 })).toBeNull()
    } finally {
      manager.close()
    }

    const spoofedUdp = new FakeUdpNetwork()
    spoofedUdp.onSend = (_packet, socket) => {
      socket.reply(natPmpExternalReply('203.0.113.88'), '192.168.1.254', NAT_PMP_PORT)
      socket.reply(natPmpExternalReply('203.0.113.88'), '192.168.1.1', 9999)
    }
    const spoofedManager = new NatMappingManager({
      protocols: ['nat-pmp'],
      gateways: ['192.168.1.1'],
      requestTimeoutMs: 20,
      createUdpSocket: spoofedUdp.createSocket,
    })
    try {
      // Then error codes surface as NAT_PMP_RESULT and spoofed sources time out without leases
      await expect(spoofedManager.mapPort({ internalPort: 9002 })).rejects.toMatchObject({ code: 'UDP_TIMEOUT' })
      expect(spoofedManager.activeLeases()).toEqual([])
      expect(spoofedUdp.closedCount).toBe(spoofedUdp.sockets.length)
    } finally {
      spoofedManager.close()
    }
  })

  it('operator NAT-PMP manager enforces deterministic UDP timeout with fake timers', async () => {
    // Given fake timers and a silent NAT-PMP gateway with requestTimeoutMs 100
    vi.useFakeTimers()
    const udp = new FakeUdpNetwork()
    const manager = new NatMappingManager({
      protocols: ['nat-pmp'],
      gateways: ['192.168.1.1'],
      requestTimeoutMs: 100,
      createUdpSocket: udp.createSocket,
    })
    // When fake time advances past the request timeout
    const assertion = expect(manager.mapPort({ internalPort: 9003 })).rejects.toBeInstanceOf(NatMappingError)
    await vi.advanceTimersByTimeAsync(0)
    await vi.advanceTimersByTimeAsync(101)
    // Then the mapping rejects with NatMappingError and closes its socket
    await assertion
    expect(udp.closedCount).toBe(1)
    manager.close()
  })

  it('operator NAT-PMP manager renews automatically before expiry and drops expired leases when renewal fails', async () => {
    // Given fake system time and a NAT-PMP gateway with auto-renewal before expiry
    vi.useFakeTimers()
    vi.setSystemTime(1_800_000_000_000)
    const udp = new FakeUdpNetwork()
    let failMapping = false
    udp.onSend = (packet, socket) => {
      if (packet[1] === 0) {
        socket.reply(natPmpExternalReply('203.0.113.99'), '192.168.1.1', NAT_PMP_PORT)
      } else if (failMapping) {
        socket.reply(natPmpMapReply(packet, 0, 0, 3), '192.168.1.1', NAT_PMP_PORT)
      } else {
        socket.reply(natPmpMapReply(packet, 47000, packet.readUInt32BE(8)), '192.168.1.1', NAT_PMP_PORT)
      }
    }
    const manager = new NatMappingManager({
      protocols: ['nat-pmp'],
      gateways: ['192.168.1.1'],
      defaultLifetimeSeconds: 60,
      renewBeforeMs: 20_000,
      maxRenewFailures: 1,
      createUdpSocket: udp.createSocket,
    })
    // When a 60s lease is mapped and externally verified
    const lease = await manager.mapPort({ internalPort: 9004 })
    expect(lease.expiresAt).toBe(1_800_000_060_000)
    await manager.verifyLease(lease, async () => true)
    // Then its publishable WAN endpoint matches the gateway mapping
    expect(manager.publishableEndpoint(lease)).toEqual({ host: '203.0.113.99', port: 47000 })

    // When time advances past the renewal threshold
    await vi.advanceTimersByTimeAsync(40_000)
    const renewed = manager.activeLeases()[0]
    // Then the lease is renewed in place and stays publishable
    expect(renewed?.expiresAt).toBe(1_800_000_100_000)
    expect(manager.publishableEndpoint(renewed as MappingLease)).toEqual({ host: '203.0.113.99', port: 47000 })

    // When renewal fails and the lease lifetime expires
    failMapping = true
    await vi.advanceTimersByTimeAsync(40_000)
    expect(manager.activeLeases()).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(20_001)
    // Then expired lease is removed and no longer publishable
    expect(manager.activeLeases()).toEqual([])
    expect(manager.publishableEndpoint(renewed as MappingLease)).toBeNull()
    manager.close()
  })
})

describe('NatMappingManager PCP MAP (fake UDP only)', () => {
  it('operator PCP manager maps with nonce and assigned external port, renews with same nonce, and invalidates candidate when port changes', async () => {
    // Given a fake PCP gateway whose assigned external port can change between renewals
    const udp = new FakeUdpNetwork()
    const mapRequests: Buffer[] = []
    let nextExternalPort = 52000
    udp.onSend = (packet, socket, port, address) => {
      expect(port).toBe(PCP_PORT)
      expect(address).toBe('192.168.1.1')
      mapRequests.push(packet)
      socket.reply(pcpMapReply(packet, {
        externalPort: nextExternalPort,
        externalAddress: '203.0.113.60',
      }), '192.168.1.1', PCP_PORT)
    }
    const manager = new NatMappingManager({
      protocols: ['pcp'],
      gateways: ['192.168.1.1'],
      createUdpSocket: udp.createSocket,
    })
    try {
      // When a lease is mapped with a suggested port that the gateway reassigns
      const lease = await manager.mapPort({
        internalPort: 8088,
        externalPort: 8088,
        lifetimeSeconds: 500,
        internalAddress: '192.168.1.33',
      })
      const firstNonce = mapRequests[0]?.subarray(24, 36)
      expect(firstNonce?.length).toBe(12)
      expect(mapRequests[0]?.readUInt16BE(42)).toBe(8088)
      expect(lease.externalPort).toBe(52000)
      expect(manager.publishableEndpoint(lease)).toBeNull()
      expect(await manager.verifyLease(lease, async () => true)).toBe(true)
      expect(manager.publishableEndpoint(lease)).toEqual({ host: '203.0.113.60', port: 52000 })

      // Then verification publishes the assigned port and same-port renewal keeps its nonce
      const samePortRenewed = await manager.renew(lease)
      expect(mapRequests[1]?.subarray(24, 36).equals(firstNonce as Buffer)).toBe(true)
      expect(mapRequests[1]?.readUInt16BE(42)).toBe(52000)
      expect(manager.publishableEndpoint(samePortRenewed)).toEqual({ host: '203.0.113.60', port: 52000 })

      // When a renewal returns a different external port
      nextExternalPort = 52001
      const changed = await manager.renew(samePortRenewed)
      expect(changed.externalPort).toBe(52001)
      expect(manager.publishableEndpoint(changed)).toBeNull()
      expect(manager.publishableEndpoint(samePortRenewed)).toBeNull()

      // Then stale and changed candidates are unpublished and revocation sends lifetime 0
      await manager.revoke(changed)
      expect(mapRequests.at(-1)?.readUInt32BE(4)).toBe(0)
      expect(manager.activeLeases()).toEqual([])
    } finally {
      manager.close()
    }
  })

  it('operator PCP manager rejects PCP nonce mismatch and PCP result errors without emitting leases', async () => {
    // Given a PCP gateway returning a corrupt nonce then result code 11
    const udp = new FakeUdpNetwork()
    let corruptNonce = true
    udp.onSend = (packet, socket) => {
      socket.reply(pcpMapReply(packet, {
        resultCode: corruptNonce ? 0 : 11,
        nonceOverride: corruptNonce ? Buffer.alloc(12, 0xee) : undefined,
      }), '192.168.1.1', PCP_PORT)
    }
    const manager = new NatMappingManager({
      protocols: ['pcp'],
      gateways: ['192.168.1.1'],
      internalAddress: '192.168.1.40',
      createUdpSocket: udp.createSocket,
    })
    try {
      // When mapPort and probe run
      await expect(manager.mapPort({ internalPort: 8090 })).rejects.toMatchObject({ code: 'PCP_NONCE' })
      corruptNonce = false
      // Then neither returns nor retains a lease
      expect(await manager.probe({ internalPort: 8090 })).toBeNull()
      expect(manager.activeLeases()).toEqual([])
    } finally {
      manager.close()
    }
  })

  it('operator NAT manager falls back from failed UPnP to NAT-PMP with a bounded provider set', async () => {
    // Given UPnP returning SOAP fault 402 while NAT-PMP on 192.168.1.1 answers successfully
    const udp = new FakeUdpNetwork()
    const upnp = new FakeUpnpGateway()
    upnp.addFaults.push({ code: 402, description: 'Out of Memory' })
    udp.onSend = (packet, socket, port, address) => {
      if (packet.toString('utf8').startsWith('M-SEARCH')) {
        upnp.handleSsdp(packet, socket)
      } else if (address === '192.168.1.1' && port === NAT_PMP_PORT) {
        if (packet[1] === 0) socket.reply(natPmpExternalReply('203.0.113.70'), '192.168.1.1', NAT_PMP_PORT)
        else socket.reply(natPmpMapReply(packet, 5151, 120), '192.168.1.1', NAT_PMP_PORT)
      }
    }
    const manager = new NatMappingManager({
      protocols: ['upnp', 'nat-pmp', 'pcp'],
      gateways: ['192.168.1.1'],
      maxAttempts: 2,
      discoveryTimeoutMs: 10,
      httpRequest: upnp.httpRequest,
      createUdpSocket: udp.createSocket,
    })
    try {
      // When mapPort attempts providers with maxAttempts 2
      const lease = await manager.mapPort({ internalPort: 5151, internalAddress: '192.168.1.50' })
      // Then NAT-PMP lease is produced and remains unverified/unpublishable until external check
      expect(lease.protocol).toBe('nat-pmp')
      expect(lease.externalPort).toBe(5151)
      // Round-robin attempt order puts PCP before a second gateway/UPnP target.
      expect(manager.publishableEndpoint(lease)).toBeNull()
    } finally {
      manager.close()
    }
  })
})