
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'
import type { BridgeTransport, ConnectionAuth } from '../core/connection.ts'
import { MAX_FRAME_BYTES, outboundPayloadOf } from '../core/envelope.ts'
import { SECURE_MAX_RECORD_FRAME_BYTES, SECURE_SESSION_VERSION, WSEC_MAGIC, WSEC_MSG_ENCRYPTED_RECORD } from '../core/secure-session.ts'
import type { BridgeHub } from '../core/hub.ts'
import type { DeviceRoster } from '../core/devices.ts'
import {
  CLOSE_PROTOCOL_ERROR,
  CLOSE_TOO_LARGE,
  CLOSE_UNSUPPORTED_DATA,
  OPCODE_BINARY,
  OPCODE_CLOSE,
  OPCODE_CONTINUATION,
  OPCODE_PING,
  OPCODE_PONG,
  OPCODE_TEXT,
  encodeBinaryFrame,
  encodeCloseFrame,
  encodeServerFrame,
  encodeTextFrame,
  parseClientFrame,
  webSocketAccept,
} from '../core/ws-frames.ts'
import { BoundedSerialSendQueue, CLOSE_TRY_AGAIN_LATER, OutboundBackpressureError, type BackpressureAction } from './send-queue.ts'

export type { BackpressureAction } from './send-queue.ts'
export { OutboundBackpressureError, CLOSE_TRY_AGAIN_LATER } from './send-queue.ts'

export interface WebSocketCarrierOptions {
  readonly softFrames?: number
  readonly softBytes?: number
  readonly hardFrames?: number
  readonly hardBytes?: number
  readonly slowTimeoutMs?: number
  readonly now?: () => number
  readonly onBackpressure?: (action: BackpressureAction) => void
}

function isPriorityOutboundText(text: string): boolean {
  return text.length <= 256 && /^\{\s*"t"\s*:\s*"pong"\s*[,}]/.test(text)
}

function isWsecHandshakeBinary(data: Uint8Array): boolean {
  if (data.byteLength < 6) return false
  for (let index = 0; index < 4; index += 1) {
    if (data[index] !== WSEC_MAGIC[index]) return false
  }
  return data[4] === SECURE_SESSION_VERSION && data[5] !== WSEC_MSG_ENCRYPTED_RECORD
}

const CLOSE_NORMAL = 1000
const WS_MAX_MESSAGE_BYTES = Math.max(MAX_FRAME_BYTES, SECURE_MAX_RECORD_FRAME_BYTES)

export const PENDING_MESSAGE_LIMIT = 32

export function isWebSocketUpgrade(req: IncomingMessage): boolean {
  const upgrade = req.headers.upgrade
  return typeof upgrade === 'string' && upgrade.toLowerCase() === 'websocket'
}

export function readSecWebSocketKey(req: IncomingMessage): string | undefined {
  const key = req.headers['sec-websocket-key']
  if (typeof key !== 'string') return undefined
  const trimmed = key.trim()
  return trimmed === '' ? undefined : trimmed
}

export function bearerTokenOf(req: IncomingMessage): string | undefined {
  const header = req.headers.authorization
  if (typeof header !== 'string') return undefined
  const match = /^Bearer\s+(.+)$/i.exec(header.trim())
  const value = match?.[1]?.trim()
  return value === undefined || value === '' ? undefined : value
}

export function queryTokenOf(requestUrl: string | undefined): string | undefined {
  if (requestUrl === undefined || requestUrl === '') return undefined
  let value: string | null
  try {
    value = new URL(requestUrl, 'http://127.0.0.1').searchParams.get('token')
  } catch {
    return undefined
  }
  return value === null || value === '' ? undefined : value
}

export function presentedTokenOf(req: IncomingMessage): string | undefined {
  return bearerTokenOf(req) ?? queryTokenOf(req.url)
}

// Flush a refusal before closing; destroying in the same tick can surface an uncaught socket error.
export function refuseUpgrade(socket: Duplex, status: number, reason: string): void {
  socket.on('error', () => {})
  socket.end(`HTTP/1.1 ${status} ${reason}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`)
}


interface DelayableSocket extends Duplex {
  setNoDelay?: (noDelay: boolean) => void
}

// Disable Nagle because each frame is already a complete application message.








function stopNagleDelay(socket: Duplex): void {
  const delayable: DelayableSocket = socket
  if (typeof delayable.setNoDelay === 'function') delayable.setNoDelay(true)
}




export interface UpgradeHandoff {

  readonly socket: Duplex

  readonly secWebSocketKey: string

  readonly head: Buffer
  readonly hub: BridgeHub

  readonly auth?: ConnectionAuth
}













export function createBridgeUpgradeHandler(
  hub: BridgeHub,
  roster: DeviceRoster,
  log: (message: string) => void,
): (req: IncomingMessage, socket: Duplex, head: Buffer) => Promise<void> {
  return async (req, socket, head) => {
    if (!isWebSocketUpgrade(req)) {
      refuseUpgrade(socket, 400, 'Bad Request')
      return
    }
    const key = readSecWebSocketKey(req)
    if (key === undefined) {
      refuseUpgrade(socket, 400, 'Bad Request')
      return
    }
    try {
      await roster.load()
    } catch (error) {
      log(`could not read the device roster: ${String(error)}`)
      refuseUpgrade(socket, 503, 'Service Unavailable')
      return
    }
    const token = presentedTokenOf(req)
    const device = token === undefined ? undefined : roster.authenticate(token)
    const auth: ConnectionAuth | undefined = device === undefined
      ? undefined
      : {
        deviceId: device.deviceId,
        ...(device.pubKey === '' ? {} : { devicePubKey: device.pubKey }),
        ...(device.securePinned === true ? { securePinned: true } : {}),
      }
    serveUpgrade({
      socket,
      secWebSocketKey: key,
      head,
      hub,
      ...(auth === undefined ? {} : { auth }),
    })
  }
}

export function serveUpgrade(handoff: UpgradeHandoff): WebSocketCarrier {
  const { socket, secWebSocketKey, head, hub, auth } = handoff
  stopNagleDelay(socket)
  const carrier = new WebSocketCarrier(socket)
  carrier.handshake(secWebSocketKey)
  const connection = hub.attach(carrier, auth)
  carrier.onMessage(text => { void connection.handleText(text) })
  carrier.onBinary(data => { connection.handleBinary(data) })
  carrier.onClose(() => { hub.detach(connection) })
  if (head.length > 0) carrier.feed(head)
  return carrier
}










export class WebSocketCarrier implements BridgeTransport {
  readonly #socket: Duplex
  #chunks: Buffer[] = []
  #queuedBytes = 0
  #fragments: Buffer[] = []
  #fragmentOpcode = 0
  #fragmentBytes = 0
  #opened = false
  #closed = false
  #onMessage: ((text: string) => void) | undefined
  #onBinary: ((data: Uint8Array) => void) | undefined
  #onClose: (() => void) | undefined

  #deflate = false

  readonly #pending: string[] = []

  readonly #sendQueue: BoundedSerialSendQueue
  #droppedUncommitted = 0

  constructor(socket: Duplex, options: WebSocketCarrierOptions = {}) {
    this.#socket = socket
    this.#sendQueue = new BoundedSerialSendQueue({
      socket,
      closeTransport: (code, reason) => { this.close(code, reason) },
      ...(options.softFrames !== undefined ? { softFrames: options.softFrames } : {}),
      ...(options.softBytes !== undefined ? { softBytes: options.softBytes } : {}),
      ...(options.hardFrames !== undefined ? { hardFrames: options.hardFrames } : {}),
      ...(options.hardBytes !== undefined ? { hardBytes: options.hardBytes } : {}),
      ...(options.slowTimeoutMs !== undefined ? { slowTimeoutMs: options.slowTimeoutMs } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      onDroppedUncommitted: (count) => { this.#droppedUncommitted += count },
      ...(options.onBackpressure !== undefined ? { onBackpressure: options.onBackpressure } : {}),
    })
    // Subscribe before the handshake so post-upgrade frames cannot remain unread in the socket buffer.




    socket.on('data', (chunk: Buffer) => { this.feed(chunk) })
    socket.on('error', () => { this.#shut() })
    socket.on('close', () => { this.#shut() })
    socket.on('end', () => { this.#shut() })
  }


  handshake(secWebSocketKey: string): void {
    if (this.#opened || this.#closed) return
    this.#opened = true
    this.#socket.write([
      'HTTP/1.1 101 Switching Protocols',
      'upgrade: websocket',
      'connection: Upgrade',
      `sec-websocket-accept: ${webSocketAccept(secWebSocketKey)}`,
      '',
      '',
    ].join('\r\n'))
  }


  onMessage(handler: (text: string) => void): void {
    this.#onMessage = handler
    for (const text of this.#pending.splice(0)) handler(text)
  }


  onBinary(handler: (data: Uint8Array) => void): void {
    this.#onBinary = handler
  }


  onClose(handler: () => void): void {
    this.#onClose = handler
  }


  #peekByte(index: number): number {
    let remaining = index
    for (const part of this.#chunks) {
      if (remaining < part.length) return part[remaining]!
      remaining -= part.length
    }
    return 0
  }

  #expectedFrameBytes(): number {
    if (this.#queuedBytes < 2) return Number.POSITIVE_INFINITY
    const first = this.#peekByte(0)
    const second = this.#peekByte(1)
    const opcode = first & 0x0f
    // Trigger immediate fault parsing on RFC 6455 header violations before buffering the body.
    if ((first & 0x70) !== 0 || (second & 0x80) === 0) return 2
    if ((opcode & 0x08) !== 0 && ((first & 0x80) === 0 || (second & 0x7f) > 125)) return 2
    const len7 = second & 0x7f
    if (len7 < 126) return 6 + len7
    if (len7 === 126) {
      if (this.#queuedBytes < 4) return Number.POSITIVE_INFINITY
      const len16 = (this.#peekByte(2) << 8) | this.#peekByte(3)
      if (len16 > WS_MAX_MESSAGE_BYTES) return 4
      return 8 + len16
    }
    if (this.#queuedBytes < 10) return Number.POSITIVE_INFINITY
    const hi = ((this.#peekByte(2) * 0x1000000) + ((this.#peekByte(3) << 16) | (this.#peekByte(4) << 8) | this.#peekByte(5)))
    const lo = ((this.#peekByte(6) * 0x1000000) + ((this.#peekByte(7) << 16) | (this.#peekByte(8) << 8) | this.#peekByte(9)))
    const len64 = hi * 0x100000000 + lo
    if (len64 > WS_MAX_MESSAGE_BYTES) return 10
    return 14 + len64
  }

  feed(chunk: Buffer): void {
    if (this.#closed || chunk.length === 0) return
    this.#chunks.push(chunk)
    this.#queuedBytes += chunk.length
    for (;;) {
      const needed = this.#expectedFrameBytes()
      if (this.#queuedBytes < needed) return
      const merged = this.#chunks.length === 1 ? this.#chunks[0]! : Buffer.concat(this.#chunks, this.#queuedBytes)
      const outcome = parseClientFrame(merged, WS_MAX_MESSAGE_BYTES)
      if (outcome.status === 'incomplete') {
        this.#chunks = [merged]
        return
      }
      if (outcome.status === 'fault') {
        this.#chunks = []
        this.#queuedBytes = 0
        this.close(outcome.closeCode, outcome.reason)
        return
      }
      const restLen = merged.length - outcome.frame.consumed
      if (restLen === 0) {
        this.#chunks = []
        this.#queuedBytes = 0
      } else {
        const tail = merged.subarray(outcome.frame.consumed)
        // Release oversized backing buffers once only a small trailing tail remains.
        this.#chunks = [merged.byteLength > 65_536 && restLen * 4 < merged.byteLength ? Buffer.from(tail) : tail]
        this.#queuedBytes = restLen
      }
      if (!this.#accept(outcome.frame.fin, outcome.frame.opcode, outcome.frame.payload)) return
    }
  }







  frameDeflate(declared: boolean): void {
    this.#deflate = declared
  }


  send(text: string): void {
    if (this.#closed) return
    const payload = outboundPayloadOf(text, this.#deflate)
    const frame = payload.binary ? encodeBinaryFrame(payload.deflated) : encodeTextFrame(payload.text)
    try {
      this.#sendQueue.enqueue(frame, isPriorityOutboundText(text))
    } catch (error) {
      if (!(error instanceof OutboundBackpressureError)) throw error
      this.close(CLOSE_TRY_AGAIN_LATER, 'outbound send queue overloaded')
    }
  }


  sendBinary(data: Uint8Array): void {
    if (this.#closed) return
    const raw = Buffer.isBuffer(data) ? data : Buffer.from(data)
    const priority = isWsecHandshakeBinary(raw)
    try {
      this.#sendQueue.enqueue(encodeBinaryFrame(raw), priority)
    } catch (error) {
      if (!(error instanceof OutboundBackpressureError)) throw error
      this.close(CLOSE_TRY_AGAIN_LATER, 'secure send queue overloaded')
    }
  }

  get outboundQueueFrames(): number {
    return this.#sendQueue.queuedFrames
  }

  get outboundQueueBytes(): number {
    return this.#sendQueue.queuedBytes
  }

  get droppedUncommitted(): number {
    return this.#droppedUncommitted
  }

  close(code: number, reason: string): void {
    if (this.#closed) return
    this.#closed = true
    this.#sendQueue.dispose()
    try { this.#socket.write(encodeCloseFrame(code, reason)) } catch { /* socket already broken */ }
    try { this.#socket.end() } catch { /* socket already ended */ }
    this.#notifyClose()
  }


  get closed(): boolean {
    return this.#closed
  }

  #accept(fin: boolean, opcode: number, payload: Buffer): boolean {
    switch (opcode) {
      case OPCODE_TEXT:
      case OPCODE_BINARY: {
        if (this.#fragmentOpcode !== 0) {
          this.close(CLOSE_PROTOCOL_ERROR, 'a new message started before the previous one finished')
          return false
        }
        if (fin) return this.#deliver(opcode, payload)
        this.#fragmentOpcode = opcode
        this.#fragments = [payload]
        this.#fragmentBytes = payload.length
        return true
      }
      case OPCODE_CONTINUATION: {
        if (this.#fragmentOpcode === 0) {
          this.close(CLOSE_PROTOCOL_ERROR, 'continuation frame without a started message')
          return false
        }
        this.#fragmentBytes += payload.length
        if (this.#fragmentBytes > WS_MAX_MESSAGE_BYTES) {
          this.close(CLOSE_TOO_LARGE, `a message may not exceed ${WS_MAX_MESSAGE_BYTES} bytes`)
          return false
        }
        this.#fragments.push(payload)
        if (!fin) return true
        const message = Buffer.concat(this.#fragments, this.#fragmentBytes)
        const opcodeOfMessage = this.#fragmentOpcode
        this.#fragments = []
        this.#fragmentBytes = 0
        this.#fragmentOpcode = 0
        return this.#deliver(opcodeOfMessage, message)
      }
      case OPCODE_PING:
        this.#socket.write(encodeServerFrame(OPCODE_PONG, payload))
        return true
      case OPCODE_PONG:
        return true
      case OPCODE_CLOSE:
        this.close(CLOSE_NORMAL, '')
        return false
      default:
        this.close(CLOSE_PROTOCOL_ERROR, `unsupported opcode ${opcode}`)
        return false
    }
  }

  #deliver(opcode: number, payload: Buffer): boolean {
    if (opcode === OPCODE_BINARY) {
      if (this.#onBinary === undefined) {
        this.close(CLOSE_UNSUPPORTED_DATA, 'this endpoint carries text frames only')
        return false
      }
      this.#onBinary(payload)
      return true
    }
    if (opcode !== OPCODE_TEXT) {
      this.close(CLOSE_UNSUPPORTED_DATA, 'this endpoint carries text frames only')
      return false
    }
    const text = payload.toString('utf8')
    if (this.#onMessage === undefined) {
      // Bound pre-handler buffering so an unwired carrier closes instead of growing without limit.





      if (this.#pending.length >= PENDING_MESSAGE_LIMIT) {
        this.close(CLOSE_TOO_LARGE, 'this connection has no message handler')
        return false
      }
      this.#pending.push(text)
      return true
    }
    this.#onMessage(text)
    return true
  }


  #shut(): void {
    if (this.#closed) return
    this.#closed = true
    this.#sendQueue.dispose()
    this.#notifyClose()
  }

  #notifyClose(): void {
    const handler = this.#onClose
    this.#onClose = undefined
    handler?.()
  }
}
