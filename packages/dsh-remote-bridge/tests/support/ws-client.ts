import http from 'node:http'
import type { Duplex } from 'node:stream'
import net from 'node:net'
import tls from 'node:tls'
import { requestFrame } from './harness.ts'

export interface Reply {
  readonly ok?: boolean
  readonly r?: Record<string, unknown>
  readonly e?: { code?: string }
}

export class WsPeer {
  readonly socket: Duplex
  readonly status: number
  #buffer: Buffer = Buffer.alloc(0)
  #headerDone = false
  #closed = false
  readonly #messages: Reply[] = []
  readonly #messageWaiters: Array<(value: Reply) => void> = []
  readonly #closeWaiters: Array<() => void> = []

  private constructor(socket: Duplex, status: number, initial: Buffer) {
    this.socket = socket
    this.status = status
    this.#buffer = initial
    socket.on('data', (chunk: Buffer) => this.#feed(chunk))
    socket.once('close', () => {
      this.#closed = true
      for (const resolve of this.#closeWaiters.splice(0)) resolve()
    })
    this.#parseFrames()
  }

  static async open(port: number, path: string, headers: Readonly<Record<string, string>> = {}, tlsCert?: string): Promise<WsPeer> {
    const socket: Duplex = tlsCert === undefined
      ? net.createConnection({ host: '127.0.0.1', port })
      : tls.connect({ host: '127.0.0.1', port, ca: tlsCert, servername: 'localhost' })
    await new Promise<void>((resolve, reject) => {
      const event = tlsCert === undefined ? 'connect' : 'secureConnect'
      socket.once(event, () => resolve())
      socket.once('error', reject)
    })
    return await new Promise<WsPeer>((resolve, reject) => {
      let buffer = Buffer.alloc(0)
      const onData = (chunk: Buffer): void => {
        buffer = Buffer.concat([buffer, chunk])
        const boundary = buffer.indexOf(Buffer.from('\r\n\r\n'))
        if (boundary === -1) return
        socket.off('data', onData)
        const head = buffer.subarray(0, boundary).toString('utf8')
        const firstLine = head.split('\r\n')[0] ?? ''
        const status = Number(firstLine.split(' ')[1])
        resolve(new WsPeer(socket, status, buffer.subarray(boundary + 4)))
      }
      socket.on('data', onData)
      socket.once('error', reject)
      const lines = [
        `GET ${path} HTTP/1.1`,
        `host: 127.0.0.1:${String(port)}`,
        'upgrade: websocket',
        'connection: Upgrade',
        `sec-websocket-key: ${Buffer.from('0123456789abcdef').toString('base64')}`,
        'sec-websocket-version: 13',
      ]
      for (const [key, value] of Object.entries(headers)) lines.push(`${key}: ${value}`)
      socket.write(lines.join('\r\n') + '\r\n\r\n')
    })
  }

  sendRequest(id: number, method: string, payload: Record<string, unknown> = {}): void {
    this.socket.write(maskTextFrame(requestFrame(id, method, payload)))
  }

  nextMessage(): Promise<Reply> {
    const queued = this.#messages.shift()
    if (queued !== undefined) return Promise.resolve(queued)
    return new Promise<Reply>(resolve => { this.#messageWaiters.push(resolve) })
  }

  closed(): Promise<void> {
    if (this.#closed) return Promise.resolve()
    return new Promise<void>(resolve => { this.#closeWaiters.push(resolve) })
  }

  destroy(): void {
    this.socket.destroy()
  }

  #feed(chunk: Buffer): void {
    this.#buffer = Buffer.concat([this.#buffer, chunk])
    this.#parseFrames()
  }

  #parseFrames(): void {
    if (!this.#headerDone) this.#headerDone = true
    for (;;) {
      if (this.#buffer.length < 2) return
      const b0 = this.#buffer[0] ?? 0
      const b1 = this.#buffer[1] ?? 0
      let length = b1 & 0x7f
      let offset = 2
      if (length === 126) {
        if (this.#buffer.length < 4) return
        length = this.#buffer.readUInt16BE(2)
        offset = 4
      } else if (length === 127) {
        if (this.#buffer.length < 10) return
        length = Number(this.#buffer.readBigUInt64BE(2))
        offset = 10
      }
      if (this.#buffer.length < offset + length) return
      const payload = this.#buffer.subarray(offset, offset + length)
      this.#buffer = this.#buffer.subarray(offset + length)
      if ((b0 & 0x0f) === 0x1) {
        const parsed = JSON.parse(payload.toString('utf8')) as Reply
        const waiter = this.#messageWaiters.shift()
        if (waiter !== undefined) waiter(parsed)
        else this.#messages.push(parsed)
      }
    }
  }
}

export function maskTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  const mask = Buffer.from([0x11, 0x22, 0x33, 0x44])
  let head: Buffer
  if (payload.length < 126) {
    head = Buffer.from([0x81, 0x80 | payload.length])
  } else {
    head = Buffer.alloc(4)
    head[0] = 0x81
    head[1] = 0x80 | 126
    head.writeUInt16BE(payload.length, 2)
  }
  const masked = Buffer.alloc(payload.length)
  for (let index = 0; index < payload.length; index += 1) masked[index] = (payload[index] ?? 0) ^ (mask[index % 4] ?? 0)
  return Buffer.concat([head, mask, masked])
}

export function plainGet(port: number, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path }, res => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', reject)
  })
}

