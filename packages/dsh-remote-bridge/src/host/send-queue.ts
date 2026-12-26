export const SEND_QUEUE_SOFT_FRAMES = 128
export const SEND_QUEUE_SOFT_BYTES = 2 * 1024 * 1024
export const SEND_QUEUE_HARD_FRAMES = 256
export const SEND_QUEUE_HARD_BYTES = 4 * 1024 * 1024
export const SEND_QUEUE_SLOW_TIMEOUT_MS = 15_000
export const SEND_QUEUE_SINGLE_FRAME_MAX_BYTES = 10 * 1024 * 1024
export const CLOSE_TRY_AGAIN_LATER = 1013

export type BackpressureAction = 'soft_warn' | 'reject_not_sent' | 'close_slow_consumer'

export class OutboundBackpressureError extends Error {
  readonly code = 'OUTBOUND_BACKPRESSURE_NOT_SENT'

  constructor(message = 'outbound send queue is at its hard watermark') {
    super(message)
    this.name = 'OutboundBackpressureError'
  }
}

export interface SendQueueSocket {
  write(chunk: Uint8Array, callback?: (error?: Error | null) => void): boolean
  on(event: 'drain', listener: () => void): unknown
  off?(event: 'drain', listener: () => void): unknown
  removeListener?(event: 'drain', listener: () => void): unknown
}

export interface BoundedSerialSendQueueOptions {
  readonly socket: SendQueueSocket
  readonly closeTransport: (code: number, reason: string) => void
  readonly onBackpressure?: (action: BackpressureAction) => void
  readonly onDroppedUncommitted?: (count: number) => void
  readonly softFrames?: number
  readonly softBytes?: number
  readonly hardFrames?: number
  readonly hardBytes?: number
  readonly slowTimeoutMs?: number
  readonly now?: () => number
}

interface QueuedItem {
  readonly data: Uint8Array
  readonly bytes: number
}

export class BoundedSerialSendQueue {
  readonly #options: BoundedSerialSendQueueOptions
  readonly #softFrames: number
  readonly #softBytes: number
  readonly #hardFrames: number
  readonly #hardBytes: number
  readonly #slowTimeoutMs: number
  readonly #now: () => number
  readonly #p0: QueuedItem[] = []
  readonly #fifo: QueuedItem[] = []
  #queuedFrames = 0
  #queuedBytes = 0
  #inFlightFrames = 0
  #inFlightBytes = 0
  #needDrain = false
  #pumping = false
  #closed = false
  #softWarned = false
  #aboveSoftSince: number | undefined
  #lastProgressAt: number
  #timer: ReturnType<typeof setTimeout> | undefined

  constructor(options: BoundedSerialSendQueueOptions) {
    this.#options = options
    this.#softFrames = options.softFrames ?? SEND_QUEUE_SOFT_FRAMES
    this.#softBytes = options.softBytes ?? SEND_QUEUE_SOFT_BYTES
    this.#hardFrames = options.hardFrames ?? SEND_QUEUE_HARD_FRAMES
    this.#hardBytes = options.hardBytes ?? SEND_QUEUE_HARD_BYTES
    this.#slowTimeoutMs = options.slowTimeoutMs ?? SEND_QUEUE_SLOW_TIMEOUT_MS
    this.#now = options.now ?? (() => Date.now())
    this.#lastProgressAt = this.#now()
    this.#options.socket.on('drain', this.#handleDrain)
  }

  get closed(): boolean {
    return this.#closed
  }

  get queuedFrames(): number {
    return this.#queuedFrames
  }

  get queuedBytes(): number {
    return this.#queuedBytes
  }

  get inFlightFrames(): number {
    return this.#inFlightFrames
  }

  get bufferedBytes(): number {
    return this.#queuedBytes + this.#inFlightBytes
  }

  get aboveSoftWatermark(): boolean {
    return this.#queuedFrames >= this.#softFrames || this.#queuedBytes >= this.#softBytes
  }

  enqueue(data: Uint8Array, priority = false): void {
    if (this.#closed) return
    const bytes = data.byteLength
    if (!priority && this.#wouldExceedHard(bytes)) {
      this.#options.onBackpressure?.('reject_not_sent')
      throw new OutboundBackpressureError()
    }
    const item: QueuedItem = { data, bytes }
    if (priority) this.#p0.push(item)
    else this.#fifo.push(item)
    this.#queuedFrames += 1
    this.#queuedBytes += bytes
    this.#pump()
    this.#schedulePressureCheck()
  }

  #wouldExceedHard(bytes: number): boolean {
    const outstandingFrames = this.#queuedFrames + this.#inFlightFrames
    const bufferedBytes = this.bufferedBytes
    if (outstandingFrames >= this.#hardFrames) return true
    if (bufferedBytes >= this.#hardBytes) return true
    if (bufferedBytes + bytes <= this.#hardBytes) return false
    const pipeEmpty = outstandingFrames === 0
    return !(pipeEmpty && bytes <= SEND_QUEUE_SINGLE_FRAME_MAX_BYTES)
  }

  #handleDrain = (): void => {
    if (this.#closed) return
    this.#needDrain = false
    this.#recordProgress()
    this.#pump()
    this.#schedulePressureCheck()
  }

  #recordProgress(): void {
    this.#lastProgressAt = this.#now()
  }

  #pump(): void {
    if (this.#pumping || this.#closed || this.#needDrain) return
    this.#pumping = true
    try {
      while (!this.#closed && !this.#needDrain) {
        const item = this.#p0.length > 0 ? this.#p0.shift() : this.#fifo.shift()
        if (item === undefined) break
        this.#queuedFrames -= 1
        this.#queuedBytes -= item.bytes
        this.#inFlightFrames += 1
        this.#inFlightBytes += item.bytes
        let settled = false
        const onWritten = (_error?: Error | null): void => {
          if (settled) return
          settled = true
          if (this.#closed) return
          this.#inFlightFrames -= 1
          this.#inFlightBytes -= item.bytes
          this.#recordProgress()
          this.#schedulePressureCheck()
        }
        let keepGoing = false
        try {
          keepGoing = this.#options.socket.write(item.data, onWritten)
        } catch {
          onWritten(new Error('socket write failed'))
          this.#closeFromQueue(CLOSE_TRY_AGAIN_LATER, 'outbound socket write failed')
          break
        }
        if (!keepGoing) this.#needDrain = true
      }
    } finally {
      this.#pumping = false
    }
  }

  #schedulePressureCheck(): void {
    if (this.#closed) return
    if (!this.aboveSoftWatermark) {
      this.#clearPressureTimer()
      this.#softWarned = false
      this.#aboveSoftSince = undefined
      return
    }
    const now = this.#now()
    if (!this.#softWarned) {
      this.#softWarned = true
      this.#options.onBackpressure?.('soft_warn')
    }
    if (this.#aboveSoftSince === undefined) this.#aboveSoftSince = now
    if (this.#timer !== undefined) return
    const timer = setTimeout(() => {
      this.#timer = undefined
      this.checkSlowConsumer()
    }, this.#slowTimeoutMs)
    timer.unref?.()
    this.#timer = timer
  }

  #clearPressureTimer(): void {
    if (this.#timer !== undefined) {
      clearTimeout(this.#timer)
      this.#timer = undefined
    }
  }

  checkSlowConsumer(): void {
    if (this.#closed) return
    if (!this.aboveSoftWatermark) {
      this.#schedulePressureCheck()
      return
    }
    const now = this.#now()
    const since = this.#aboveSoftSince ?? now
    const stalledMs = Math.min(now - since, now - this.#lastProgressAt)
    if (stalledMs >= this.#slowTimeoutMs) {
      this.#options.onBackpressure?.('close_slow_consumer')
      this.#closeFromQueue(CLOSE_TRY_AGAIN_LATER, 'slow consumer: no send progress past soft watermark')
      return
    }
    if (this.#timer === undefined) {
      const timer = setTimeout(() => {
        this.#timer = undefined
        this.checkSlowConsumer()
      }, Math.max(1, this.#slowTimeoutMs - stalledMs))
      timer.unref?.()
      this.#timer = timer
    }
  }

  #closeFromQueue(code: number, reason: string): void {
    this.dispose()
    this.#options.closeTransport(code, reason)
  }

  dispose(): number {
    if (this.#closed) return 0
    this.#closed = true
    const dropped = this.#queuedFrames
    this.#p0.length = 0
    this.#fifo.length = 0
    this.#queuedFrames = 0
    this.#queuedBytes = 0
    this.#inFlightFrames = 0
    this.#inFlightBytes = 0
    this.#clearPressureTimer()
    const socket = this.#options.socket
    if (typeof socket.off === 'function') socket.off('drain', this.#handleDrain)
    else socket.removeListener?.('drain', this.#handleDrain)
    if (dropped > 0) this.#options.onDroppedUncommitted?.(dropped)
    return dropped
  }
}
