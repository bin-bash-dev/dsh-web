import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  CLOSE_TRY_AGAIN_LATER,
  BoundedSerialSendQueue,
  OutboundBackpressureError,
  SEND_QUEUE_SINGLE_FRAME_MAX_BYTES,
  type BackpressureAction,
  type SendQueueSocket,
} from '../src/host/send-queue.ts'
import { WebSocketCarrier } from '../src/host/websocket.ts'

class FakeQueueSocket implements SendQueueSocket {
  readonly writes: Uint8Array[] = []
  readonly callbacks: Array<((error?: Error | null) => void) | undefined> = []
  returnFlags: boolean[] = []
  private readonly drainListeners = new Set<() => void>()

  write(chunk: Uint8Array, callback?: (error?: Error | null) => void): boolean {
    this.writes.push(chunk)
    this.callbacks.push(callback)
    return this.returnFlags.length > 0 ? this.returnFlags.shift()! : true
  }
  on(event: 'drain', listener: () => void): void { if (event === 'drain') this.drainListeners.add(listener) }
  off(event: 'drain', listener: () => void): void { if (event === 'drain') this.drainListeners.delete(listener) }
  emitDrain(): void { for (const fn of [...this.drainListeners]) fn() }
  listenerCount(): number { return this.drainListeners.size }
}

describe('BoundedSerialSendQueue', () => {
  beforeEach(() => { vi.useFakeTimers() })
  afterEach(() => { vi.useRealTimers() })

  it('operator send queue serializes writes in FIFO order and pauses on socket backpressure until drain', () => {
    // Given a socket that reports backpressure on the first write
    const socket = new FakeQueueSocket()
    socket.returnFlags.push(false, true, true)
    const q = new BoundedSerialSendQueue({ socket, closeTransport: () => {} })
    // When three frames are enqueued before the socket drains
    q.enqueue(Buffer.from('a'))
    q.enqueue(Buffer.from('b'))
    q.enqueue(Buffer.from('c'))
    // Then only the in-flight frame is written while the other two stay queued
    expect(socket.writes.map(w => Buffer.from(w).toString())).toEqual(['a'])
    expect(q.queuedFrames).toBe(2)
    // When the socket signals drain
    socket.emitDrain()
    // Then queued frames flush in FIFO order
    expect(socket.writes.map(w => Buffer.from(w).toString())).toEqual(['a', 'b', 'c'])
    expect(q.queuedFrames).toBe(0)
    q.dispose()
  })

  it('operator send queue gives priority frames precedence over queued non-priority frames', () => {
    // Given a backpressured socket and a queue holding non-priority frames
    const socket = new FakeQueueSocket()
    socket.returnFlags.push(false, true, true, true)
    const q = new BoundedSerialSendQueue({ socket, closeTransport: () => {} })
    // When a priority frame is enqueued behind non-priority frames and the socket drains
    q.enqueue(Buffer.from('n1'))
    q.enqueue(Buffer.from('n2'))
    q.enqueue(Buffer.from('p1'), true)
    socket.emitDrain()
    // Then the priority frame overtakes queued non-priority frames
    expect(socket.writes.map(w => Buffer.from(w).toString())).toEqual(['n1', 'p1', 'n2'])
    q.dispose()
  })

  it('operator send queue warns once at soft watermark and resets warning state after drain below soft watermark', () => {
    // Given a socket under soft watermark with a recorded backpressure action log
    const socket = new FakeQueueSocket()
    socket.returnFlags.push(false, false)
    const actions: BackpressureAction[] = []
    const q = new BoundedSerialSendQueue({
      socket,
      closeTransport: () => {},
      softFrames: 2,
      hardFrames: 20,
      slowTimeoutMs: 10_000,
      onBackpressure: action => actions.push(action),
    })
    // When enqueues cross the soft watermark once
    q.enqueue(Buffer.from('f1'))
    q.enqueue(Buffer.from('f2'))
    expect(actions).toEqual([])
    q.enqueue(Buffer.from('f3'))
    q.enqueue(Buffer.from('f4'))
    // Then a single soft warning is emitted
    expect(actions).toEqual(['soft_warn'])
    // When the queue drains below soft watermark and crosses it again
    socket.returnFlags = []
    socket.callbacks.forEach(cb => cb?.())
    socket.emitDrain()
    expect(q.queuedFrames).toBe(0)
    socket.returnFlags.push(false, false)
    q.enqueue(Buffer.from('g1'))
    q.enqueue(Buffer.from('g2'))
    q.enqueue(Buffer.from('g3'))
    // Then a fresh soft warning is emitted
    expect(actions).toEqual(['soft_warn', 'soft_warn'])
    q.dispose()
  })

  it('operator send queue rejects non-priority frames at hard watermark as not sent while allowing priority control frames', () => {
    // Given a backpressured queue configured with hardFrames 2
    const socket = new FakeQueueSocket()
    socket.returnFlags.push(false)
    const actions: BackpressureAction[] = []
    let dropped = 0
    const q = new BoundedSerialSendQueue({
      socket,
      closeTransport: () => {},
      softFrames: 1,
      hardFrames: 2,
      slowTimeoutMs: 10_000,
      onBackpressure: a => actions.push(a),
      onDroppedUncommitted: n => { dropped += n },
    })
    // When non-priority sends overflow the hard watermark
    q.enqueue(Buffer.from('f1'))
    q.enqueue(Buffer.from('f2'))
    expect(() => q.enqueue(Buffer.from('f3'))).toThrow(OutboundBackpressureError)
    let caught: unknown
    try { q.enqueue(Buffer.from('f4')) } catch (e) { caught = e }
    // Then rejection reports not-sent backpressure without writing or closing priority control
    expect(caught).toBeInstanceOf(OutboundBackpressureError)
    expect((caught as OutboundBackpressureError).code).toBe('OUTBOUND_BACKPRESSURE_NOT_SENT')
    expect(socket.writes).toHaveLength(1)
    expect(q.queuedFrames).toBe(1)
    expect(() => q.enqueue(Buffer.from('pong'), true)).not.toThrow()
    expect(q.queuedFrames).toBe(2)
    expect(actions).toContain('reject_not_sent')
    expect(q.dispose()).toBe(2)
    expect(q.dispose()).toBe(0)
    expect(dropped).toBe(2)
    expect(socket.listenerCount()).toBe(0)
  })

  it('operator send queue allows a single large frame on an empty pipe but refuses overflow once the pipe is occupied', () => {
    // Given an empty pipe with byte hard watermark below a single frame
    const socket = new FakeQueueSocket()
    socket.returnFlags.push(false)
    const q = new BoundedSerialSendQueue({ socket, closeTransport: () => {}, softBytes: 10, hardBytes: 100, slowTimeoutMs: 10_000 })
    expect(SEND_QUEUE_SINGLE_FRAME_MAX_BYTES).toBeGreaterThan(1000)
    // When a single frame exceeds hardBytes on the empty pipe and a second frame follows
    expect(() => q.enqueue(Buffer.alloc(500))).not.toThrow()
    // Then the empty-pipe exemption admits the first frame only
    expect(() => q.enqueue(Buffer.alloc(500))).toThrow(OutboundBackpressureError)
    q.dispose()
  })

  it('operator send queue closes a stalled consumer with 1013 after slowTimeoutMs past soft watermark, and spares progressing consumers', () => {
    // Given a consumer stuck past soft watermark on a fake clock
    const socket = new FakeQueueSocket()
    socket.returnFlags.push(false, false)
    const closes: Array<[number, string]> = []
    const actions: BackpressureAction[] = []
    const q = new BoundedSerialSendQueue({
      socket,
      closeTransport: (code, reason) => closes.push([code, reason]),
      softFrames: 1,
      hardFrames: 10,
      slowTimeoutMs: 1_000,
      onBackpressure: a => actions.push(a),
    })
    // When slowTimeoutMs elapses without progress
    q.enqueue(Buffer.from('inflight'))
    q.enqueue(Buffer.from('queued'))
    vi.advanceTimersByTime(999)
    expect(closes).toHaveLength(0)
    vi.advanceTimersByTime(1)
    // Then the stalled consumer is closed with 1013
    expect(actions).toContain('close_slow_consumer')
    expect(closes).toEqual([[CLOSE_TRY_AGAIN_LATER, expect.stringContaining('slow consumer')]])
    expect(q.closed).toBe(true)
    expect(q.queuedFrames).toBe(0)

    // Given a consumer that makes progress after a partial slow interval
    const liveSocket = new FakeQueueSocket()
    liveSocket.returnFlags.push(false)
    const liveCloses: string[] = []
    const live = new BoundedSerialSendQueue({
      socket: liveSocket,
      closeTransport: (_c, r) => liveCloses.push(r),
      softFrames: 1,
      slowTimeoutMs: 1_000,
    })
    live.enqueue(Buffer.from('inflight'))
    live.enqueue(Buffer.from('queued'))
    vi.advanceTimersByTime(500)
    liveSocket.emitDrain()
    liveSocket.callbacks.forEach(cb => cb?.())
    vi.advanceTimersByTime(5_000)
    // Then the progressing consumer is spared
    expect(liveCloses).toHaveLength(0)
    expect(live.closed).toBe(false)
    live.dispose()
  })

  it('operator send queue ignores late write callbacks after dispose so in-flight counters never go negative', () => {
    // Given a queue with one in-flight frame that has been disposed
    const socket = new FakeQueueSocket()
    const q = new BoundedSerialSendQueue({ socket, closeTransport: () => {} })
    q.enqueue(Buffer.from('12345'))
    expect(q.inFlightFrames).toBe(1)
    expect(q.dispose()).toBe(0)
    // When the late write callback and drain arrive after dispose
    for (const cb of socket.callbacks) cb?.(null)
    // Then in-flight and byte counters stay non-negative and nothing else is written
    expect(q.inFlightFrames).toBe(0)
    expect(q.bufferedBytes).toBe(0)
    socket.emitDrain()
    expect(socket.writes).toHaveLength(1)
  })
})

class FakeCarrierSocket {
  readonly writes: Buffer[] = []
  ended = false
  private readonly listeners = new Map<string, Set<(...args: never[]) => void>>()
  on(event: string, listener: (...args: never[]) => void): this {
    let set = this.listeners.get(event)
    if (set === undefined) { set = new Set(); this.listeners.set(event, set) }
    set.add(listener)
    return this
  }
  emit(event: string, ...args: never[]): boolean {
    const set = this.listeners.get(event)
    if (set === undefined) return false
    for (const fn of [...set]) fn(...args)
    return true
  }
  write(chunk: Uint8Array): boolean { this.writes.push(Buffer.from(chunk)); return false }
  end(): void { this.ended = true }
}

describe('WebSocketCarrier backpressure integration', () => {
  it('operator WebSocket carrier closes overloaded non-priority sends with WebSocket 1013 and disposes queue on socket close', () => {
    // Given a WebSocket carrier with a non-writable transport and hardFrames 2
    const socket = new FakeCarrierSocket()
    const carrier = new WebSocketCarrier(socket as never, { hardFrames: 2, softFrames: 1, slowTimeoutMs: 60_000 })
    let closed = 0
    carrier.onClose(() => { closed += 1 })
    // When non-priority events overflow hard capacity around a priority pong
    carrier.send('{"t":"ev","seq":1}')
    carrier.send('{"t":"ev","seq":2}')
    expect(carrier.outboundQueueFrames).toBe(1)
    expect(() => carrier.send('{"t":"pong"}')).not.toThrow()
    expect(closed).toBe(0)
    expect(() => carrier.send('{"t":"ev","seq":3}')).not.toThrow()
    // Then the carrier closes with a WebSocket 1013 close frame and drops queued uncommitted frames once
    expect(closed).toBe(1)
    expect(socket.ended).toBe(true)
    expect(carrier.droppedUncommitted).toBe(2)
    const closeFrame = socket.writes.at(-1)!
    expect(closeFrame[0]).toBe(0x88)
    expect(closeFrame.readUInt16BE(2)).toBe(CLOSE_TRY_AGAIN_LATER)
    expect(() => carrier.sendBinary(Buffer.alloc(32))).not.toThrow()
    socket.emit('close')
    expect(closed).toBe(1)
  })
})
