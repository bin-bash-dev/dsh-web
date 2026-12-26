import {
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto'

export const SECURE_SESSION_CAPABILITY = 'secure.session.v1'
export const SECURE_SESSION_VERSION = 1
export const WSEC_MAGIC = Buffer.from('WSEC', 'ascii')

export const WSEC_MSG_CLIENT_HELLO = 0x01
export const WSEC_MSG_SERVER_HELLO = 0x02
export const WSEC_MSG_CLIENT_FINISH = 0x03
export const WSEC_MSG_ENCRYPTED_RECORD = 0x10

export const SECURE_DIRECTION_C2S = 0x01
export const SECURE_DIRECTION_S2C = 0x02

export const SECURE_HANDSHAKE_MAX_BYTES = 4096
export const SECURE_FLIGHT2_BYTES = 199
export const SECURE_FLIGHT3_BYTES = 102
export const SECURE_RECORD_HEADER_BYTES = 19
export const SECURE_MAX_JSON_BYTES = 10 * 1024 * 1024
export const SECURE_MAX_RECORD_BODY_BYTES = SECURE_MAX_JSON_BYTES + 17
export const SECURE_MAX_RECORD_FRAME_BYTES = SECURE_RECORD_HEADER_BYTES + SECURE_MAX_RECORD_BODY_BYTES
export const SECURE_MAX_RECORDS_PER_DIRECTION = 0xffff_ffffn
export const SECURE_SESSION_MAX_AGE_MS = 24 * 60 * 60 * 1000
export const SECURE_CLOSE_POLICY_VIOLATION = 1008

const INNER_KIND_JSON = 0x01
const FLIGHT1_FIXED_BODY_BYTES = 2 + 32 + 65

const P256_P = BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff')
const P256_B = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b')
const P256_N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551')

const LABEL_TRANSCRIPT = Buffer.from('WhaleSecureSessionTranscriptV1\n', 'ascii')
const LABEL_SESSION_ID = Buffer.from('WhaleSecureSessionIdV1\n', 'ascii')
const LABEL_SERVER_AUTH = Buffer.from('WhaleSecureServerAuthV1\n', 'ascii')
const LABEL_CLIENT_AUTH = Buffer.from('WhaleSecureClientAuthV1\n', 'ascii')
const LABEL_SERVER_CONFIRM = Buffer.from('WhaleSecureServerConfirmV1\n', 'ascii')
const LABEL_CLIENT_CONFIRM = Buffer.from('WhaleSecureClientConfirmV1\n', 'ascii')
const LABEL_HKDF_SALT = Buffer.from('WhaleSecureHKDFSaltV1\n', 'ascii')
const LABEL_AAD = Buffer.from('WhaleSecureAADv1\n', 'ascii')

const HKDF_INFO_LABELS = {
  kConfirmC: Buffer.from('WhaleSecureConfirmC', 'ascii'),
  kConfirmS: Buffer.from('WhaleSecureConfirmS', 'ascii'),
  kC2S: Buffer.from('WhaleSecureKeyC2S', 'ascii'),
  kS2C: Buffer.from('WhaleSecureKeyS2C', 'ascii'),
  ivC2S: Buffer.from('WhaleSecureIVC2S', 'ascii'),
  ivS2C: Buffer.from('WhaleSecureIVS2C', 'ascii'),
} as const

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/
function hasForbiddenDeviceIdChars(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f) || char.trim() === '') return true
  }
  return false
}
const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

export type SecureSessionErrorCode =
  | 'invalid_frame'
  | 'invalid_length'
  | 'invalid_point'
  | 'invalid_key'
  | 'invalid_device_id'
  | 'device_id_mismatch'
  | 'invalid_signature'
  | 'confirm_mismatch'
  | 'replay'
  | 'counter_gap'
  | 'counter_exhausted'
  | 'direction_mismatch'
  | 'decrypt_failed'
  | 'invalid_inner_kind'
  | 'invalid_json'
  | 'invalid_state'
  | 'session_expired'

export class SecureSessionError extends Error {
  readonly code: SecureSessionErrorCode
  readonly closeCode = SECURE_CLOSE_POLICY_VIOLATION

  constructor(code: SecureSessionErrorCode, message: string) {
    super(message)
    this.name = 'SecureSessionError'
    this.code = code
  }
}

function fail(code: SecureSessionErrorCode, message: string): never {
  throw new SecureSessionError(code, message)
}

function asBuffer(bytes: Uint8Array): Buffer {
  return Buffer.from(bytes)
}

function sha256(...parts: readonly Uint8Array[]): Buffer {
  const hash = createHash('sha256')
  for (const part of parts) hash.update(part)
  return hash.digest()
}

function hmacSha256(key: Uint8Array, ...parts: readonly Uint8Array[]): Buffer {
  const hmac = createHmac('sha256', key)
  for (const part of parts) hmac.update(part)
  return hmac.digest()
}

function decodeBase64UrlCanonical(text: string): Buffer | undefined {
  if (text === '' || !BASE64URL_RE.test(text)) return undefined
  const decoded = Buffer.from(text, 'base64url')
  return decoded.toString('base64url') === text ? decoded : undefined
}

function bigIntFromBytes(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`)
}

function modP256(value: bigint): bigint {
  const remainder = value % P256_P
  return remainder >= 0n ? remainder : remainder + P256_P
}

function bytesEqualConstantTime(left: Uint8Array, right: Uint8Array): boolean {
  const a = asBuffer(left)
  const b = asBuffer(right)
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

export function isP256Scalar(scalar: Uint8Array): boolean {
  if (scalar.byteLength !== 32) return false
  const value = bigIntFromBytes(scalar)
  return value > 0n && value < P256_N
}

function requireP256Scalar(scalar: Uint8Array): Buffer {
  if (!isP256Scalar(scalar)) fail('invalid_key', 'P-256 scalar is out of range')
  return asBuffer(scalar)
}

function requireBytes32(value: Uint8Array, label: string): Buffer {
  if (value.byteLength !== 32) fail('invalid_length', `${label} must be 32 bytes`)
  return asBuffer(value)
}

export function isValidP256UncompressedPoint(point: Uint8Array): boolean {
  if (point.byteLength !== 65 || point[0] !== 0x04) return false
  const x = bigIntFromBytes(point.subarray(1, 33))
  const y = bigIntFromBytes(point.subarray(33, 65))
  if (x >= P256_P || y >= P256_P) return false
  const left = modP256(y * y)
  const right = modP256(x * x * x - 3n * x + P256_B)
  return left === right
}

function requireSec1Point(point: Uint8Array): Buffer {
  if (!isValidP256UncompressedPoint(point)) {
    fail('invalid_point', 'ephemeral public key is not a valid uncompressed P-256 point')
  }
  return asBuffer(point)
}

function publicPointOfPublicKey(publicKey: KeyObject): Buffer {
  const jwk = publicKey.export({ format: 'jwk' })
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    fail('invalid_key', 'public key is not P-256')
  }
  const x = decodeBase64UrlCanonical(jwk.x)
  const y = decodeBase64UrlCanonical(jwk.y)
  if (x === undefined || y === undefined || x.length > 32 || y.length > 32) {
    fail('invalid_key', 'public key coordinates are malformed')
  }
  return requireSec1Point(Buffer.concat([Buffer.from([0x04]), Buffer.alloc(32 - x.length), x, Buffer.alloc(32 - y.length), y]))
}

export function p256PublicPointFromScalar(privateScalar: Uint8Array): Buffer {
  const scalar = requireP256Scalar(privateScalar)
  const ecdh = createECDH('prime256v1')
  try {
    ecdh.setPrivateKey(scalar)
    return requireSec1Point(ecdh.getPublicKey(null, 'uncompressed'))
  } catch (error) {
    if (error instanceof SecureSessionError) throw error
    return fail('invalid_key', 'unable to derive P-256 public point')
  }
}

export function computeP256EcdhZ(privateScalar: Uint8Array, peerPoint: Uint8Array): Buffer {
  const scalar = requireP256Scalar(privateScalar)
  const peer = requireSec1Point(peerPoint)
  const ecdh = createECDH('prime256v1')
  try {
    ecdh.setPrivateKey(scalar)
    const secret = ecdh.computeSecret(peer)
    if (secret.length > 32) fail('invalid_key', 'unexpected ECDH secret size')
    return secret.length === 32 ? Buffer.from(secret) : Buffer.concat([Buffer.alloc(32 - secret.length), secret])
  } catch (error) {
    if (error instanceof SecureSessionError) throw error
    return fail('invalid_key', 'ECDH computation failed')
  }
}

function privateKeyFromScalar(scalar: Uint8Array): KeyObject {
  const normalized = requireP256Scalar(scalar)
  const point = p256PublicPointFromScalar(normalized)
  return createPrivateKey({
    format: 'jwk',
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: normalized.toString('base64url'),
      x: point.subarray(1, 33).toString('base64url'),
      y: point.subarray(33, 65).toString('base64url'),
    },
  })
}

export type P256PrivateKeyInput = KeyObject | Uint8Array | string

function importHostPrivateKey(input: P256PrivateKeyInput): KeyObject {
  let key: KeyObject
  if (typeof input === 'string') {
    try {
      key = input.startsWith('-----BEGIN')
        ? createPrivateKey(input)
        : (() => {
            const decoded = decodeBase64UrlCanonical(input)
            if (decoded === undefined) throw new Error('bad base64url')
            return decoded.length === 32
              ? privateKeyFromScalar(decoded)
              : createPrivateKey({ key: decoded, format: 'der', type: 'pkcs8' })
          })()
    } catch {
      return fail('invalid_key', 'host private key encoding is invalid')
    }
  } else if (input instanceof Uint8Array) {
    if (input.byteLength === 32) return privateKeyFromScalar(input)
    try {
      key = createPrivateKey({ key: asBuffer(input), format: 'der', type: 'pkcs8' })
    } catch {
      return fail('invalid_key', 'host PKCS#8 private key is invalid')
    }
  } else {
    key = input
  }
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    fail('invalid_key', 'host signing key must be a P-256 private key')
  }
  return key
}

interface ParsedP256Spki {
  readonly der: Buffer
  readonly key: KeyObject
  readonly point: Buffer
}

function parseP256Spki(input: string | Uint8Array): ParsedP256Spki {
  let der: Buffer
  if (typeof input === 'string') {
    const decoded = decodeBase64UrlCanonical(input)
    if (decoded === undefined) fail('invalid_key', 'P-256 SPKI is not canonical base64url')
    der = decoded
  } else {
    der = asBuffer(input)
  }
  if (der.length === 0 || der.length > 512) fail('invalid_key', 'P-256 SPKI length is invalid')
  let key: KeyObject
  try {
    key = createPublicKey({ key: der, format: 'der', type: 'spki' })
  } catch {
    return fail('invalid_key', 'SPKI public key cannot be parsed')
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    fail('invalid_key', 'SPKI key must be an uncompressed P-256 key')
  }
  const roundTrip = Buffer.from(key.export({ format: 'der', type: 'spki' }))
  if (!roundTrip.equals(der)) fail('invalid_key', 'SPKI DER is not canonical')
  const point = publicPointOfPublicKey(key)
  return { der, key, point }
}


function spkiBytesOfPrivateKey(privateKey: KeyObject): Buffer {
  return Buffer.from(createPublicKey(privateKey).export({ format: 'der', type: 'spki' }))
}

export function p256SpkiBase64UrlFromScalar(scalar: Uint8Array): string {
  return spkiBytesOfPrivateKey(privateKeyFromScalar(scalar)).toString('base64url')
}

function validateDeviceIdBytes(bytes: Uint8Array): Buffer {
  if (bytes.byteLength < 1 || bytes.byteLength > 128) fail('invalid_device_id', 'deviceId length is invalid')
  const copy = asBuffer(bytes)
  let text: string
  try {
    text = strictUtf8Decoder.decode(copy)
  } catch {
    return fail('invalid_device_id', 'deviceId is not strict UTF-8')
  }
  if (!Buffer.from(text, 'utf8').equals(copy) || hasForbiddenDeviceIdChars(text)) {
    fail('invalid_device_id', 'deviceId contains whitespace or control characters')
  }
  return copy
}

function requireDeviceId(deviceId: string): { text: string; bytes: Buffer } {
  if (typeof deviceId !== 'string') fail('invalid_device_id', 'deviceId must be a string')
  const bytes = validateDeviceIdBytes(Buffer.from(deviceId, 'utf8'))
  return { text: deviceId, bytes }
}

function validateRawEs256Signature(signature: Uint8Array): Buffer {
  if (signature.byteLength !== 64) fail('invalid_signature', 'ES256 signature must be 64-byte raw r||s')
  const sig = asBuffer(signature)
  const r = bigIntFromBytes(sig.subarray(0, 32))
  const s = bigIntFromBytes(sig.subarray(32, 64))
  if (r <= 0n || r >= P256_N || s <= 0n || s >= P256_N) {
    fail('invalid_signature', 'ES256 signature scalar is out of range')
  }
  return sig
}

function normalizeSignerOutput(output: Uint8Array | string): Buffer {
  if (typeof output === 'string') {
    const decoded = decodeBase64UrlCanonical(output)
    if (decoded === undefined) fail('invalid_signature', 'host signer returned malformed base64url signature')
    return validateRawEs256Signature(decoded)
  }
  return validateRawEs256Signature(output)
}

function verifyRawEs256(publicKey: KeyObject, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    const sig = validateRawEs256Signature(signature)
    return cryptoVerify('sha256', message, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sig)
  } catch {
    return false
  }
}

function hkdfExpandSha256(prk: Uint8Array, info: Uint8Array, length: number): Buffer {
  if (length < 0 || length > 255 * 32) fail('invalid_length', 'HKDF output length is invalid')
  const blocks: Buffer[] = []
  let previous: Buffer = Buffer.alloc(0)
  let totalLength = 0
  for (let counter = 1; totalLength < length; counter += 1) {
    previous = hmacSha256(prk, previous, info, Buffer.from([counter]))
    blocks.push(previous)
    totalLength += previous.length
  }
  return Buffer.concat(blocks).subarray(0, length)
}

export interface SecureSessionDerivedKeys {
  readonly salt: Buffer
  readonly prk: Buffer
  readonly kConfirmC: Buffer
  readonly kConfirmS: Buffer
  readonly kC2S: Buffer
  readonly kS2C: Buffer
  readonly ivC2S: Buffer
  readonly ivS2C: Buffer
}

export function deriveSecureSessionKeys(
  z: Uint8Array,
  nonceC: Uint8Array,
  nonceS: Uint8Array,
  transcriptHash: Uint8Array,
): SecureSessionDerivedKeys {
  const secret = requireBytes32(z, 'ECDH shared secret Z')
  const clientNonce = requireBytes32(nonceC, 'nonceC')
  const serverNonce = requireBytes32(nonceS, 'nonceS')
  const hash = requireBytes32(transcriptHash, 'transcriptHash')
  const salt = sha256(LABEL_HKDF_SALT, clientNonce, serverNonce)
  const prk = hmacSha256(salt, secret)
  const expand = (label: Buffer, length: number): Buffer => hkdfExpandSha256(prk, Buffer.concat([label, hash]), length)
  return {
    salt,
    prk,
    kConfirmC: expand(HKDF_INFO_LABELS.kConfirmC, 32),
    kConfirmS: expand(HKDF_INFO_LABELS.kConfirmS, 32),
    kC2S: expand(HKDF_INFO_LABELS.kC2S, 32),
    kS2C: expand(HKDF_INFO_LABELS.kS2C, 32),
    ivC2S: expand(HKDF_INFO_LABELS.ivC2S, 12),
    ivS2C: expand(HKDF_INFO_LABELS.ivS2C, 12),
  }
}

export interface SecureTranscriptInput {
  readonly hostIdentityDigest: Uint8Array
  readonly deviceId: string
  readonly nonceC: Uint8Array
  readonly nonceS: Uint8Array
  readonly clientEphPoint: Uint8Array
  readonly hostEphPoint: Uint8Array
  readonly devicePubKeySpki: Uint8Array
}

export interface SecureTranscript {
  readonly transcriptBytes: Buffer
  readonly transcriptHash: Buffer
  readonly sessionId: string
}

export function computeSecureTranscript(input: SecureTranscriptInput): SecureTranscript {
  const hostDigest = requireBytes32(input.hostIdentityDigest, 'hostIdentityDigest')
  const device = requireDeviceId(input.deviceId)
  const nonceC = requireBytes32(input.nonceC, 'nonceC')
  const nonceS = requireBytes32(input.nonceS, 'nonceS')
  const clientPoint = requireSec1Point(input.clientEphPoint)
  const hostPoint = requireSec1Point(input.hostEphPoint)
  const deviceSpkiHash = sha256(input.devicePubKeySpki)
  const lengthPrefix = Buffer.alloc(2)
  lengthPrefix.writeUInt16BE(device.bytes.length, 0)
  const transcriptBytes = Buffer.concat([
    LABEL_TRANSCRIPT,
    Buffer.from([SECURE_SESSION_VERSION]),
    hostDigest,
    lengthPrefix,
    device.bytes,
    nonceC,
    nonceS,
    clientPoint,
    hostPoint,
    deviceSpkiHash,
  ])
  const transcriptHash = sha256(transcriptBytes)
  const sessionId = sha256(LABEL_SESSION_ID, transcriptBytes).toString('base64url')
  return { transcriptBytes, transcriptHash, sessionId }
}

export function computeServerConfirm(kConfirmS: Uint8Array, transcriptHash: Uint8Array): Buffer {
  return hmacSha256(requireBytes32(kConfirmS, 'kConfirmS'), LABEL_SERVER_CONFIRM, requireBytes32(transcriptHash, 'transcriptHash'))
}

export function computeClientConfirm(kConfirmC: Uint8Array, transcriptHash: Uint8Array): Buffer {
  return hmacSha256(requireBytes32(kConfirmC, 'kConfirmC'), LABEL_CLIENT_CONFIRM, requireBytes32(transcriptHash, 'transcriptHash'))
}

export function serverAuthSigningMessage(transcriptHash: Uint8Array): Buffer {
  return Buffer.concat([LABEL_SERVER_AUTH, requireBytes32(transcriptHash, 'transcriptHash')])
}

export function clientAuthSigningMessage(transcriptHash: Uint8Array): Buffer {
  return Buffer.concat([LABEL_CLIENT_AUTH, requireBytes32(transcriptHash, 'transcriptHash')])
}

function wsecHeader(msgType: number): Buffer {
  return Buffer.concat([WSEC_MAGIC, Buffer.from([SECURE_SESSION_VERSION, msgType])])
}

function checkWsecHeader(frame: Uint8Array, expectedMsgType: number, exactBytes: number): Buffer {
  if (frame.byteLength > SECURE_HANDSHAKE_MAX_BYTES) fail('invalid_length', 'handshake frame exceeds 4 KiB')
  if (frame.byteLength !== exactBytes) fail('invalid_length', 'handshake frame has an invalid total length')
  const buf = asBuffer(frame)
  if (!buf.subarray(0, 4).equals(WSEC_MAGIC) || buf[4] !== SECURE_SESSION_VERSION || buf[5] !== expectedMsgType) {
    fail('invalid_frame', 'WSEC handshake header is invalid')
  }
  return buf
}

export interface Flight1Message {
  readonly deviceId: string
  readonly nonceC: Buffer
  readonly clientEphPoint: Buffer
}

export function buildFlight1(message: Flight1Message): Buffer {
  const device = requireDeviceId(message.deviceId)
  const nonceC = requireBytes32(message.nonceC, 'nonceC')
  const point = requireSec1Point(message.clientEphPoint)
  const lengthPrefix = Buffer.alloc(2)
  lengthPrefix.writeUInt16BE(device.bytes.length, 0)
  return Buffer.concat([wsecHeader(WSEC_MSG_CLIENT_HELLO), lengthPrefix, device.bytes, nonceC, point])
}

export function parseFlight1(frame: Uint8Array): Flight1Message {
  if (frame.byteLength < 6 + FLIGHT1_FIXED_BODY_BYTES || frame.byteLength > SECURE_HANDSHAKE_MAX_BYTES) {
    fail('invalid_length', 'Flight 1 length is out of bounds')
  }
  const buf = asBuffer(frame)
  if (!buf.subarray(0, 4).equals(WSEC_MAGIC) || buf[4] !== SECURE_SESSION_VERSION || buf[5] !== WSEC_MSG_CLIENT_HELLO) {
    fail('invalid_frame', 'Flight 1 header is invalid')
  }
  const deviceIdLength = buf.readUInt16BE(6)
  const expectedLength = 6 + FLIGHT1_FIXED_BODY_BYTES + deviceIdLength
  if (deviceIdLength < 1 || deviceIdLength > 128 || buf.length !== expectedLength) {
    fail('invalid_length', 'Flight 1 deviceId length does not match frame length')
  }
  const deviceBytes = buf.subarray(8, 8 + deviceIdLength)
  validateDeviceIdBytes(deviceBytes)
  const nonceC = Buffer.from(buf.subarray(8 + deviceIdLength, 40 + deviceIdLength))
  const clientEphPoint = requireSec1Point(buf.subarray(40 + deviceIdLength, 105 + deviceIdLength))
  return { deviceId: deviceBytes.toString('utf8'), nonceC, clientEphPoint }
}

export interface Flight2Message {
  readonly nonceS: Buffer
  readonly hostEphPoint: Buffer
  readonly serverSig: Buffer
  readonly serverConfirm: Buffer
}

export function parseFlight2(frame: Uint8Array): Flight2Message {
  const buf = checkWsecHeader(frame, WSEC_MSG_SERVER_HELLO, SECURE_FLIGHT2_BYTES)
  return {
    nonceS: Buffer.from(buf.subarray(6, 38)),
    hostEphPoint: requireSec1Point(buf.subarray(38, 103)),
    serverSig: validateRawEs256Signature(buf.subarray(103, 167)),
    serverConfirm: Buffer.from(buf.subarray(167, 199)),
  }
}

export interface Flight3Message {
  readonly clientSig: Buffer
  readonly clientConfirm: Buffer
}

export function parseFlight3(frame: Uint8Array): Flight3Message {
  const buf = checkWsecHeader(frame, WSEC_MSG_CLIENT_FINISH, SECURE_FLIGHT3_BYTES)
  return {
    clientSig: validateRawEs256Signature(buf.subarray(6, 70)),
    clientConfirm: Buffer.from(buf.subarray(70, 102)),
  }
}

export function buildFlight3(message: Flight3Message): Buffer {
  const clientSig = validateRawEs256Signature(message.clientSig)
  if (message.clientConfirm.byteLength !== 32) fail('invalid_length', 'clientConfirm must be 32 bytes')
  return Buffer.concat([wsecHeader(WSEC_MSG_CLIENT_FINISH), clientSig, asBuffer(message.clientConfirm)])
}

export function verifyServerFlight2(
  frame: Uint8Array,
  params: {
    readonly hostPublicKey: string | Uint8Array
    readonly expectedHostIdentity?: string
    readonly transcriptHash: Uint8Array
    readonly kConfirmS: Uint8Array
  },
): Flight2Message {
  const parsed = parseFlight2(frame)
  const spki = parseP256Spki(params.hostPublicKey)
  const digest = sha256(spki.der)
  if (params.expectedHostIdentity !== undefined && digest.toString('base64url') !== params.expectedHostIdentity) {
    fail('invalid_key', 'host SPKI does not match pinned hostIdentity')
  }
  if (!verifyRawEs256(spki.key, serverAuthSigningMessage(params.transcriptHash), parsed.serverSig)) {
    fail('invalid_signature', 'Flight 2 server signature verification failed')
  }
  const expectedConfirm = computeServerConfirm(params.kConfirmS, params.transcriptHash)
  if (!bytesEqualConstantTime(parsed.serverConfirm, expectedConfirm)) {
    fail('confirm_mismatch', 'Flight 2 serverConfirm verification failed')
  }
  return parsed
}

function normalizeCounter(value: bigint | number): bigint {
  const counter = typeof value === 'number' ? BigInt(value) : value
  if (typeof value === 'number' && !Number.isSafeInteger(value)) fail('invalid_frame', 'counter must be an integer')
  if (counter < 0n || counter > 0xffff_ffff_ffff_ffffn) fail('invalid_frame', 'counter is out of uint64 range')
  return counter
}

export function secureRecordNonce(iv: Uint8Array, counter: bigint | number): Buffer {
  if (iv.byteLength !== 12) fail('invalid_length', 'AES-GCM base IV must be 12 bytes')
  const block = Buffer.alloc(12)
  block.writeBigUInt64BE(normalizeCounter(counter), 4)
  const nonce = asBuffer(iv)
  const result = Buffer.alloc(12)
  for (let index = 0; index < 12; index += 1) result[index] = nonce[index]! ^ block[index]!
  return result
}

function requireSessionId(sessionId: string): Buffer {
  if (typeof sessionId !== 'string' || sessionId.length !== 43) fail('invalid_frame', 'sessionId must be 43 base64url characters')
  const decoded = decodeBase64UrlCanonical(sessionId)
  if (decoded === undefined || decoded.length !== 32) fail('invalid_frame', 'sessionId is not canonical base64url of 32 bytes')
  return Buffer.from(sessionId, 'ascii')
}

export function buildSecureRecordAad(sessionId: string, direction: number, counter: bigint | number): Buffer {
  const sessionIdBytes = requireSessionId(sessionId)
  if (direction !== SECURE_DIRECTION_C2S && direction !== SECURE_DIRECTION_S2C) {
    fail('direction_mismatch', 'unknown secure record direction')
  }
  const lengthPrefix = Buffer.alloc(2)
  lengthPrefix.writeUInt16BE(sessionIdBytes.length, 0)
  const counterBytes = Buffer.alloc(8)
  counterBytes.writeBigUInt64BE(normalizeCounter(counter), 0)
  return Buffer.concat([LABEL_AAD, lengthPrefix, sessionIdBytes, Buffer.from([direction]), counterBytes])
}

function validatePlainJsonObject(jsonBytes: Uint8Array): string {
  if (jsonBytes.byteLength < 1 || jsonBytes.byteLength > SECURE_MAX_JSON_BYTES) {
    fail('invalid_length', 'inner JSON byte length is out of bounds')
  }
  let text: string
  try {
    text = strictUtf8Decoder.decode(jsonBytes)
  } catch {
    return fail('invalid_json', 'inner JSON is not valid UTF-8')
  }
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    return fail('invalid_json', 'inner payload is not a single JSON value')
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail('invalid_json', 'inner JSON payload must be an object')
  }
  return text
}

export type SecureSessionRole = 'host' | 'client'

export interface SecureRecordCodecOptions {
  readonly role: SecureSessionRole
  readonly sessionId: string
  readonly kC2S: Uint8Array
  readonly kS2C: Uint8Array
  readonly ivC2S: Uint8Array
  readonly ivS2C: Uint8Array
  readonly now?: () => number
  readonly startedAtMs?: number
  readonly maxAgeMs?: number
  /** Test/vector fixture override; production sessions must leave the initial counter at 1. */
  readonly initialSendCounter?: bigint
  /** Test/vector fixture override; production sessions must leave the initial counter at 1. */
  readonly initialRecvCounter?: bigint
}

export class SecureRecordCodec {
  readonly role: SecureSessionRole
  readonly sessionId: string
  readonly #sendKey: Buffer
  readonly #recvKey: Buffer
  readonly #sendIv: Buffer
  readonly #recvIv: Buffer
  readonly #sendDirection: number
  readonly #recvDirection: number
  readonly #now: () => number
  readonly #startedAtMs: number
  readonly #maxAgeMs: number
  #nextSendCounter: bigint
  #expectedRecvCounter: bigint
  #closed = false

  constructor(options: SecureRecordCodecOptions) {
    if (options.role !== 'host' && options.role !== 'client') fail('invalid_state', 'unknown secure session role')
    requireSessionId(options.sessionId)
    if (options.kC2S.byteLength !== 32 || options.kS2C.byteLength !== 32) fail('invalid_key', 'AES-256 keys must be 32 bytes')
    if (options.ivC2S.byteLength !== 12 || options.ivS2C.byteLength !== 12) fail('invalid_key', 'AES-GCM IVs must be 12 bytes')
    this.role = options.role
    this.sessionId = options.sessionId
    this.#sendDirection = options.role === 'host' ? SECURE_DIRECTION_S2C : SECURE_DIRECTION_C2S
    this.#recvDirection = options.role === 'host' ? SECURE_DIRECTION_C2S : SECURE_DIRECTION_S2C
    this.#sendKey = asBuffer(options.role === 'host' ? options.kS2C : options.kC2S)
    this.#recvKey = asBuffer(options.role === 'host' ? options.kC2S : options.kS2C)
    this.#sendIv = asBuffer(options.role === 'host' ? options.ivS2C : options.ivC2S)
    this.#recvIv = asBuffer(options.role === 'host' ? options.ivC2S : options.ivS2C)
    this.#now = options.now ?? (() => Date.now())
    this.#startedAtMs = options.startedAtMs ?? this.#now()
    this.#maxAgeMs = options.maxAgeMs ?? SECURE_SESSION_MAX_AGE_MS
    this.#nextSendCounter = options.initialSendCounter ?? 1n
    this.#expectedRecvCounter = options.initialRecvCounter ?? 1n
    this.#assertCounterUsable(this.#nextSendCounter)
    this.#assertCounterUsable(this.#expectedRecvCounter)
  }

  get nextSendCounter(): bigint {
    return this.#nextSendCounter
  }

  get expectedRecvCounter(): bigint {
    return this.#expectedRecvCounter
  }

  get closed(): boolean {
    return this.#closed
  }

  #assertCounterUsable(counter: bigint): void {
    if (counter < 1n || counter > SECURE_MAX_RECORDS_PER_DIRECTION) {
      fail('counter_exhausted', 'secure session record counter limit reached')
    }
  }

  #assertUsable(): void {
    if (this.#closed) fail('invalid_state', 'secure session codec is closed')
    if (this.#now() - this.#startedAtMs >= this.#maxAgeMs) fail('session_expired', 'secure session lifetime limit reached')
  }

  sealJSON(value: unknown): Buffer {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      fail('invalid_json', 'sealJSON requires a JSON object')
    }
    let text: string | undefined
    try {
      text = JSON.stringify(value)
    } catch {
      return fail('invalid_json', 'payload cannot be serialized as JSON')
    }
    if (typeof text !== 'string') fail('invalid_json', 'payload cannot be serialized as JSON')
    return this.sealJSONText(text)
  }

  sealJSONText(json: string): Buffer {
    this.#assertUsable()
    this.#assertCounterUsable(this.#nextSendCounter)
    const jsonBytes = Buffer.from(json, 'utf8')
    validatePlainJsonObject(jsonBytes)
    const plaintext = Buffer.concat([Buffer.from([INNER_KIND_JSON]), jsonBytes])
    const counter = this.#nextSendCounter
    const nonce = secureRecordNonce(this.#sendIv, counter)
    const aad = buildSecureRecordAad(this.sessionId, this.#sendDirection, counter)
    const cipher = createCipheriv('aes-256-gcm', this.#sendKey, nonce, { authTagLength: 16 })
    cipher.setAAD(aad)
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
    const body = Buffer.concat([ciphertext, cipher.getAuthTag()])
    if (body.length < 18 || body.length > SECURE_MAX_RECORD_BODY_BYTES) {
      fail('invalid_length', 'encrypted record body length is out of bounds')
    }
    const header = Buffer.alloc(SECURE_RECORD_HEADER_BYTES)
    WSEC_MAGIC.copy(header, 0)
    header[4] = SECURE_SESSION_VERSION
    header[5] = WSEC_MSG_ENCRYPTED_RECORD
    header[6] = this.#sendDirection
    header.writeBigUInt64BE(counter, 7)
    header.writeUInt32BE(body.length, 15)
    this.#nextSendCounter = counter + 1n
    return Buffer.concat([header, body])
  }

  open(frame: Uint8Array): Record<string, unknown> {
    return this.#openRecord(frame).value
  }

  openText(frame: Uint8Array): string {
    return this.#openRecord(frame).text
  }

  #openRecord(frame: Uint8Array): { readonly text: string; readonly value: Record<string, unknown> } {
    this.#assertUsable()
    if (frame.byteLength > SECURE_MAX_RECORD_FRAME_BYTES) fail('invalid_length', 'encrypted record exceeds maximum size')
    if (frame.byteLength < SECURE_RECORD_HEADER_BYTES + 18) fail('invalid_length', 'encrypted record is shorter than minimum size')
    const buf = asBuffer(frame)
    if (!buf.subarray(0, 4).equals(WSEC_MAGIC) || buf[4] !== SECURE_SESSION_VERSION || buf[5] !== WSEC_MSG_ENCRYPTED_RECORD) {
      fail('invalid_frame', 'frame is not a WSEC encrypted record')
    }
    if (buf[6] !== this.#recvDirection) fail('direction_mismatch', 'encrypted record direction is not accepted on this channel')
    const bodyLength = buf.readUInt32BE(15)
    if (bodyLength < 18 || bodyLength > SECURE_MAX_RECORD_BODY_BYTES || buf.length !== SECURE_RECORD_HEADER_BYTES + bodyLength) {
      fail('invalid_length', 'encrypted record bodyLen does not match frame length')
    }
    const counter = buf.readBigUInt64BE(7)
    this.#assertCounterUsable(this.#expectedRecvCounter)
    if (counter < this.#expectedRecvCounter) fail('replay', 'encrypted record counter was already consumed')
    if (counter > this.#expectedRecvCounter) fail('counter_gap', 'encrypted record counter skipped a value')
    this.#assertCounterUsable(counter)

    const nonce = secureRecordNonce(this.#recvIv, counter)
    const aad = buildSecureRecordAad(this.sessionId, buf[6]!, counter)
    const body = buf.subarray(SECURE_RECORD_HEADER_BYTES)
    const ciphertext = body.subarray(0, body.length - 16)
    const tag = body.subarray(body.length - 16)
    let plaintext: Buffer
    try {
      const decipher = createDecipheriv('aes-256-gcm', this.#recvKey, nonce, { authTagLength: 16 })
      decipher.setAAD(aad)
      decipher.setAuthTag(tag)
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    } catch {
      return fail('decrypt_failed', 'encrypted record AEAD authentication failed')
    }
    if (plaintext[0] !== INNER_KIND_JSON) fail('invalid_inner_kind', 'encrypted record innerKind is not supported')
    const jsonBytes = plaintext.subarray(1)
    const text = validatePlainJsonObject(jsonBytes)
    const value = JSON.parse(text) as Record<string, unknown>
    this.#expectedRecvCounter = this.#expectedRecvCounter + 1n
    return { text, value }
  }

  close(): void {
    if (this.#closed) return
    this.#closed = true
    this.#sendKey.fill(0)
    this.#recvKey.fill(0)
    this.#sendIv.fill(0)
    this.#recvIv.fill(0)
  }
}

export interface HostStaticSignerLike {
  readonly hostPublicKey: string
  readonly hostIdentity?: string
  readonly sign: (message: Uint8Array) => Uint8Array | string
}

export interface HostSecureHandshakeOptions {
  /** deviceId resolved from the authenticated Upgrade Bearer token, never from Flight 1 alone. */
  readonly deviceId: string
  /** Roster DeviceRecord.pubKey (canonical base64url P-256 SPKI) or raw SPKI DER bytes for that exact deviceId. */
  readonly devicePubKey: string | Uint8Array
  /** P-256 host static signing key; mutually exclusive with hostSigner unless both resolve to the same key. */
  readonly hostPrivateKey?: P256PrivateKeyInput
  /** Existing TransportSigner-compatible signer (its sign() returns base64url raw r||s or raw bytes). */
  readonly hostSigner?: HostStaticSignerLike
  /** Deterministic test fixture override; production must omit and use CSPRNG. */
  readonly ephemeralPrivateKey?: Uint8Array
  /** Deterministic test fixture override; production must omit and use CSPRNG. */
  readonly nonceS?: Uint8Array
}

export type HostSecureHandshakeState = 'awaiting-flight1' | 'awaiting-flight3' | 'active' | 'failed'

interface PendingHostSecrets {
  transcriptHash: Buffer
  sessionId: string
  kConfirmC: Buffer
  kConfirmS: Buffer
  kC2S: Buffer
  kS2C: Buffer
  ivC2S: Buffer
  ivS2C: Buffer
}

export class HostSecureHandshake {
  readonly #deviceId: string
  readonly #deviceIdBytes: Buffer
  readonly #deviceSpkiDer: Buffer
  readonly #devicePublicKey: KeyObject
  readonly #hostSpkiDer: Buffer
  readonly #hostIdentity: string
  readonly #hostIdentityDigest: Buffer
  readonly #hostPrivateKey?: KeyObject
  readonly #hostSigner?: HostStaticSignerLike
  #ephemeralScalar: Buffer | null
  readonly #ephemeralPoint: Buffer
  readonly #nonceS: Buffer
  #pending: PendingHostSecrets | null = null
  #activeSessionId: string | undefined
  #state: HostSecureHandshakeState = 'awaiting-flight1'

  constructor(options: HostSecureHandshakeOptions) {
    const device = requireDeviceId(options.deviceId)
    this.#deviceId = device.text
    this.#deviceIdBytes = device.bytes
    const rosterSpki = parseP256Spki(options.devicePubKey)
    this.#deviceSpkiDer = rosterSpki.der
    this.#devicePublicKey = rosterSpki.key

    if (options.hostPrivateKey === undefined && options.hostSigner === undefined) {
      fail('invalid_key', 'host signing key or signer is required')
    }
    let privateKey: KeyObject | undefined
    if (options.hostPrivateKey !== undefined) privateKey = importHostPrivateKey(options.hostPrivateKey)
    let signerSpkiDer: Buffer | undefined
    if (options.hostSigner !== undefined) {
      signerSpkiDer = parseP256Spki(options.hostSigner.hostPublicKey).der
    }
    if (privateKey !== undefined && signerSpkiDer !== undefined) {
      if (!spkiBytesOfPrivateKey(privateKey).equals(signerSpkiDer)) {
        fail('invalid_key', 'hostPrivateKey and hostSigner do not match')
      }
    }
    const initialHostSpki = privateKey !== undefined ? spkiBytesOfPrivateKey(privateKey) : signerSpkiDer!
    const hostSpki = parseP256Spki(initialHostSpki)
    this.#hostSpkiDer = hostSpki.der
    this.#hostIdentityDigest = sha256(hostSpki.der)
    this.#hostIdentity = this.#hostIdentityDigest.toString('base64url')
    if (options.hostSigner?.hostIdentity !== undefined && options.hostSigner.hostIdentity !== this.#hostIdentity) {
      fail('invalid_key', 'hostSigner hostIdentity does not match hostPublicKey')
    }
    if (privateKey !== undefined) this.#hostPrivateKey = privateKey
    if (options.hostSigner !== undefined) this.#hostSigner = options.hostSigner

    let scalar: Buffer
    if (options.ephemeralPrivateKey !== undefined) {
      scalar = requireP256Scalar(options.ephemeralPrivateKey)
    } else {
      const ecdh = createECDH('prime256v1')
      ecdh.generateKeys()
      scalar = requireP256Scalar(ecdh.getPrivateKey())
    }
    this.#ephemeralPoint = p256PublicPointFromScalar(scalar)
    this.#ephemeralScalar = scalar
    if (options.nonceS !== undefined) {
      this.#nonceS = requireBytes32(options.nonceS, 'nonceS')
    } else {
      this.#nonceS = randomBytes(32)
    }
  }

  static fromRosterDevice(
    device: { readonly deviceId: string; readonly pubKey?: string },
    options: Omit<HostSecureHandshakeOptions, 'deviceId' | 'devicePubKey'>,
  ): HostSecureHandshake {
    if (typeof device.pubKey !== 'string' || device.pubKey === '') fail('invalid_key', 'roster device has no devicePubKey')
    return new HostSecureHandshake({ ...options, deviceId: device.deviceId, devicePubKey: device.pubKey })
  }

  get state(): HostSecureHandshakeState {
    return this.#state
  }

  get sessionId(): string | undefined {
    return this.#pending?.sessionId ?? (this.#state === 'active' ? this.#activeSessionId : undefined)
  }

  get hostIdentity(): string {
    return this.#hostIdentity
  }

  get hostPublicKey(): string {
    return this.#hostSpkiDer.toString('base64url')
  }

  receiveFlight1(frame: Uint8Array): Buffer {
    if (this.#state !== 'awaiting-flight1') fail('invalid_state', 'Flight 1 is not accepted in the current handshake state')
    try {
      const flight1 = parseFlight1(frame)
      if (!bytesEqualConstantTime(Buffer.from(flight1.deviceId, 'utf8'), this.#deviceIdBytes)) {
        fail('device_id_mismatch', 'Flight 1 deviceId differs from Bearer-authenticated deviceId')
      }
      const ephemeralScalar = this.#ephemeralScalar
      if (ephemeralScalar === null) fail('invalid_state', 'ephemeral ECDH key is no longer available')
      let z: Buffer
      try {
        z = computeP256EcdhZ(ephemeralScalar, flight1.clientEphPoint)
      } finally {
        ephemeralScalar.fill(0)
        this.#ephemeralScalar = null
      }
      const transcript = computeSecureTranscript({
        hostIdentityDigest: this.#hostIdentityDigest,
        deviceId: this.#deviceId,
        nonceC: flight1.nonceC,
        nonceS: this.#nonceS,
        clientEphPoint: flight1.clientEphPoint,
        hostEphPoint: this.#ephemeralPoint,
        devicePubKeySpki: this.#deviceSpkiDer,
      })
      const keys = deriveSecureSessionKeys(z, flight1.nonceC, this.#nonceS, transcript.transcriptHash)
      z.fill(0)
      keys.prk.fill(0)

      const signatureMessage = serverAuthSigningMessage(transcript.transcriptHash)
      const serverSig = this.#signHost(signatureMessage)
      const hostPublicKey = parseP256Spki(this.#hostSpkiDer).key
      if (!verifyRawEs256(hostPublicKey, signatureMessage, serverSig)) {
        fail('invalid_signature', 'host signer produced an unverifiable ES256 signature')
      }
      const serverConfirm = computeServerConfirm(keys.kConfirmS, transcript.transcriptHash)

      this.#pending = {
        transcriptHash: transcript.transcriptHash,
        sessionId: transcript.sessionId,
        kConfirmC: keys.kConfirmC,
        kConfirmS: keys.kConfirmS,
        kC2S: keys.kC2S,
        kS2C: keys.kS2C,
        ivC2S: keys.ivC2S,
        ivS2C: keys.ivS2C,
      }
      this.#state = 'awaiting-flight3'
      return Buffer.concat([wsecHeader(WSEC_MSG_SERVER_HELLO), this.#nonceS, this.#ephemeralPoint, serverSig, serverConfirm])
    } catch (error) {
      return this.#failAndThrow(error)
    }
  }

  receiveFlight3(frame: Uint8Array): SecureRecordCodec {
    if (this.#state !== 'awaiting-flight3' || this.#pending === null) {
      fail('invalid_state', 'Flight 3 is not accepted in the current handshake state')
    }
    try {
      const flight3 = parseFlight3(frame)
      const transcriptHash = this.#pending.transcriptHash
      const expectedConfirm = computeClientConfirm(this.#pending.kConfirmC, transcriptHash)
      const sigValid = verifyRawEs256(this.#devicePublicKey, clientAuthSigningMessage(transcriptHash), flight3.clientSig)
      const confirmValid = bytesEqualConstantTime(flight3.clientConfirm, expectedConfirm)
      if (!sigValid || !confirmValid) {
        fail(sigValid ? 'confirm_mismatch' : 'invalid_signature', 'Flight 3 authentication failed')
      }
      const pending = this.#pending
      const codec = new SecureRecordCodec({
        role: 'host',
        sessionId: pending.sessionId,
        kC2S: pending.kC2S,
        kS2C: pending.kS2C,
        ivC2S: pending.ivC2S,
        ivS2C: pending.ivS2C,
      })
      this.#activeSessionId = pending.sessionId
      this.#wipePending()
      this.#state = 'active'
      return codec
    } catch (error) {
      return this.#failAndThrow(error)
    }
  }

  abort(): void {
    this.#wipePending()
    if (this.#ephemeralScalar !== null) {
      this.#ephemeralScalar.fill(0)
      this.#ephemeralScalar = null
    }
    if (this.#state !== 'active') this.#state = 'failed'
  }

  #signHost(message: Uint8Array): Buffer {
    if (this.#hostPrivateKey !== undefined) {
      return validateRawEs256Signature(cryptoSign('sha256', message, { key: this.#hostPrivateKey, dsaEncoding: 'ieee-p1363' }))
    }
    if (this.#hostSigner !== undefined) return normalizeSignerOutput(this.#hostSigner.sign(message))
    return fail('invalid_key', 'host signing key is unavailable')
  }

  #wipePending(): void {
    const pending = this.#pending
    if (pending === null) return
    pending.transcriptHash.fill(0)
    pending.kConfirmC.fill(0)
    pending.kConfirmS.fill(0)
    pending.kC2S.fill(0)
    pending.kS2C.fill(0)
    pending.ivC2S.fill(0)
    pending.ivS2C.fill(0)
    this.#pending = null
  }

  #failAndThrow(error: unknown): never {
    this.abort()
    this.#state = 'failed'
    if (error instanceof SecureSessionError) throw error
    return fail('invalid_frame', 'secure handshake failed')
  }
}

export type ActiveInboundInspection =
  | { readonly allowed: true; readonly kind: 'encrypted-record' }
  | {
      readonly allowed: false
      readonly kind: 'text-frame' | 'handshake-frame' | 'plaintext-binary' | 'compressed-or-non-wsec-binary' | 'invalid-record-header'
      readonly closeCode: 1008
    }

/**
 * Classifies inbound WebSocket application messages once secure.session.v1 is Active.
 * WebSocket protocol Ping/Pong/Close control frames are handled below ws message events and must not be passed here.
 * Any `allowed: false` result requires closing the socket with close code 1008 without dispatching payload.
 */
export function inspectActiveInbound(data: Uint8Array | string, isBinary?: boolean): ActiveInboundInspection {
  if (typeof data === 'string' || isBinary === false) {
    return { allowed: false, kind: 'text-frame', closeCode: SECURE_CLOSE_POLICY_VIOLATION }
  }
  const buf = Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  if (buf.length < 4 || !buf.subarray(0, 4).equals(WSEC_MAGIC)) {
    let index = 0
    while (index < buf.length && (buf[index] === 0x20 || buf[index] === 0x09 || buf[index] === 0x0a || buf[index] === 0x0d)) index += 1
    const kind = buf[index] === 0x7b ? 'plaintext-binary' : 'compressed-or-non-wsec-binary'
    return { allowed: false, kind, closeCode: SECURE_CLOSE_POLICY_VIOLATION }
  }
  if (buf.length < 6 || buf[4] !== SECURE_SESSION_VERSION || buf[5] !== WSEC_MSG_ENCRYPTED_RECORD) {
    const msgType = buf[5]
    const kind = buf[4] === SECURE_SESSION_VERSION && (msgType === WSEC_MSG_CLIENT_HELLO || msgType === WSEC_MSG_SERVER_HELLO || msgType === WSEC_MSG_CLIENT_FINISH)
      ? 'handshake-frame'
      : 'invalid-record-header'
    return { allowed: false, kind, closeCode: SECURE_CLOSE_POLICY_VIOLATION }
  }
  if (buf.length < SECURE_RECORD_HEADER_BYTES + 18 || buf.length > SECURE_MAX_RECORD_FRAME_BYTES) {
    return { allowed: false, kind: 'invalid-record-header', closeCode: SECURE_CLOSE_POLICY_VIOLATION }
  }
  const direction = buf[6]
  if (direction !== SECURE_DIRECTION_C2S && direction !== SECURE_DIRECTION_S2C) {
    return { allowed: false, kind: 'invalid-record-header', closeCode: SECURE_CLOSE_POLICY_VIOLATION }
  }
  const bodyLength = buf.readUInt32BE(15)
  if (bodyLength < 18 || bodyLength > SECURE_MAX_RECORD_BODY_BYTES || buf.length !== SECURE_RECORD_HEADER_BYTES + bodyLength) {
    return { allowed: false, kind: 'invalid-record-header', closeCode: SECURE_CLOSE_POLICY_VIOLATION }
  }
  return { allowed: true, kind: 'encrypted-record' }
}

export function isAllowedActiveInbound(data: Uint8Array | string, isBinary?: boolean): boolean {
  return inspectActiveInbound(data, isBinary).allowed
}