import {
  createCipheriv,
  createECDH,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  verify as nodeVerify,
  type KeyObject,
} from 'node:crypto'
import { deflateRawSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import {
  HostSecureHandshake,
  SECURE_CLOSE_POLICY_VIOLATION,
  SECURE_DIRECTION_C2S,
  SECURE_DIRECTION_S2C,
  SECURE_MAX_JSON_BYTES,
  SECURE_MAX_RECORD_BODY_BYTES,
  SECURE_MAX_RECORDS_PER_DIRECTION,
  SecureRecordCodec,
  SecureSessionError,
  buildFlight1,
  buildFlight3,
  buildSecureRecordAad,
  clientAuthSigningMessage,
  computeClientConfirm,
  computeP256EcdhZ,
  computeSecureTranscript,
  deriveSecureSessionKeys,
  inspectActiveInbound,
  isAllowedActiveInbound,
  isValidP256UncompressedPoint,
  p256PublicPointFromScalar,
  p256SpkiBase64UrlFromScalar,
  parseFlight1,
  parseFlight2,
  parseFlight3,
  secureRecordNonce,
  verifyServerFlight2,
  type SecureSessionErrorCode,
} from '../src/core/secure-session.ts'

// Mirrors docs/transport-secure-v1-vectors.json in the whale repository so bridge CI needs no sibling checkout.
const V = {
  "format": "whale.transport-secure-v1-vectors",
  "version": 1,
  "contract": "secure.session.v1",
  "notes": [
    "Test-only fixed scalars and nonces. Never use them for production keys or nonces.",
    "All *Hex fields are lowercase hex strings. Base64URL values omit padding. counters are decimal strings for uint64 portability.",
    "HKDF-SHA256 info = ASCII(label) || transcriptHash(32B raw), with NO newline in HKDF labels; outputs use RFC 5869 block T(1).",
    "Signatures are ECDSA-SHA256 (single hash of M_S/M_C message bytes) encoded as 64-byte raw r||s, never DER. Sample signatures are verifiable but non-deterministic.",
    "AEAD plaintext = 0x01 || UTF-8 JSON; nonce12 = ivDirection XOR (0x00000000 || uint64be(counter)); wire body = ciphertext || tag16 (no nonce prefix)."
  ],
  "scalarsHex": {
    "skHostStatic": "81ceb83b53a11b00abb174dc5b7e16346fb64e26d13e96ecedcc22e3cf707468",
    "skClientStatic": "316a00a1adb12046b50647115e51aeea0dda064e48714ba8fb6ac445f0abe4a2",
    "eC": "fa9cb2c421b9f22b6b03a7ef0993a858e57bf1166aa26937e70fffa4aaeddaa3",
    "eS": "76ec6d68efee9dfe5b9c0e4126c08590ec3c23c02cd52ba341706ed7f0e9837d"
  },
  "publicKeys": {
    "hostSPKIDERHex": "3059301306072a8648ce3d020106082a8648ce3d03010703420004726a85376658419cbe8e90dcf5bc2c66921f58389c817259ed2707ba88a7aafc580e318f7ccb3ba61f4096b61bb4e59ba1112f9a00ff9274ef560cd6db684edc",
    "hostPublicKeyBase64Url": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcmqFN2ZYQZy-jpDc9bwsZpIfWDicgXJZ7ScHuoinqvxYDjGPfMs7ph9AlrYbtOWboREvmgD_knTvVgzW22hO3A",
    "hostIdentity": "sftQ3itLM26qNXGS1kLfNnPUD9qC65aWj9Zi7BaePQw",
    "hostIdentityDigestHex": "b1fb50de2b4b336eaa357192d642df3673d40fda82eb96968fd662ec169e3d0c",
    "deviceSPKIDERHex": "3059301306072a8648ce3d020106082a8648ce3d03010703420004b80ada0adf2462368ec7300853da2fc13d3787cdffd3461256b1901f1242dd9cad752da33944171891efc084a44dc556faa3ca8b9fbd57b5a31837c53a07e952",
    "devicePublicKeyBase64Url": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuAraCt8kYjaOxzAIU9ovwT03h83_00YSVrGQHxJC3ZytdS2jOUQXGJHvwISkTcVW-qPKi5-9V7WjGDfFOgfpUg",
    "clientEphPointHex": "048d9558e613519b050659dd4c22b7602fbb3293ece6764f479e84cb27087de7485b483a859816e91d083431a46aad92a46a64937363408eea2dfc148faa329e73",
    "hostEphPointHex": "04dd2a6c7876da74774e9fab26135c48baf80191cb53e8f5ce0380dd56501bf0d0b3e9971c3a5473a50b334e30d6125674ce00402acd7c4ed7ca3dcc5e35ee9291"
  },
  "handshakeInputs": {
    "deviceId": "dev_A1b2C3d4E5f6G7h8",
    "deviceIdUtf8Hex": "6465765f41316232433364344535663647376838",
    "nonceCHex": "24c352afc6336c002970d044cb6e595524f96c88229c703bbd3a8f15be7a390c",
    "nonceSHex": "78430c823fe9d943e8c1f46cea32ee1a04b22e2bd49511cf0d8f2c1eb7588b1d"
  },
  "ecdh": {
    "zHex": "e9cecc99a66e1c36cbfb249c30c521bddffb492073548df609b6a9cf3777126f"
  },
  "transcript": {
    "bytesHex": "5768616c6553656375726553657373696f6e5472616e73637269707456310a01b1fb50de2b4b336eaa357192d642df3673d40fda82eb96968fd662ec169e3d0c00146465765f4131623243336434453566364737683824c352afc6336c002970d044cb6e595524f96c88229c703bbd3a8f15be7a390c78430c823fe9d943e8c1f46cea32ee1a04b22e2bd49511cf0d8f2c1eb7588b1d048d9558e613519b050659dd4c22b7602fbb3293ece6764f479e84cb27087de7485b483a859816e91d083431a46aad92a46a64937363408eea2dfc148faa329e7304dd2a6c7876da74774e9fab26135c48baf80191cb53e8f5ce0380dd56501bf0d0b3e9971c3a5473a50b334e30d6125674ce00402acd7c4ed7ca3dcc5e35ee9291541dc1c06da8803627723b15e09d1267d4b878e1b34ccfa74923be440f94e255",
    "byteLength": 312,
    "hashHex": "8a6910c64a9571dbc2d0f3e997aa72f007f313d2b7b8de489125cd896652ff03",
    "hashBase64Url": "imkQxkqVcdvC0PPpl6py8AfzE9K3uN5IkSXNiWZS_wM",
    "sessionId": "Qh29YJk5Tcu22mHH1t_5uxV4sXphoypNe1vZ3u_Ush0"
  },
  "hkdf": {
    "saltHex": "dc643fe4e5c744ac65919e9ecf5efada1c2b533430045a419394f7fcb4fc6523",
    "prkHex": "e30b44bff2e852787f0ef3cace81cf4921ddddeddc6a117ecfec78a328649498",
    "kConfirmCHex": "c4137eaaafe8af3bf996e37872e31dcc4381b175e7e4aa7273018449552d9151",
    "kConfirmSHex": "5ad2d1355ff0520e3aa7dce6eb0a9a7f710cd299071c72775782e0c8ed2a39b7",
    "kC2SHex": "74c5df0bdaa3c13ee0fc4a17eaac419e0694da565198823bb5961fef94bafac2",
    "kS2CHex": "887d401abc3e568c9cf7f97aab53c19ac57be5e175b6dd86a324910f272d0d65",
    "ivC2SHex": "94b834ffc406e4324782995e",
    "ivS2CHex": "4b646a90cea96beed3b3fa41"
  },
  "auth": {
    "serverMessageHex": "5768616c655365637572655365727665724175746856310a8a6910c64a9571dbc2d0f3e997aa72f007f313d2b7b8de489125cd896652ff03",
    "clientMessageHex": "5768616c65536563757265436c69656e744175746856310a8a6910c64a9571dbc2d0f3e997aa72f007f313d2b7b8de489125cd896652ff03",
    "serverConfirmHex": "cafe3746695a4f1a634d576323c8bc25ac4989ad5df80d2ca91cd50ecba2b43b",
    "clientConfirmHex": "9555e0ab602422b8fee33b49b416de4a4ae7663cba334efac0db066642e31812"
  },
  "handshakeFrames": {
    "flight1Hex": "57534543010100146465765f4131623243336434453566364737683824c352afc6336c002970d044cb6e595524f96c88229c703bbd3a8f15be7a390c048d9558e613519b050659dd4c22b7602fbb3293ece6764f479e84cb27087de7485b483a859816e91d083431a46aad92a46a64937363408eea2dfc148faa329e73",
    "flight2SampleHex": "57534543010278430c823fe9d943e8c1f46cea32ee1a04b22e2bd49511cf0d8f2c1eb7588b1d04dd2a6c7876da74774e9fab26135c48baf80191cb53e8f5ce0380dd56501bf0d0b3e9971c3a5473a50b334e30d6125674ce00402acd7c4ed7ca3dcc5e35ee929120e97478c7abb36a062c52bf1779302feb4831ae35f7e679f55a063a0667119cad2eaa5ea87b0d57ca4652b0eb980021c281ba9748933d19d67f0b72e1e01ed8cafe3746695a4f1a634d576323c8bc25ac4989ad5df80d2ca91cd50ecba2b43b",
    "flight3SampleHex": "575345430103e809237be61a280e304e7943e6a1359e2d1bbeb8fe8bfe6e379d9275682d584726638272c8af172e07a63e80646d25d0bb34f526288810679db7d21a183fcb509555e0ab602422b8fee33b49b416de4a4ae7663cba334efac0db066642e31812"
  },
  "aead": [
    {
      "name": "c2s-counter-1-req",
      "direction": "c2s",
      "directionByte": 1,
      "counter": "1",
      "counterHex16": "0000000000000001",
      "keyHex": "74c5df0bdaa3c13ee0fc4a17eaac419e0694da565198823bb5961fef94bafac2",
      "ivBaseHex": "94b834ffc406e4324782995e",
      "nonceHex": "94b834ffc406e4324782995f",
      "aadHex": "5768616c6553656375726541414476310a002b51683239594a6b3554637532326d484831745f3575785634735870686f79704e6531765a33755f55736830010000000000000001",
      "jsonUtf8": "{\"t\":\"req\",\"id\":1,\"m\":\"session.list\",\"p\":{}}",
      "jsonUtf8Hex": "7b2274223a22726571222c226964223a312c226d223a2273657373696f6e2e6c697374222c2270223a7b7d7d",
      "plaintextHex": "017b2274223a22726571222c226964223a312c226d223a2273657373696f6e2e6c697374222c2270223a7b7d7d",
      "ciphertextHex": "b94d30aed482014626fa12f5ce8d45a32471d2b64ab82d01274807c9c1702d5172ec935d96bfd9cbc4deccedd9",
      "tagHex": "cd913cdcd901ecd08e7b586b7a0b46dc",
      "bodyHex": "b94d30aed482014626fa12f5ce8d45a32471d2b64ab82d01274807c9c1702d5172ec935d96bfd9cbc4deccedd9cd913cdcd901ecd08e7b586b7a0b46dc",
      "frameHex": "5753454301100100000000000000010000003db94d30aed482014626fa12f5ce8d45a32471d2b64ab82d01274807c9c1702d5172ec935d96bfd9cbc4deccedd9cd913cdcd901ecd08e7b586b7a0b46dc"
    },
    {
      "name": "c2s-counter-2-ping",
      "direction": "c2s",
      "directionByte": 1,
      "counter": "2",
      "counterHex16": "0000000000000002",
      "keyHex": "74c5df0bdaa3c13ee0fc4a17eaac419e0694da565198823bb5961fef94bafac2",
      "ivBaseHex": "94b834ffc406e4324782995e",
      "nonceHex": "94b834ffc406e4324782995c",
      "aadHex": "5768616c6553656375726541414476310a002b51683239594a6b3554637532326d484831745f3575785634735870686f79704e6531765a33755f55736830010000000000000002",
      "jsonUtf8": "{\"t\":\"ping\",\"ts\":1798272000000}",
      "jsonUtf8Hex": "7b2274223a2270696e67222c227473223a313739383237323030303030307d",
      "plaintextHex": "017b2274223a2270696e67222c227473223a313739383237323030303030307d",
      "ciphertextHex": "ecb85eec4ec4860cafcde9e21b796055fc72c5aba70b7f201425b460c781fa4f",
      "tagHex": "48f373a75d2b9a312e56a6243958c4fa",
      "bodyHex": "ecb85eec4ec4860cafcde9e21b796055fc72c5aba70b7f201425b460c781fa4f48f373a75d2b9a312e56a6243958c4fa",
      "frameHex": "57534543011001000000000000000200000030ecb85eec4ec4860cafcde9e21b796055fc72c5aba70b7f201425b460c781fa4f48f373a75d2b9a312e56a6243958c4fa"
    },
    {
      "name": "s2c-counter-1-res",
      "direction": "s2c",
      "directionByte": 2,
      "counter": "1",
      "counterHex16": "0000000000000001",
      "keyHex": "887d401abc3e568c9cf7f97aab53c19ac57be5e175b6dd86a324910f272d0d65",
      "ivBaseHex": "4b646a90cea96beed3b3fa41",
      "nonceHex": "4b646a90cea96beed3b3fa40",
      "aadHex": "5768616c6553656375726541414476310a002b51683239594a6b3554637532326d484831745f3575785634735870686f79704e6531765a33755f55736830020000000000000001",
      "jsonUtf8": "{\"t\":\"res\",\"id\":1,\"ok\":true,\"r\":{\"sessions\":[]}}",
      "jsonUtf8Hex": "7b2274223a22726573222c226964223a312c226f6b223a747275652c2272223a7b2273657373696f6e73223a5b5d7d7d",
      "plaintextHex": "017b2274223a22726573222c226964223a312c226f6b223a747275652c2272223a7b2273657373696f6e73223a5b5d7d7d",
      "ciphertextHex": "c6e1d6fc871a28f93a287b5645084e4b879b598f4f6da7862ef45aacaea3b72c5ee327a312da0c35e7893807f74d2019ca",
      "tagHex": "152a039f46fa14c7e9aac6f1c12d1d34",
      "bodyHex": "c6e1d6fc871a28f93a287b5645084e4b879b598f4f6da7862ef45aacaea3b72c5ee327a312da0c35e7893807f74d2019ca152a039f46fa14c7e9aac6f1c12d1d34",
      "frameHex": "57534543011002000000000000000100000041c6e1d6fc871a28f93a287b5645084e4b879b598f4f6da7862ef45aacaea3b72c5ee327a312da0c35e7893807f74d2019ca152a039f46fa14c7e9aac6f1c12d1d34"
    },
    {
      "name": "c2s-counter-42-utf8",
      "note": "Nonce/AAD arithmetic vector at counter 42; sequential stream tests start at counter 1.",
      "direction": "c2s",
      "directionByte": 1,
      "counter": "42",
      "counterHex16": "000000000000002a",
      "keyHex": "74c5df0bdaa3c13ee0fc4a17eaac419e0694da565198823bb5961fef94bafac2",
      "ivBaseHex": "94b834ffc406e4324782995e",
      "nonceHex": "94b834ffc406e43247829974",
      "aadHex": "5768616c6553656375726541414476310a002b51683239594a6b3554637532326d484831745f3575785634735870686f79704e6531765a33755f5573683001000000000000002a",
      "jsonUtf8": "{\"t\":\"req\",\"id\":2,\"m\":\"session.prompt\",\"p\":{\"text\":\"鲸鱼安全会话\u{1f40b}\"}}",
      "jsonUtf8Hex": "7b2274223a22726571222c226964223a322c226d223a2273657373696f6e2e70726f6d7074222c2270223a7b2274657874223a22e9b2b8e9b1bce5ae89e585a8e4bc9ae8af9df09f908b227d7d",
      "plaintextHex": "017b2274223a22726571222c226964223a322c226d223a2273657373696f6e2e70726f6d7074222c2270223a7b2274657874223a22e9b2b8e9b1bce5ae89e585a8e4bc9ae8af9df09f908b227d7d",
      "ciphertextHex": "d282f8fda6c8a3e25276aab3a3d0b3fd3af142803eb0ca9a09593460ff4a4cfb2c9e32c7f6edb288999043cba384cb51a8a997cefde84aadb175a306dabd2c9dbe87dfae96149e2f2b6d03c0d97b",
      "tagHex": "6d8a85d442dda05b3eb61b7f43d8f6e2",
      "bodyHex": "d282f8fda6c8a3e25276aab3a3d0b3fd3af142803eb0ca9a09593460ff4a4cfb2c9e32c7f6edb288999043cba384cb51a8a997cefde84aadb175a306dabd2c9dbe87dfae96149e2f2b6d03c0d97b6d8a85d442dda05b3eb61b7f43d8f6e2",
      "frameHex": "57534543011001000000000000002a0000005ed282f8fda6c8a3e25276aab3a3d0b3fd3af142803eb0ca9a09593460ff4a4cfb2c9e32c7f6edb288999043cba384cb51a8a997cefde84aadb175a306dabd2c9dbe87dfae96149e2f2b6d03c0d97b6d8a85d442dda05b3eb61b7f43d8f6e2"
    }
  ],
  "negative": {
    "compressedPrefixPointHex": "0200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "infinityPrefixPointHex": "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "offCurvePointHex": "04dd2a6c7876da74774e9fab26135c48baf80191cb53e8f5ce0380dd56501bf0d0b3e9971c3a5473a50b334e30d6125674ce00402acd7c4ed7ca3dcc5e35ee9290",
    "xCoordinateEqualsPPointHex": "04ffffffff00000001000000000000000000000000ffffffffffffffffffffffffb3e9971c3a5473a50b334e30d6125674ce00402acd7c4ed7ca3dcc5e35ee9291",
    "wrongDeviceId": "dev_wrong_bearer_device",
    "badClientConfirmFlight3Hex": "575345430103e809237be61a280e304e7943e6a1359e2d1bbeb8fe8bfe6e379d9275682d584726638272c8af172e07a63e80646d25d0bb34f526288810679db7d21a183fcb509555e0ab602422b8fee33b49b416de4a4ae7663cba334efac0db066642e31892"
  }
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex')
const buf = (text: string): Buffer => Buffer.from(text, 'hex')

function privateKeyFromScalarHex(scalarHex: string): KeyObject {
  const scalar = buf(scalarHex)
  const point = p256PublicPointFromScalar(scalar)
  return createPrivateKey({
    format: 'jwk',
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: scalar.toString('base64url'),
      x: point.subarray(1, 33).toString('base64url'),
      y: point.subarray(33, 65).toString('base64url'),
    },
  })
}

const clientStaticKey = (): KeyObject => privateKeyFromScalarHex(V.scalarsHex.skClientStatic)

function signRaw(privateKey: KeyObject, message: Uint8Array): Buffer {
  return cryptoSign('sha256', message, { key: privateKey, dsaEncoding: 'ieee-p1363' })
}

function makeHandshake(overrides: Partial<ConstructorParameters<typeof HostSecureHandshake>[0]> = {}): HostSecureHandshake {
  return new HostSecureHandshake({
    deviceId: V.handshakeInputs.deviceId,
    devicePubKey: V.publicKeys.devicePublicKeyBase64Url,
    hostPrivateKey: buf(V.scalarsHex.skHostStatic),
    ephemeralPrivateKey: buf(V.scalarsHex.eS),
    nonceS: buf(V.handshakeInputs.nonceSHex),
    ...overrides,
  })
}

function validFlight1(deviceId = V.handshakeInputs.deviceId): Buffer {
  return buildFlight1({
    deviceId,
    nonceC: buf(V.handshakeInputs.nonceCHex),
    clientEphPoint: buf(V.publicKeys.clientEphPointHex),
  })
}

interface ClientFlightContext {
  readonly keys: ReturnType<typeof deriveSecureSessionKeys>
  readonly transcriptHash: Buffer
  readonly sessionId: string
  readonly flight3: Buffer
}

function completeClientFlight(
  host: HostSecureHandshake,
  flight1 = validFlight1(),
  clientKey: KeyObject = clientStaticKey(),
  devicePubKeySpki: Uint8Array = buf(V.publicKeys.deviceSPKIDERHex),
): ClientFlightContext {
  const flight2 = parseFlight2(host.receiveFlight1(flight1))
  const z = computeP256EcdhZ(buf(V.scalarsHex.eC), flight2.hostEphPoint)
  const transcript = computeSecureTranscript({
    hostIdentityDigest: buf(V.publicKeys.hostIdentityDigestHex),
    deviceId: V.handshakeInputs.deviceId,
    nonceC: buf(V.handshakeInputs.nonceCHex),
    nonceS: flight2.nonceS,
    clientEphPoint: buf(V.publicKeys.clientEphPointHex),
    hostEphPoint: flight2.hostEphPoint,
    devicePubKeySpki,
  })
  const keys = deriveSecureSessionKeys(z, buf(V.handshakeInputs.nonceCHex), flight2.nonceS, transcript.transcriptHash)
  verifyServerFlight2(hostFlight2Bytes(flight2), {
    hostPublicKey: V.publicKeys.hostPublicKeyBase64Url,
    expectedHostIdentity: V.publicKeys.hostIdentity,
    transcriptHash: transcript.transcriptHash,
    kConfirmS: keys.kConfirmS,
  })
  const clientSig = signRaw(clientKey, clientAuthSigningMessage(transcript.transcriptHash))
  const clientConfirm = computeClientConfirm(keys.kConfirmC, transcript.transcriptHash)
  return {
    keys,
    transcriptHash: transcript.transcriptHash,
    sessionId: transcript.sessionId,
    flight3: buildFlight3({ clientSig, clientConfirm }),
  }
}

function hostFlight2Bytes(flight2: ReturnType<typeof parseFlight2>): Buffer {
  return Buffer.concat([Buffer.from('WSEC'), Buffer.from([1, 2]), flight2.nonceS, flight2.hostEphPoint, flight2.serverSig, flight2.serverConfirm])
}

function activeHostAndClient(): { host: HostSecureHandshake; hostCodec: SecureRecordCodec; clientCodec: SecureRecordCodec } {
  const host = makeHandshake()
  const context = completeClientFlight(host)
  const hostCodec = host.receiveFlight3(context.flight3)
  const clientCodec = new SecureRecordCodec({ role: 'client', sessionId: context.sessionId, ...context.keys })
  return { host, hostCodec, clientCodec }
}

function expectSecureError(action: () => unknown, code?: SecureSessionErrorCode): SecureSessionError {
  let caught: unknown
  try {
    action()
  } catch (error) {
    caught = error
  }
  expect(caught).toBeInstanceOf(SecureSessionError)
  const error = caught as SecureSessionError
  if (code !== undefined) expect(error.code).toBe(code)
  expect(error.closeCode).toBe(SECURE_CLOSE_POLICY_VIOLATION)
  expect(error.closeCode).toBe(1008)
  return error
}

function sealRawPlaintext(params: {
  key: Buffer
  iv: Buffer
  sessionId: string
  direction: number
  counter: bigint
  plaintext: Buffer
}): Buffer {
  const nonce = secureRecordNonce(params.iv, params.counter)
  const aad = buildSecureRecordAad(params.sessionId, params.direction, params.counter)
  const cipher = createCipheriv('aes-256-gcm', params.key, nonce, { authTagLength: 16 })
  cipher.setAAD(aad)
  const body = Buffer.concat([cipher.update(params.plaintext), cipher.final(), cipher.getAuthTag()])
  const header = Buffer.alloc(19)
  Buffer.from('WSEC').copy(header, 0)
  header[4] = 1
  header[5] = 0x10
  header[6] = params.direction
  header.writeBigUInt64BE(params.counter, 7)
  header.writeUInt32BE(body.length, 15)
  return Buffer.concat([header, body])
}

describe('secure.session.v1 fixed cross-platform vectors', () => {
  it('user matches scalars, SEC1 public points, SPKI DER, hostIdentity and ECDH Z', () => {
    // Given the fixed P-256 scalar and public-key vectors
    // When deriving SEC1 points, SPKI DER, hostIdentity and ECDH shared secret
    // Then every derived value equals the cross-platform vector
    expect(p256PublicPointFromScalar(buf(V.scalarsHex.eC))).toEqual(buf(V.publicKeys.clientEphPointHex))
    expect(p256PublicPointFromScalar(buf(V.scalarsHex.eS))).toEqual(buf(V.publicKeys.hostEphPointHex))
    expect(p256SpkiBase64UrlFromScalar(buf(V.scalarsHex.skHostStatic))).toBe(V.publicKeys.hostPublicKeyBase64Url)
    expect(p256SpkiBase64UrlFromScalar(buf(V.scalarsHex.skClientStatic))).toBe(V.publicKeys.devicePublicKeyBase64Url)
    const hostSpkiDer = Buffer.from(createPublicKey(privateKeyFromScalarHex(V.scalarsHex.skHostStatic)).export({ format: 'der', type: 'spki' }))
    expect(hex(hostSpkiDer)).toBe(V.publicKeys.hostSPKIDERHex)
    expect(createHash('sha256').update(hostSpkiDer).digest('base64url')).toBe(V.publicKeys.hostIdentity)
    expect(hex(createHash('sha256').update(hostSpkiDer).digest())).toBe(V.publicKeys.hostIdentityDigestHex)
    const zFromClient = computeP256EcdhZ(buf(V.scalarsHex.eC), buf(V.publicKeys.hostEphPointHex))
    const zFromHost = computeP256EcdhZ(buf(V.scalarsHex.eS), buf(V.publicKeys.clientEphPointHex))
    expect(zFromClient.length).toBe(32)
    expect(zFromClient).toEqual(zFromHost)
    expect(hex(zFromClient)).toBe(V.ecdh.zHex)
  })

  it('user rejects non-curve, infinity, compressed, out-of-field and non-65B SEC1 encodings', () => {
    // Given a valid uncompressed P-256 point and malformed point encodings
    // When checking each candidate with isValidP256UncompressedPoint
    // Then only the exact 65-byte uncompressed curve point is accepted
    const point = buf(V.publicKeys.clientEphPointHex)
    expect(isValidP256UncompressedPoint(point)).toBe(true)
    expect(isValidP256UncompressedPoint(buf(V.negative.compressedPrefixPointHex))).toBe(false)
    expect(isValidP256UncompressedPoint(buf(V.negative.infinityPrefixPointHex))).toBe(false)
    expect(isValidP256UncompressedPoint(buf(V.negative.offCurvePointHex))).toBe(false)
    expect(isValidP256UncompressedPoint(buf(V.negative.xCoordinateEqualsPPointHex))).toBe(false)
    const compressedPrefix = Buffer.from(point); compressedPrefix[0] = 0x03
    expect(isValidP256UncompressedPoint(compressedPrefix)).toBe(false)
    expect(isValidP256UncompressedPoint(point.subarray(0, 64))).toBe(false)
    expect(isValidP256UncompressedPoint(Buffer.concat([point, Buffer.from([0])]))).toBe(false)
  })

  it('user matches transcript bytes/hash, sessionId and all six HKDF outputs', () => {
    // Given fixed transcript inputs and ECDH secret from the vectors
    // When computing the secure transcript and deriving HKDF session keys
    // Then transcript hash, sessionId and every HKDF output match the vectors and directions differ
    const transcript = computeSecureTranscript({
      hostIdentityDigest: buf(V.publicKeys.hostIdentityDigestHex),
      deviceId: V.handshakeInputs.deviceId,
      nonceC: buf(V.handshakeInputs.nonceCHex),
      nonceS: buf(V.handshakeInputs.nonceSHex),
      clientEphPoint: buf(V.publicKeys.clientEphPointHex),
      hostEphPoint: buf(V.publicKeys.hostEphPointHex),
      devicePubKeySpki: buf(V.publicKeys.deviceSPKIDERHex),
    })
    expect(transcript.transcriptBytes.length).toBe(V.transcript.byteLength)
    expect(hex(transcript.transcriptBytes)).toBe(V.transcript.bytesHex)
    expect(hex(transcript.transcriptHash)).toBe(V.transcript.hashHex)
    expect(transcript.sessionId).toBe(V.transcript.sessionId)
    expect(transcript.sessionId.length).toBe(43)

    const keys = deriveSecureSessionKeys(buf(V.ecdh.zHex), buf(V.handshakeInputs.nonceCHex), buf(V.handshakeInputs.nonceSHex), transcript.transcriptHash)
    expect(hex(keys.salt)).toBe(V.hkdf.saltHex)
    expect(hex(keys.prk)).toBe(V.hkdf.prkHex)
    expect(hex(keys.kConfirmC)).toBe(V.hkdf.kConfirmCHex)
    expect(hex(keys.kConfirmS)).toBe(V.hkdf.kConfirmSHex)
    expect(hex(keys.kC2S)).toBe(V.hkdf.kC2SHex)
    expect(hex(keys.kS2C)).toBe(V.hkdf.kS2CHex)
    expect(hex(keys.ivC2S)).toBe(V.hkdf.ivC2SHex)
    expect(hex(keys.ivS2C)).toBe(V.hkdf.ivS2CHex)
    expect(keys.kC2S.equals(keys.kS2C)).toBe(false)
    expect(keys.ivC2S.equals(keys.ivS2C)).toBe(false)
  })

  it('user builds verifiable Flight 2 and Flight 3 with exact confirms and single-hash M_S/M_C signatures', () => {
    // Given a host handshake seeded with the vector ephemeral key and nonceS
    // When processing Flight 1, verifying Flight 2 and completing Flight 3
    // Then flights, confirms and signatures match vectors and host enters Active at counter 1
    expect(hex(validFlight1())).toBe(V.handshakeFrames.flight1Hex)
    const host = makeHandshake()
    const flight2 = host.receiveFlight1(Buffer.from(V.handshakeFrames.flight1Hex, 'hex'))
    expect(flight2.length).toBe(199)
    const parsed2 = parseFlight2(flight2)
    expect(hex(parsed2.nonceS)).toBe(V.handshakeInputs.nonceSHex)
    expect(hex(parsed2.hostEphPoint)).toBe(V.publicKeys.hostEphPointHex)
    expect(hex(parsed2.serverConfirm)).toBe(V.auth.serverConfirmHex)
    const hostSpki = createPublicKey(privateKeyFromScalarHex(V.scalarsHex.skHostStatic))
    expect(hostSpki.export({ format: 'der', type: 'spki' }).toString('hex')).toBe(V.publicKeys.hostSPKIDERHex)

    const transcriptHash = buf(V.transcript.hashHex)
    const keys = deriveSecureSessionKeys(buf(V.ecdh.zHex), buf(V.handshakeInputs.nonceCHex), buf(V.handshakeInputs.nonceSHex), transcriptHash)
    verifyServerFlight2(flight2, {
      hostPublicKey: V.publicKeys.hostPublicKeyBase64Url,
      expectedHostIdentity: V.publicKeys.hostIdentity,
      transcriptHash,
      kConfirmS: keys.kConfirmS,
    })
    const clientSig = signRaw(clientStaticKey(), clientAuthSigningMessage(transcriptHash))
    expect(clientSig.length).toBe(64)
    const flight3 = buildFlight3({ clientSig, clientConfirm: computeClientConfirm(keys.kConfirmC, transcriptHash) })
    expect(flight3.length).toBe(102)
    expect(hex(computeClientConfirm(keys.kConfirmC, transcriptHash))).toBe(V.auth.clientConfirmHex)
    expect(hex(clientAuthSigningMessage(transcriptHash))).toBe(V.auth.clientMessageHex)
    const codec = host.receiveFlight3(flight3)
    expect(host.state).toBe('active')
    expect(host.sessionId).toBe(V.transcript.sessionId)
    expect(codec.sessionId).toBe(V.transcript.sessionId)
    expect(codec.expectedRecvCounter).toBe(1n)
    expect(codec.nextSendCounter).toBe(1n)
  })

  it('user verifies sample flight signatures and produces exact AES-256-GCM vectors', () => {
    // Given sample Flight 2/3 frames and the AEAD plaintext/ciphertext vectors
    // When verifying raw P-1363 signatures and sealing/opening each vector record
    // Then signatures, confirms and frame hex match and round-trip payloads equal
    const sample2 = buf(V.handshakeFrames.flight2SampleHex)
    const sample3 = buf(V.handshakeFrames.flight3SampleHex)
    const hostKey = createPublicKey(privateKeyFromScalarHex(V.scalarsHex.skHostStatic))
    const clientKey = createPublicKey(clientStaticKey())
    const p2 = parseFlight2(sample2)
    const p3 = parseFlight3(sample3)
    expect(p2.serverSig.length).toBe(64)
    expect(p3.clientSig.length).toBe(64)
    expect(verifyRawForVector(hostKey, p2.serverSig, buf(V.auth.serverMessageHex))).toBe(true)
    expect(verifyRawForVector(clientKey, p3.clientSig, buf(V.auth.clientMessageHex))).toBe(true)
    expect(hex(p2.serverConfirm)).toBe(V.auth.serverConfirmHex)
    expect(hex(p3.clientConfirm)).toBe(V.auth.clientConfirmHex)

    for (const vector of V.aead) {
      const role = vector.direction === 'c2s' ? 'client' : 'host'
      const sender = new SecureRecordCodec({
        role,
        sessionId: V.transcript.sessionId,
        kC2S: buf(V.hkdf.kC2SHex),
        kS2C: buf(V.hkdf.kS2CHex),
        ivC2S: buf(V.hkdf.ivC2SHex),
        ivS2C: buf(V.hkdf.ivS2CHex),
        initialSendCounter: BigInt(vector.counter),
      })
      expect(hex(sender.sealJSONText(vector.jsonUtf8))).toBe(vector.frameHex)

      const receiverRole = vector.direction === 'c2s' ? 'host' : 'client'
      const receiver = new SecureRecordCodec({
        role: receiverRole,
        sessionId: V.transcript.sessionId,
        kC2S: buf(V.hkdf.kC2SHex),
        kS2C: buf(V.hkdf.kS2CHex),
        ivC2S: buf(V.hkdf.ivC2SHex),
        ivS2C: buf(V.hkdf.ivS2CHex),
        initialRecvCounter: BigInt(vector.counter),
      })
      expect(receiver.open(buf(vector.frameHex))).toEqual(JSON.parse(vector.jsonUtf8))
      const textReceiver = new SecureRecordCodec({
        role: receiverRole,
        sessionId: V.transcript.sessionId,
        kC2S: buf(V.hkdf.kC2SHex),
        kS2C: buf(V.hkdf.kS2CHex),
        ivC2S: buf(V.hkdf.ivC2SHex),
        ivS2C: buf(V.hkdf.ivS2CHex),
        initialRecvCounter: BigInt(vector.counter),
      })
      expect(textReceiver.openText(buf(vector.frameHex))).toBe(vector.jsonUtf8)
    }
  })

  it('user computes nonce and AAD layout byte-for-byte', () => {
    // Given AEAD vector 3 with its IV base, counter, sessionId and direction
    // When building the record nonce and AAD
    // Then nonce and AAD hex match and AAD label and sessionId length have exact offsets
    const vector = V.aead[3]!
    const nonce = secureRecordNonce(buf(vector.ivBaseHex), BigInt(vector.counter))
    const aad = buildSecureRecordAad(V.transcript.sessionId, vector.directionByte, BigInt(vector.counter))
    expect(hex(nonce)).toBe(vector.nonceHex)
    expect(hex(aad)).toBe(vector.aadHex)
    expect(aad.subarray(0, 17).toString('ascii')).toBe('WhaleSecureAADv1\n')
    expect(aad.readUInt16BE(17)).toBe(43)
  })
})

function verifyRawForVector(key: KeyObject, sig: Uint8Array, message: Uint8Array): boolean {
  return nodeVerify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, sig)
}

describe('HostSecureHandshake trust anchors, roster binding and state machine', () => {
  it('operator accepts a TransportSigner-compatible signer and DeviceRoster.fromRosterDevice', () => {
    // Given a TransportSigner-shaped host signer and roster entry with matching pubKey
    // When creating a handshake via fromRosterDevice and completing the three flights
    // Then host becomes Active and client opens a sealed host ping
    const hostPriv = privateKeyFromScalarHex(V.scalarsHex.skHostStatic)
    const signer = {
      hostPublicKey: V.publicKeys.hostPublicKeyBase64Url,
      hostIdentity: V.publicKeys.hostIdentity,
      sign: (message: Uint8Array): string => signRaw(hostPriv, message).toString('base64url'),
    }
    const host = HostSecureHandshake.fromRosterDevice(
      { deviceId: V.handshakeInputs.deviceId, pubKey: V.publicKeys.devicePublicKeyBase64Url },
      { hostSigner: signer, ephemeralPrivateKey: buf(V.scalarsHex.eS), nonceS: buf(V.handshakeInputs.nonceSHex) },
    )
    const context = completeClientFlight(host)
    const codec = host.receiveFlight3(context.flight3)
    const clientCodec = new SecureRecordCodec({ role: 'client', sessionId: context.sessionId, ...context.keys })
    expect(clientCodec.open(codec.sealJSON({ t: 'ping', ts: 1 }))).toEqual({ t: 'ping', ts: 1 })
  })

  it('operator rejects missing roster devicePubKey and mismatched signer identity', () => {
    // Given a roster device without pubKey and a signer with mismatched hostIdentity
    // When constructing HostSecureHandshake from those inputs
    // Then both constructions throw before any handshake starts
    expect(() => HostSecureHandshake.fromRosterDevice(
      { deviceId: V.handshakeInputs.deviceId },
      { hostPrivateKey: buf(V.scalarsHex.skHostStatic) },
    )).toThrow()
    expect(() => makeHandshake({
      hostSigner: {
        hostPublicKey: V.publicKeys.hostPublicKeyBase64Url,
        hostIdentity: 'A'.repeat(43),
        sign: (message: Uint8Array) => signRaw(privateKeyFromScalarHex(V.scalarsHex.skHostStatic), message),
      },
    })).toThrow()
  })

  it('operator rejects Flight 1 deviceId different from authenticated Bearer deviceId and fails closed', () => {
    // Given a host handshake bound to authenticated device dev_bearer_authenticated_id
    // When receiving Flight 1 for a different deviceId and then retrying after failure
    // Then mismatch fails with device_id_mismatch and later frames fail with invalid_state
    const host = makeHandshake({ deviceId: 'dev_bearer_authenticated_id' })
    expectSecureError(() => host.receiveFlight1(validFlight1(V.handshakeInputs.deviceId)), 'device_id_mismatch')
    expect(host.state).toBe('failed')
    expectSecureError(() => host.receiveFlight1(validFlight1('dev_bearer_authenticated_id')), 'invalid_state')
  })

  it('operator rejects short, long, trailing, malformed header and non-SEC1 Flight 1 frames', () => {
    // Given truncated, extended, header-tampered and non-SEC1 Flight 1 variants plus bad deviceIds
    // When passing each variant to receiveFlight1 or buildFlight1
    // Then every malformed frame or deviceId throws and bad points fail with invalid_point
    const base = validFlight1()
    const variants = [
      base.subarray(0, base.length - 1),
      Buffer.concat([base, Buffer.from([0])]),
      (() => { const f = Buffer.from(base); f[4] = 2; return f })(),
      (() => { const f = Buffer.from(base); f[5] = 2; return f })(),
      Buffer.alloc(0),
      Buffer.alloc(4097, 0x57),
      Buffer.concat([base.subarray(0, 6), Buffer.from([0, 129]), Buffer.alloc(129, 0x61), base.subarray(40)]),
    ]
    for (const frame of variants) {
      const host = makeHandshake()
      expect(() => host.receiveFlight1(frame)).toThrow()
      expect(host.state).toBe('failed')
    }
    expect(() => buildFlight1({ deviceId: 'a'.repeat(129), nonceC: buf(V.handshakeInputs.nonceCHex), clientEphPoint: buf(V.publicKeys.clientEphPointHex) })).toThrow()
    for (const badDeviceId of ['', 'has space', 'tab\tchar', 'ctrl\u0000char', 'line\nchar']) {
      expect(() => buildFlight1({ deviceId: badDeviceId, nonceC: buf(V.handshakeInputs.nonceCHex), clientEphPoint: buf(V.publicKeys.clientEphPointHex) })).toThrow()
    }
    const pointOffset = 8 + Buffer.byteLength(V.handshakeInputs.deviceId, 'utf8') + 32
    const badPointFlight1 = Buffer.from(base)
    badPointFlight1[pointOffset] = 0x02
    expectSecureError(() => makeHandshake().receiveFlight1(badPointFlight1), 'invalid_point')
    const offCurveFlight1 = Buffer.from(base)
    Buffer.from(V.negative.offCurvePointHex, 'hex').copy(offCurveFlight1, pointOffset)
    expectSecureError(() => makeHandshake().receiveFlight1(offCurveFlight1), 'invalid_point')
  })

  it('operator uses roster devicePubKey rather than any self-reported key for Flight 3', () => {
    // Given an attacker keypair, a self-reported key appended to Flight 1, and a wrong roster key
    // When presenting Flight 3 or Flight 1 signed or extended under the attacker or mismatched key
    // Then roster key binding rejects invalid signatures with invalid_signature and failed state
    const attackerScalar = randomBytes(32)
    const attackerPrivate = privateKeyFromScalarHex(attackerScalar.toString('hex'))
    const host = makeHandshake()
    const context = completeClientFlight(host)
    const attackerSig = signRaw(attackerPrivate, clientAuthSigningMessage(context.transcriptHash))
    const attackerFlight3 = buildFlight3({ clientSig: attackerSig, clientConfirm: computeClientConfirm(context.keys.kConfirmC, context.transcriptHash) })
    expectSecureError(() => host.receiveFlight3(attackerFlight3), 'invalid_signature')
    expect(host.state).toBe('failed')

    // Appending a self-reported public key or extra bytes to Flight 1 is rejected by exact length.
    const selfReportedFlight1 = Buffer.concat([validFlight1(), p256PublicPointFromScalar(attackerScalar)])
    expectSecureError(() => makeHandshake().receiveFlight1(selfReportedFlight1))

    // Binding the wrong roster public key (even for the same deviceId) rejects the legitimate device signature.
    const wrongRosterSpki = p256SpkiBase64UrlFromScalar(buf(V.scalarsHex.eC))
    const wrongRosterHost = makeHandshake({ devicePubKey: wrongRosterSpki })
    const wrongRosterContext = completeClientFlight(wrongRosterHost, validFlight1(), clientStaticKey(), Buffer.from(wrongRosterSpki, 'base64url'))
    expectSecureError(() => wrongRosterHost.receiveFlight3(wrongRosterContext.flight3), 'invalid_signature')
    expect(wrongRosterHost.state).toBe('failed')
  })

  it('operator rejects DER signatures, zero/out-of-range r||s scalars and bad clientConfirm', () => {
    // Given DER-encoded or padded signatures, zero/ff scalar signatures and wrong clientConfirm
    // When submitting each malformed Flight 3 after a valid Flight 2
    // Then each Flight 3 is rejected, host enters failed, and confirm errors are confirm_mismatch
    const transcriptHash = buf(V.transcript.hashHex)
    const message = clientAuthSigningMessage(transcriptHash)
    const der = cryptoSign('sha256', message, clientStaticKey())
    expect(der.length).not.toBe(64)
    expect(() => buildFlight3({ clientSig: der, clientConfirm: Buffer.alloc(32, 1) })).toThrow()
    const derPadded = Buffer.from(der.subarray(0, 64))
    const derHost = makeHandshake()
    const derContext = completeClientFlight(derHost)
    const derPaddedFrame = Buffer.concat([Buffer.from('WSEC', 'ascii'), Buffer.from([1, 3]), derPadded, derContext.flight3.subarray(70)])
    expect(() => derHost.receiveFlight3(derPaddedFrame)).toThrow()
    expect(derHost.state).toBe('failed')

    for (const scalarHex of ['00'.repeat(32), 'ff'.repeat(32)]) {
      const zeroRHost = makeHandshake()
      const ctx = completeClientFlight(zeroRHost)
      const raw = Buffer.concat([Buffer.from('WSEC', 'ascii'), Buffer.from([1, 3]), Buffer.from(scalarHex, 'hex'), ctx.flight3.subarray(38, 70), ctx.flight3.subarray(70)])
      expect(() => zeroRHost.receiveFlight3(raw)).toThrow()
      expect(zeroRHost.state).toBe('failed')
    }

    const confirmHost = makeHandshake()
    const ctx = completeClientFlight(confirmHost)
    const badConfirm = buildFlight3({ clientSig: ctx.flight3.subarray(6, 70), clientConfirm: Buffer.alloc(32, 0x42) })
    expectSecureError(() => confirmHost.receiveFlight3(badConfirm), 'confirm_mismatch')
    expect(confirmHost.state).toBe('failed')
    expect(() => confirmHost.receiveFlight3(ctx.flight3)).toThrow()
  })

  it('operator rejects Flight 3 replay on handshake and repeated handshakes after Active', () => {
    // Given a host that already reached Active via client handshake
    // When replaying Flight 3 and Flight 1 on that Active host
    // Then replayed handshake frames fail with invalid_state while existing encrypted traffic still opens
    const { host, hostCodec, clientCodec } = activeHostAndClient()
    const ctx = completeClientFlight(makeHandshake())
    expectSecureError(() => host.receiveFlight3(ctx.flight3), 'invalid_state')
    expectSecureError(() => host.receiveFlight1(validFlight1()), 'invalid_state')
    expect(hostCodec.open(clientCodec.sealJSON({ t: 'ping', ts: 9 }))).toEqual({ t: 'ping', ts: 9 })
  })

  it('user rejects tampered Flight 2 signature, confirm, point or wrong pinned hostIdentity', () => {
    // Given a valid Flight 2 frame and derived verification context
    // When flipping bytes or verifying under wrong SPKI, hostIdentity, length or trailing byte
    // Then untampered Flight 2 verifies while every tampered variant throws
    const host = makeHandshake()
    const flight2 = host.receiveFlight1(validFlight1())
    const transcriptHash = buf(V.transcript.hashHex)
    const keys = deriveSecureSessionKeys(buf(V.ecdh.zHex), buf(V.handshakeInputs.nonceCHex), buf(V.handshakeInputs.nonceSHex), transcriptHash)
    const verifyWith = (frame: Uint8Array, hostPublicKey = V.publicKeys.hostPublicKeyBase64Url, identity = V.publicKeys.hostIdentity) => verifyServerFlight2(frame, {
      hostPublicKey,
      expectedHostIdentity: identity,
      transcriptHash,
      kConfirmS: keys.kConfirmS,
    })
    verifyWith(flight2)
    for (const offset of [40, 110, 180]) {
      const tampered = Buffer.from(flight2); tampered[offset]! ^= 0x01
      expect(() => verifyWith(tampered)).toThrow()
    }
    const otherSpki = p256SpkiBase64UrlFromScalar(buf(V.scalarsHex.skClientStatic))
    expect(() => verifyWith(flight2, otherSpki)).toThrow()
    expect(() => verifyWith(flight2, V.publicKeys.hostPublicKeyBase64Url, 'B'.repeat(43))).toThrow()
    const truncated = flight2.subarray(0, 198)
    expect(() => verifyWith(truncated)).toThrow()
    const trailing = Buffer.concat([flight2, Buffer.from([0])])
    expect(() => verifyWith(trailing)).toThrow()
  })

  it('operator default handshakes use fresh ephemeral ECDH points and nonceS per connection', () => {
    // Given two default HostSecureHandshake instances with the same static host key and device
    // When processing the same Flight 1 on both
    // Then each host produces a distinct hostEphPoint and nonceS
    const a = new HostSecureHandshake({
      deviceId: V.handshakeInputs.deviceId,
      devicePubKey: V.publicKeys.devicePublicKeyBase64Url,
      hostPrivateKey: buf(V.scalarsHex.skHostStatic),
    })
    const b = new HostSecureHandshake({
      deviceId: V.handshakeInputs.deviceId,
      devicePubKey: V.publicKeys.devicePublicKeyBase64Url,
      hostPrivateKey: buf(V.scalarsHex.skHostStatic),
    })
    const f2a = parseFlight2(a.receiveFlight1(validFlight1()))
    const f2b = parseFlight2(b.receiveFlight1(validFlight1()))
    expect(f2a.hostEphPoint.equals(f2b.hostEphPoint)).toBe(false)
    expect(f2a.nonceS.equals(f2b.nonceS)).toBe(false)
  })
})

describe('SecureRecordCodec AEAD, counter, direction and replay enforcement', () => {
  it('user seals and opens bidirectionally with independent directional keys and counters', () => {
    // Given paired Active client and host codecs
    // When exchanging sealed request/response and then closing the host codec
    // Then direction bytes, payloads and counters track independently and closed codec rejects seal with invalid_state
    const { hostCodec, clientCodec } = activeHostAndClient()
    const req = { t: 'req', id: 42, m: 'session.prompt', p: { text: '你好 Whale' } }
    const wire1 = clientCodec.sealJSON(req)
    expect(wire1[6]).toBe(SECURE_DIRECTION_C2S)
    expect(hostCodec.open(wire1)).toEqual(req)
    const res = { t: 'res', id: 42, ok: true, r: { done: true } }
    const wire2 = hostCodec.sealJSON(res)
    expect(wire2[6]).toBe(SECURE_DIRECTION_S2C)
    expect(clientCodec.open(wire2)).toEqual(res)
    expect(hostCodec.expectedRecvCounter).toBe(2n)
    expect(clientCodec.nextSendCounter).toBe(2n)
    expect(clientCodec.expectedRecvCounter).toBe(2n)
    expect(hostCodec.nextSendCounter).toBe(2n)
    hostCodec.close()
    expect(hostCodec.closed).toBe(true)
    expectSecureError(() => hostCodec.sealJSON(req), 'invalid_state')
  })

  it('user detects replayed records and never advances expectedRecvCounter on failure', () => {
    // Given two distinct client records sealed in counter order
    // When opening the first, replaying it, then opening the second and replaying it
    // Then first opens advance counter once and replays fail with replay without advancing counter
    const { hostCodec, clientCodec } = activeHostAndClient()
    const frame1 = clientCodec.sealJSON({ t: 'ping', ts: 1 })
    const frame2 = clientCodec.sealJSON({ t: 'ping', ts: 2 })
    expect(hostCodec.open(frame1)).toEqual({ t: 'ping', ts: 1 })
    expect(hostCodec.expectedRecvCounter).toBe(2n)
    expectSecureError(() => hostCodec.open(frame1), 'replay')
    expect(hostCodec.expectedRecvCounter).toBe(2n)
    expect(hostCodec.open(frame2)).toEqual({ t: 'ping', ts: 2 })
    expect(hostCodec.expectedRecvCounter).toBe(3n)
    expectSecureError(() => hostCodec.open(frame2), 'replay')
    expect(hostCodec.expectedRecvCounter).toBe(3n)
  })

  it('user rejects counter jumps and valid-tag wrong-counter frames without advancing expectedRecvCounter', () => {
    // Given a host codec expecting counter 1 and a client codec jumping to counter 6
    // When opening a counter-6 frame and a header-counter-tampered frame
    // Then both fail and expectedRecvCounter stays unchanged
    const { hostCodec, clientCodec } = activeHostAndClient()
    for (let i = 1; i <= 4; i += 1) clientCodec.sealJSON({ t: 'ping', ts: i })
    const fifth = clientCodec.sealJSON({ t: 'ping', ts: 5 })
    const jumpedCodec = new SecureRecordCodec({
      role: 'client',
      sessionId: V.transcript.sessionId,
      kC2S: buf(V.hkdf.kC2SHex),
      kS2C: buf(V.hkdf.kS2CHex),
      ivC2S: buf(V.hkdf.ivC2SHex),
      ivS2C: buf(V.hkdf.ivS2CHex),
      initialSendCounter: 6n,
    })
    const sixth = jumpedCodec.sealJSON({ t: 'ping', ts: 6 })
    expect(hostCodec.expectedRecvCounter).toBe(1n)
    expectSecureError(() => hostCodec.open(sixth), 'counter_gap')
    expect(hostCodec.expectedRecvCounter).toBe(1n)
    // A GCM-valid record whose header counter differs from AAD counter fails tag verification.
    const counterTampered = Buffer.from(fifth); counterTampered[14] = 9
    expectSecureError(() => hostCodec.open(counterTampered))
    expect(hostCodec.expectedRecvCounter).toBe(1n)
    // Skip expectation directly to verify counter 6 still fails when expected is 5.
    const hostAt5 = new SecureRecordCodec({
      role: 'host',
      sessionId: V.transcript.sessionId,
      kC2S: buf(V.hkdf.kC2SHex),
      kS2C: buf(V.hkdf.kS2CHex),
      ivC2S: buf(V.hkdf.ivC2SHex),
      ivS2C: buf(V.hkdf.ivS2CHex),
      initialRecvCounter: 5n,
    })
    expectSecureError(() => hostAt5.open(sixth), 'counter_gap')
    expect(hostAt5.expectedRecvCounter).toBe(5n)
  })

  it('user rejects bit flips in ciphertext, tag, direction or header before delivering payload', () => {
    // Given valid sealed C2S and S2C records
    // When flipping ciphertext, tag, direction or reflected-direction bytes before open
    // Then mutated or reflected records throw and host expectedRecvCounter stays 1
    const { hostCodec, clientCodec } = activeHostAndClient()
    const valid = clientCodec.sealJSON({ t: 'req', id: 7, m: 'session.list', p: {} })
    const ctFlip = Buffer.from(valid); ctFlip[22]! ^= 0x80
    expectSecureError(() => hostCodec.open(ctFlip))
    const tagFlip = Buffer.from(valid); tagFlip[tagFlip.length - 1]! ^= 0x01
    expectSecureError(() => hostCodec.open(tagFlip), 'decrypt_failed')
    const directionFlip = Buffer.from(valid); directionFlip[6] = SECURE_DIRECTION_S2C
    expectSecureError(() => hostCodec.open(directionFlip), 'direction_mismatch')
    const directionBad = Buffer.from(valid); directionBad[6] = 0x03
    expectSecureError(() => hostCodec.open(directionBad), 'direction_mismatch')
    // Reflecting a valid S2C frame back to host must fail expected direction check.
    const s2c = hostCodec.sealJSON({ t: 'pong', ts: 1 })
    expect(clientCodec.open(s2c)).toEqual({ t: 'pong', ts: 1 })
    const { hostCodec: host2 } = activeHostAndClient()
    const reflected = host2.sealJSON({ t: 'pong', ts: 2 })
    expectSecureError(() => host2.open(reflected), 'direction_mismatch')
    expect(hostCodec.expectedRecvCounter).toBe(1n)
  })

  it('user rejects truncation, trailing bytes, bodyLen mismatch and handshake frames on Active codec', () => {
    // Given a valid Active record and structural/header/handshake mutations
    // When opening each malformed or non-record frame on the host codec
    // Then every frame throws SecureSessionError and expectedRecvCounter stays 1
    const { hostCodec, clientCodec } = activeHostAndClient()
    const valid = clientCodec.sealJSON({ t: 'ping', ts: 1 })
    const badBodyLen = Buffer.from(valid); badBodyLen.writeUInt32BE(bodyLenOf(valid) + 1, 15)
    const hugeBodyLen = Buffer.from(valid); hugeBodyLen.writeUInt32BE(SECURE_MAX_RECORD_BODY_BYTES + 1, 15)
    const tinyBodyLen = Buffer.from(valid); tinyBodyLen.writeUInt32BE(17, 15)
    const badMagic = Buffer.from(valid); badMagic[0] = 0x58
    const badVersion = Buffer.from(valid); badVersion[4] = 2
    const flight3MsgType = Buffer.from(valid); flight3MsgType[5] = 3
    for (const frame of [
      valid.subarray(0, valid.length - 1),
      Buffer.concat([valid, Buffer.from([0])]),
      badBodyLen,
      hugeBodyLen,
      tinyBodyLen,
      badMagic,
      badVersion,
      flight3MsgType,
      validFlight1(),
      Buffer.from([0x78, 0x9c, 0x01, 0x02]),
    ]) {
      expect(() => hostCodec.open(frame)).toThrow(SecureSessionError)
      expect(hostCodec.expectedRecvCounter).toBe(1n)
    }
  })

  it('user rejects authenticated non-0x01 innerKind, bad UTF-8, non-object JSON and trailing garbage', () => {
    // Given AEAD-authenticated frames whose decrypted plaintext violates innerKind, UTF-8 or JSON object shape
    // When opening each authenticated malformed payload on the host codec
    // Then all throw SecureSessionError without advancing expectedRecvCounter and inner kind 0x02 reports invalid_inner_kind
    const { hostCodec } = activeHostAndClient()
    // Build each with explicit plaintext bytes so malformed JSON is genuinely authenticated.
    const rawCases = [
      Buffer.concat([Buffer.from([0x02]), Buffer.from('{"t":"ping","ts":1}')]),
      Buffer.from([0x01, 0xff, 0xfe]),
      Buffer.concat([Buffer.from([0x01]), Buffer.from('[]')]),
      Buffer.concat([Buffer.from([0x01]), Buffer.from('123')]),
      Buffer.concat([Buffer.from([0x01]), Buffer.from('"str"')]),
      Buffer.concat([Buffer.from([0x01]), Buffer.from('{"t":"ping","ts":1} trailing')]),
      Buffer.concat([Buffer.from([0x01]), Buffer.from('')]),
    ]
    for (const plaintext of rawCases) {
      const frame = sealRawPlaintext({
        key: buf(V.hkdf.kC2SHex),
        iv: buf(V.hkdf.ivC2SHex),
        sessionId: V.transcript.sessionId,
        direction: SECURE_DIRECTION_C2S,
        counter: 1n,
        plaintext,
      })
      expect(() => hostCodec.open(frame)).toThrow(SecureSessionError)
      expect(hostCodec.expectedRecvCounter).toBe(1n)
    }
    expectSecureError(() => hostCodec.open(sealRawPlaintext({
      key: buf(V.hkdf.kC2SHex),
      iv: buf(V.hkdf.ivC2SHex),
      sessionId: V.transcript.sessionId,
      direction: SECURE_DIRECTION_C2S,
      counter: 1n,
      plaintext: Buffer.concat([Buffer.from([0x02]), Buffer.from('{"t":"ping","ts":1}')]),
    })), 'invalid_inner_kind')
  })

  it('user codec enforces JSON size/type bounds, record counter ceiling and 24-hour session lifetime', () => {
    // Given a codec at counter 0, a codec at the record ceiling and an expired 24h codec
    // When sealing valid, non-object, oversized or post-ceiling payloads
    // Then zero counter, post-ceiling, expiry, non-object and oversize cases all throw
    expect(() => new SecureRecordCodec({
      role: 'client', sessionId: V.transcript.sessionId,
      kC2S: buf(V.hkdf.kC2SHex), kS2C: buf(V.hkdf.kS2CHex), ivC2S: buf(V.hkdf.ivC2SHex), ivS2C: buf(V.hkdf.ivS2CHex),
      initialSendCounter: 0n,
    })).toThrow()
    const last = new SecureRecordCodec({
      role: 'client', sessionId: V.transcript.sessionId,
      kC2S: buf(V.hkdf.kC2SHex), kS2C: buf(V.hkdf.kS2CHex), ivC2S: buf(V.hkdf.ivC2SHex), ivS2C: buf(V.hkdf.ivS2CHex),
      initialSendCounter: SECURE_MAX_RECORDS_PER_DIRECTION,
    })
    expect(last.sealJSON({ t: 'ping', ts: 1 }).length).toBeGreaterThan(19)
    expectSecureError(() => last.sealJSON({ t: 'ping', ts: 2 }), 'counter_exhausted')

    const codec = new SecureRecordCodec({
      role: 'client', sessionId: V.transcript.sessionId,
      kC2S: buf(V.hkdf.kC2SHex), kS2C: buf(V.hkdf.kS2CHex), ivC2S: buf(V.hkdf.ivC2SHex), ivS2C: buf(V.hkdf.ivS2CHex),
      now: () => 24 * 60 * 60 * 1000 + 1,
      startedAtMs: 0,
      maxAgeMs: 24 * 60 * 60 * 1000,
    })
    expectSecureError(() => codec.sealJSON({ t: 'ping', ts: 1 }), 'session_expired')
    expect(() => codec.sealJSON('not an object')).toThrow()
    expect(() => codec.sealJSON(['array'])).toThrow()
    expect(() => codec.sealJSON({ t: 'x'.repeat(SECURE_MAX_JSON_BYTES + 64) })).toThrow()
  })

  it('user error messages never include secret key/Z material', () => {
    // Given a tampered sealed record carrying a marker prompt and known session secrets
    // When catching the error thrown when opening the tampered frame
    // Then error message contains neither host scalar, session key, ECDH Z nor prompt plaintext
    const { hostCodec, clientCodec } = activeHostAndClient()
    const frame = clientCodec.sealJSON({ t: 'req', id: 1, m: 'session.prompt', p: { text: 'SECRET_PROMPT' } })
    frame[frame.length - 1]! ^= 1
    const error = expectSecureError(() => hostCodec.open(frame))
    expect(error.message).not.toContain(V.scalarsHex.skHostStatic)
    expect(error.message).not.toContain(V.hkdf.kC2SHex)
    expect(error.message).not.toContain(V.ecdh.zHex)
    expect(error.message).not.toContain('SECRET_PROMPT')
  })
})

function bodyLenOf(frame: Buffer): number {
  return frame.readUInt32BE(15)
}

describe('Active plaintext, deflate and handshake frame rejection helpers', () => {
  it('user Active codec rejects text JSON, plaintext binary JSON and legacy deflateRaw binary frames with close 1008', () => {
    // Given text JSON, plaintext JSON binary and deflateRaw-compressed binary payloads
    // When inspecting them via inspectActiveInbound and isAllowedActiveInbound on an Active connection
    // Then all are disallowed with closeCode 1008 and their respective kind labels
    const textJson = '{"t":"req","id":1,"m":"transport.rendezvous.v1","p":{}}'
    expect(inspectActiveInbound(textJson, false)).toEqual({ allowed: false, kind: 'text-frame', closeCode: 1008 })
    expect(inspectActiveInbound(Buffer.from(textJson), false)).toEqual({ allowed: false, kind: 'text-frame', closeCode: 1008 })
    expect(isAllowedActiveInbound(textJson)).toBe(false)

    const plainBinary = Buffer.from('{"t":"ping","ts":1798272000000}', 'utf8')
    expect(inspectActiveInbound(plainBinary, true)).toEqual({ allowed: false, kind: 'plaintext-binary', closeCode: 1008 })
    expect(inspectActiveInbound(Buffer.from('  ' + plainBinary.toString('utf8')), true).allowed).toBe(false)

    const bigJson = JSON.stringify({ t: 'req', id: 9, m: 'session.prompt', p: { text: 'a'.repeat(4096) } })
    const compressed = deflateRawSync(Buffer.from(bigJson, 'utf8'))
    expect(compressed.length).toBeLessThan(Buffer.byteLength(bigJson))
    const compressedInspection = inspectActiveInbound(compressed, true)
    expect(compressedInspection.allowed).toBe(false)
    expect(compressedInspection).toMatchObject({ kind: 'compressed-or-non-wsec-binary', closeCode: 1008 })
    expect(isAllowedActiveInbound(compressed, true)).toBe(false)
    expect(isAllowedActiveInbound(Buffer.from([0x57, 0x53, 0x5a, 0x01]), true)).toBe(false)
  })

  it('user rejects repeated handshake frames and malformed WSEC headers while accepting outer-valid records', () => {
    // Given Flight 1, a fake Flight 3 header, a valid sealed record and corrupted WSEC headers
    // When inspecting each frame with inspectActiveInbound in Active mode
    // Then handshake and malformed frames are rejected with 1008 while only the outer-valid record is allowed
    const { clientCodec } = activeHostAndClient()
    const flight1 = validFlight1()
    expect(inspectActiveInbound(flight1, true)).toEqual({ allowed: false, kind: 'handshake-frame', closeCode: 1008 })
    const fakeFlight3Header = Buffer.alloc(102); Buffer.from('WSEC').copy(fakeFlight3Header); fakeFlight3Header[4] = 1; fakeFlight3Header[5] = 3
    expect(inspectActiveInbound(fakeFlight3Header, true)).toEqual({ allowed: false, kind: 'handshake-frame', closeCode: 1008 })

    const record = clientCodec.sealJSON({ t: 'ping', ts: 1 })
    expect(inspectActiveInbound(record, true)).toEqual({ allowed: true, kind: 'encrypted-record' })
    expect(isAllowedActiveInbound(record, true)).toBe(true)

    const wrongDirection = Buffer.from(record); wrongDirection[6] = 9
    const wrongTotal = Buffer.concat([record, Buffer.from([0])])
    const shortFrame = record.subarray(0, 36)
    for (const bad of [wrongDirection, wrongTotal, shortFrame, Buffer.from([0x57, 0x53, 0x45, 0x43, 2, 0x10])]) {
      expect(inspectActiveInbound(bad, true)).toMatchObject({ allowed: false, closeCode: 1008 })
    }
  })

  it('user plaintext or compressed frames are not delivered to codec.open', () => {
    // Given an Active host codec and plaintext, compressed or handshake inputs
    // When passing each input directly to hostCodec.open
    // Then every input throws and expectedRecvCounter remains 1
    const { hostCodec } = activeHostAndClient()
    const big = JSON.stringify({ t: 'req', id: 5, m: 'x', p: { s: 'z'.repeat(3000) } })
    for (const input of [Buffer.from(big), deflateRawSync(Buffer.from(big)), validFlight1()]) {
      expect(() => hostCodec.open(input)).toThrow()
      expect(hostCodec.expectedRecvCounter).toBe(1n)
    }
  })
})
