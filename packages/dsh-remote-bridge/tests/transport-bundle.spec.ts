import { createHash, createPublicKey } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { base64UrlDecode, verifyEs256 } from '../src/core/crypto.ts'
import {
  CAP_TRANSPORT_P2P,
  TRANSPORT_BUNDLE_TTL_MS,
  canonicalTransportJson,
  candidateIdOf,
  hostCandidateForOrigin,
  parseCanonicalWsOrigin,
  transportSigningBytes,
  type TransportBundle,
} from '../src/core/transport.ts'
import { loadOrCreateTransportSigner, signTransportBundle } from '../src/host/transport-identity.ts'

const homes: string[] = []

function tempHome(): string {
  const home = mkdtempSync(join(tmpdir(), 'dsh-bridge-transport-bundle-'))
  homes.push(home)
  return home
}

afterEach(() => {
  for (const home of homes.splice(0)) {
    for (const entry of readdirSync(home)) unlinkSync(join(home, entry))
    rmdirSync(home)
  }
})

function sampleBundle(signer: ReturnType<typeof loadOrCreateTransportSigner>, generation = 1): TransportBundle {
  const candidate = hostCandidateForOrigin('ws://192.168.31.220:50813')
  if (candidate === undefined) throw new Error('fixture LAN origin must be valid')
  return signTransportBundle(signer, {
    version: 1,
    hostIdentity: signer.hostIdentity,
    hostPublicKey: signer.hostPublicKey,
    bootId: Buffer.alloc(16, 3).toString('base64url'),
    generation,
    issuedAt: 1_798_185_600_000,
    expiresAt: 1_798_185_600_000 + TRANSPORT_BUNDLE_TTL_MS,
    capabilities: [CAP_TRANSPORT_P2P],
    candidates: [candidate],
    nonce: Buffer.alloc(16, 9).toString('base64url'),
  })
}

describe('transport bundle model and identity', () => {
  it('operator canonicalizes JCS records and rejects non-safe-integer numbers', () => {
    // Given a nested record with keys out of UTF-16 lexical order
    const value = { version: 1, capabilities: [CAP_TRANSPORT_P2P], candidates: [], a: { z: 2, b: 1 } }
    // When the record is serialized with the canonical encoder
    const encoded = canonicalTransportJson(value)
    // Then keys are sorted and integers compact
    expect(encoded).toBe('{"a":{"b":1,"z":2},"candidates":[],"capabilities":["transport.p2p.v1"],"version":1}')
    expect(() => canonicalTransportJson({ n: 1.25 })).toThrow()
    expect(() => canonicalTransportJson({ n: 9_007_199_254_740_992 })).toThrow()
    expect(canonicalTransportJson({ n: 9_007_199_254_740_991 })).toBe('{"n":9007199254740991}')
  })

  it('operator signs bundles with the exact domain prefix and raw 64-byte ES256 signatures', () => {
    // Given a fresh persistent P-256 signer
    const signer = loadOrCreateTransportSigner(join(tempHome(), 'host-key.json'))
    // When a transport bundle is signed and its bytes are rebuilt
    const bundle = sampleBundle(signer)
    const input = transportSigningBytes(bundle)
    // Then the raw r||s signature verifies and prefix bytes match the contract
    expect(signer.hostIdentity).toHaveLength(43)
    expect(base64UrlDecode(bundle.sig)?.length ?? 0).toBe(64)
    const prefix = 'WhaleTransportBundleV1\n'
    expect(input.subarray(0, prefix.length).toString('utf8')).toBe(prefix)
    expect(verifyEs256(bundle.hostPublicKey, bundle.sig, input)).toBe(true)
    expect(verifyEs256(bundle.hostPublicKey, bundle.sig, transportSigningBytes({ ...bundle, generation: bundle.generation + 1 }))).toBe(false)
    expect(verifyEs256(bundle.hostPublicKey, bundle.sig, input.subarray(0, input.length - 1))).toBe(false)
  })

  it('operator reloads the same host identity from disk and fails closed on a corrupt key file', () => {
    // Given a persisted key file
    const file = join(tempHome(), 'host-key.json')
    const first = loadOrCreateTransportSigner(file)
    // When a second signer loads from the same file and the file is later corrupted
    const second = loadOrCreateTransportSigner(file)
    writeFileSync(file, 'not-json', 'utf8')
    // Then both initial signers agree on identity and corruption never silently remints
    expect(second.hostPublicKey).toBe(first.hostPublicKey)
    expect(second.hostIdentity).toBe(first.hostIdentity)
    expect(() => loadOrCreateTransportSigner(file)).toThrow()
    expect(readFileSync(file, 'utf8')).toBe('not-json')
  })

  it('operator derives hostIdentity from the base64url SHA-256 of the SPKI DER bytes', () => {
    // Given a persisted transport key
    const signer = loadOrCreateTransportSigner(join(tempHome(), 'host-key.json'))
    // When its SPKI DER bytes are hashed directly
    const spki = base64UrlDecode(signer.hostPublicKey)
    // Then the digest and key curve match the hostIdentity rule
    expect(spki).toBeInstanceOf(Buffer)
    const key = createPublicKey({ key: spki as Buffer, format: 'der', type: 'spki' })
    expect(key.asymmetricKeyDetails?.namedCurve).toBe('prime256v1')
    expect(createHash('sha256').update(spki as Buffer).digest('base64url')).toBe(signer.hostIdentity)
  })

  it('operator maps private IPv4 and ULA IPv6 origins to tier 0 with stable candidateIds', () => {
    // Given private and ULA origins
    // When host candidates are derived twice
    const lan = hostCandidateForOrigin('ws://192.168.31.220:50813')
    const ula = hostCandidateForOrigin('ws://[fd00::10]:8443')
    // Then tier, family, transport fields and candidateId stability match the model
    expect(lan).toMatchObject({
      candidateType: 'host', addressFamily: 'ipv4', transport: 'tcp', carrier: 'websocket', tcpMode: 'passive', tier: 0,
    })
    expect(ula).toMatchObject({ candidateType: 'host', addressFamily: 'ipv6', tier: 0 })
    expect(lan?.candidateId).toMatch(/^[A-Za-z0-9_-]{22}$/)
    expect(candidateIdOf(lan as NonNullable<typeof lan>)).toBe(lan?.candidateId)
    expect(hostCandidateForOrigin('ws://192.168.31.220:50813')?.candidateId).toBe(lan?.candidateId)
  })

  it('operator maps public and DNS wss origins to tier 1 and refuses plaintext public ws', () => {
    // Given non-LAN IP addresses and a canonical DNS name
    // When origins are converted to direct host candidates
    const wanTls = hostCandidateForOrigin('wss://203.0.113.10:8443')
    const dnsTls = hostCandidateForOrigin('wss://node.example.com:443')
    const wanPlain = hostCandidateForOrigin('ws://203.0.113.10:8443')
    const dnsPlain = hostCandidateForOrigin('ws://node.example.com:443')
    // Then both IP and DNS wss are publishable as tier 1 with matching addressFamily, while plaintext ws is refused
    expect(wanTls).toMatchObject({ tier: 1, addressFamily: 'ipv4', origin: 'wss://203.0.113.10:8443' })
    expect(dnsTls).toMatchObject({
      candidateType: 'host',
      tier: 1,
      addressFamily: 'any',
      transport: 'tcp',
      carrier: 'websocket',
      tcpMode: 'passive',
      origin: 'wss://node.example.com:443',
    })
    expect(dnsTls?.candidateId).toMatch(/^[A-Za-z0-9_-]{22}$/)
    expect(candidateIdOf(dnsTls as NonNullable<typeof dnsTls>)).toBe(dnsTls?.candidateId)
    expect(wanPlain).toBeUndefined()
    expect(dnsPlain).toBeUndefined()
    expect(parseCanonicalWsOrigin('wss://node.example.com:443')).toMatchObject({ family: 'any', hostname: 'node.example.com', port: 443 })
  })

  it('operator rejects origins carrying paths, credentials, loops, wildcards, or non-canonical ports', () => {
    // Given invalid candidate origin shapes
    const invalid = [
      'http://192.168.1.2:8080',
      'ws://192.168.1.2:8080/ios/v1',
      'ws://192.168.1.2:8080/',
      'ws://192.168.1.2:8080/?x=1',
      'ws://u:p@192.168.1.2:8080',
      'ws://192.168.1.2:0',
      'ws://192.168.1.2:08080',
      'ws://192.168.1.2:8080#frag',
      'ws://0.0.0.0:8080',
      'ws://127.0.0.1:8080',
      'ws://[::1]:8080',
      'ws://224.0.0.1:8080',
      'ws://100.64.1.2:8080',
      'ws://01.2.3.4:8080',
      'wss://[2001:0db8:0:0:0:0:0:1]:443',
      'wss://UPPER.example.com:443',
      'ws://example.com.:443',
      'ws://node.example.com:8080',
      'wss://node.example.com:08080',
      'wss://node.example.com',
      'wss://node.example.com:0',
      'wss://node.example.com:65536',
      'wss://node.example.com:443/',
      'wss://node.example.com:443/path',
      'wss://user:pw@node.example.com:443',
      'wss://node.example.com:443?token=x',
      'wss://node.example.com:443#frag',
      'wss://-bad.example.com:443',
      'wss://bad-.example.com:443',
      'wss://node..example.com:443',
    ]
    // When each origin is offered to the host candidate builder
    // Then all are rejected
    expect(invalid.map(origin => [origin, hostCandidateForOrigin(origin) ?? null])).toEqual(invalid.map(origin => [origin, null]))
  })

  it('operator emits only TCP WebSocket capabilities and bounded signed JSON bundles', () => {
    // Given a signed bundle built from a LAN candidate
    const bundle = sampleBundle(loadOrCreateTransportSigner(join(tempHome(), 'host-key.json')))
    const raw = JSON.stringify(bundle)
    // When the envelope fields are inspected
    // Then only transport.p2p.v1 is advertised and no UDP or QUIC capability appears
    expect(bundle.capabilities).toEqual(['transport.p2p.v1'])
    expect(bundle.expiresAt - bundle.issuedAt).toBe(60_000)
    expect(Buffer.byteLength(raw, 'utf8')).toBeLessThan(32 * 1024)
    expect(raw).not.toContain('udp')
    expect(raw).not.toContain('quic')
    expect(bundle.candidates.every(candidate => candidate.transport === 'tcp' && candidate.carrier === 'websocket')).toBe(true)
  })
})
