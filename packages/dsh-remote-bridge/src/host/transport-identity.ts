import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { base64UrlDecode } from '../core/crypto.ts'
import { transportSigningBytes, type TransportBundle } from '../core/transport.ts'

export interface TransportSigner {
  readonly hostPublicKey: string
  readonly hostIdentity: string
  readonly sign: (message: Uint8Array) => string
}

function exportSigner(privateKey: KeyObject): TransportSigner {
  if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new Error('transport key must be a P-256 key pair')
  }
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
  return {
    hostPublicKey: spki.toString('base64url'),
    hostIdentity: createHash('sha256').update(spki).digest('base64url'),
    sign: (message: Uint8Array): string => {
      const signature = cryptoSign('sha256', message, { key: privateKey, dsaEncoding: 'ieee-p1363' })
      if (signature.byteLength !== 64) throw new Error('unexpected ES256 signature size')
      return signature.toString('base64url')
    },
  }
}

function writePrivateKeyFile(file: string, pkcs8Der: Buffer): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const temporary = `${file}.${process.pid}.${randomBytes(6).toString('base64url')}.tmp`
  try {
    writeFileSync(temporary, JSON.stringify({ version: 1, privateKey: pkcs8Der.toString('base64url') }) + '\n', { mode: 0o600, flag: 'wx' })
    renameSync(temporary, file)
  } catch (error) {
    if (existsSync(temporary)) unlinkSync(temporary)
    throw error
  }
  chmodSync(file, 0o600)
}

export function loadOrCreateTransportSigner(file: string): TransportSigner {
  if (existsSync(file)) {
    let parsed: unknown
    try {
      parsed = JSON.parse(readFileSync(file, 'utf8'))
    } catch {
      throw new Error('transport identity file is not readable JSON')
    }
    const encoded = typeof parsed === 'object' && parsed !== null
      ? (parsed as { privateKey?: unknown }).privateKey
      : undefined
    const der = typeof encoded === 'string' ? base64UrlDecode(encoded) : undefined
    if (der === undefined || der.length === 0) throw new Error('transport identity file has no canonical PKCS#8 key')
    let key: KeyObject
    try {
      key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })
    } catch {
      throw new Error('transport identity private key is invalid')
    }
    return exportSigner(key)
  }
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' })
  writePrivateKeyFile(file, pkcs8)
  return exportSigner(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }))
}

export function signTransportBundle(signer: TransportSigner, unsigned: Omit<TransportBundle, 'sig'>): TransportBundle {
  const draft: TransportBundle = { ...unsigned, sig: '' }
  return { ...unsigned, sig: signer.sign(transportSigningBytes(draft)) }
}
