/**
 * OpenSSH public-key wire format helpers + RSA/Ed25519 generation.
 */
import forge from 'node-forge'
import nacl from 'tweetnacl'

const textEncoder = new TextEncoder()

const concatBytes = (...parts) => {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

/** length-prefixed binary string (uint32 BE + bytes) */
export const sshEncodeBytes = (bytes) => {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const len = new Uint8Array(4)
  new DataView(len.buffer).setUint32(0, data.length)
  return concatBytes(len, data)
}

export const sshEncodeString = (str) => sshEncodeBytes(textEncoder.encode(str))

/** OpenSSH mpint: big-endian two's complement, strip leading zeros, prepend 0x00 if high bit set */
export const sshEncodeMpint = (hexOrBytes) => {
  let bytes
  if (typeof hexOrBytes === 'string') {
    let hex = hexOrBytes.replace(/^0x/i, '')
    if (hex.length % 2) hex = '0' + hex
    bytes = new Uint8Array(hex.length / 2)
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.substr(i * 2, 2), 16)
    }
  } else {
    bytes = hexOrBytes instanceof Uint8Array ? hexOrBytes : new Uint8Array(hexOrBytes)
  }
  let start = 0
  while (start < bytes.length - 1 && bytes[start] === 0) start++
  bytes = bytes.subarray(start)
  if (bytes.length === 0) bytes = new Uint8Array([0])
  if (bytes[0] & 0x80) {
    bytes = concatBytes(new Uint8Array([0]), bytes)
  }
  return sshEncodeBytes(bytes)
}

const bytesToBase64 = (bytes) => {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  if (typeof btoa === 'function') {
    let s = ''
    for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i])
    return btoa(s)
  }
  return Buffer.from(arr).toString('base64')
}

const base64ToBytes = (b64) => {
  const clean = b64.replace(/\s+/g, '')
  if (typeof atob === 'function') {
    const bin = atob(clean)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  }
  return new Uint8Array(Buffer.from(clean, 'base64'))
}

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')

/** SHA256 fingerprint of public key blob → SHA256:<base64> */
export const sshFingerprintSha256 = async (blob) => {
  const digest = await crypto.subtle.digest('SHA-256', blob)
  const b64 = bytesToBase64(new Uint8Array(digest)).replace(/=+$/, '')
  return `SHA256:${b64}`
}

export const encodeRsaOpenSshPublic = (publicKey, comment = '') => {
  const type = 'ssh-rsa'
  const eHex = publicKey.e.toString(16)
  const nHex = publicKey.n.toString(16)
  const blob = concatBytes(
    sshEncodeString(type),
    sshEncodeMpint(eHex),
    sshEncodeMpint(nHex)
  )
  const line = `${type} ${bytesToBase64(blob)}${comment ? ' ' + comment : ''}`
  return { line, blob, type, bits: publicKey.n.bitLength() }
}

export const encodeEd25519OpenSshPublic = (publicKeyBytes, comment = '') => {
  const type = 'ssh-ed25519'
  const blob = concatBytes(sshEncodeString(type), sshEncodeBytes(publicKeyBytes))
  const line = `${type} ${bytesToBase64(blob)}${comment ? ' ' + comment : ''}`
  return { line, blob, type, bits: 256 }
}

const rsaPrivateToPem = (keypair) => {
  try {
    const rsaPrivateKey = forge.pki.privateKeyToAsn1(keypair.privateKey)
    const privateKeyInfo = forge.pki.wrapRsaPrivateKey(rsaPrivateKey)
    return forge.pki.privateKeyInfoToPem(privateKeyInfo)
  } catch {
    return forge.pki.privateKeyToPem(keypair.privateKey)
  }
}

/**
 * @param {'rsa2048'|'rsa3072'|'rsa4096'|'ed25519'} algo
 * @param {string} comment
 */
export const generateSshKeyPair = async (algo, comment = '') => {
  if (algo === 'ed25519') {
    const kp = nacl.sign.keyPair()
    const pub = encodeEd25519OpenSshPublic(kp.publicKey, comment)
    const fingerprint = await sshFingerprintSha256(pub.blob)
    // seed (32) + public (32) as base64; also show seed hex
    const privateB64 = bytesToBase64(kp.secretKey)
    const seedHex = bytesToHex(kp.secretKey.subarray(0, 32))
    return {
      type: 'ssh-ed25519',
      bits: 256,
      publicKey: pub.line,
      privateKey: privateB64,
      privateKeyLabel: 'base64',
      privateKeyExtra: seedHex,
      fingerprint,
      comment,
    }
  }

  const bitsMap = { rsa2048: 2048, rsa3072: 3072, rsa4096: 4096 }
  const bits = bitsMap[algo]
  if (!bits) throw new Error('unsupported_algo')

  const keypair = forge.pki.rsa.generateKeyPair({ bits, e: 0x10001 })
  const pub = encodeRsaOpenSshPublic(keypair.publicKey, comment)
  const fingerprint = await sshFingerprintSha256(pub.blob)
  return {
    type: 'ssh-rsa',
    bits,
    publicKey: pub.line,
    privateKey: rsaPrivateToPem(keypair),
    privateKeyLabel: 'pem',
    privateKeyExtra: '',
    fingerprint,
    comment,
  }
}

const readUint32 = (view, offset) => view.getUint32(offset, false)

const readSshBytes = (buf, offset) => {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  const len = readUint32(view, offset)
  const start = offset + 4
  const end = start + len
  if (end > buf.length) throw new Error('truncated')
  return { data: buf.subarray(start, end), next: end }
}

/**
 * Parse one-line OpenSSH public key.
 * @returns {{ type, comment, fingerprint, bits, blob }}
 */
export const parseOpenSshPublicKey = async (line) => {
  const trimmed = String(line || '').trim()
  if (!trimmed) throw new Error('empty')
  const parts = trimmed.split(/\s+/)
  if (parts.length < 2) throw new Error('invalid_format')

  const type = parts[0]
  const b64 = parts[1]
  const comment = parts.slice(2).join(' ') || ''

  if (!['ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'].includes(type)) {
    throw new Error('unsupported_type')
  }

  let blob
  try {
    blob = base64ToBytes(b64)
  } catch {
    throw new Error('invalid_base64')
  }

  // verify type string inside blob
  let offset = 0
  const typeField = readSshBytes(blob, offset)
  offset = typeField.next
  const innerType = new TextDecoder().decode(typeField.data)
  if (innerType !== type) throw new Error('type_mismatch')

  let bits = null
  if (type === 'ssh-rsa') {
    const eField = readSshBytes(blob, offset)
    offset = eField.next
    const nField = readSshBytes(blob, offset)
    let n = nField.data
    let start = 0
    while (start < n.length && n[start] === 0) start++
    n = n.subarray(start)
    bits = n.length * 8
    if (n.length > 0) {
      let lead = n[0]
      let unused = 0
      while (unused < 8 && (lead & 0x80) === 0) {
        unused++
        lead <<= 1
      }
      bits -= unused
    }
  } else if (type === 'ssh-ed25519') {
    const keyField = readSshBytes(blob, offset)
    if (keyField.data.length !== 32) throw new Error('invalid_ed25519')
    bits = 256
  }

  const fingerprint = await sshFingerprintSha256(blob)
  return { type, comment, fingerprint, bits, blobBase64: b64 }
}

export default {
  generateSshKeyPair,
  parseOpenSshPublicKey,
  sshFingerprintSha256,
  encodeRsaOpenSshPublic,
  encodeEd25519OpenSshPublic,
}
