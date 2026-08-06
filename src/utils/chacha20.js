/**
 * ChaCha20-Poly1305 / XChaCha20-Poly1305 (RFC 8439) via @noble/ciphers
 */
import { xchacha20poly1305, chacha20poly1305 } from '@noble/ciphers/chacha.js'

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')

const hexToBytes = (hex) => {
  const h = String(hex).replace(/^0x/i, '').replace(/\s+/g, '')
  const out = new Uint8Array(h.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16)
  return out
}

const utf8ToBytes = (s) => new TextEncoder().encode(s)

const randomBytes = (n) => {
  const b = new Uint8Array(n)
  crypto.getRandomValues(b)
  return b
}

export async function deriveKeyFromPassword(password) {
  const digest = await crypto.subtle.digest('SHA-256', utf8ToBytes(String(password)))
  return new Uint8Array(digest)
}

export async function encryptXChaCha20Poly1305(plaintext, key) {
  const keyBytes = /^[0-9a-fA-F]{64}$/.test(String(key).trim().replace(/^0x/i, ''))
    ? hexToBytes(String(key).trim().replace(/^0x/i, ''))
    : await deriveKeyFromPassword(key)
  const nonce = randomBytes(24)
  const aead = xchacha20poly1305(keyBytes, nonce)
  const ct = aead.encrypt(utf8ToBytes(plaintext))
  return bytesToHex(nonce) + bytesToHex(ct)
}

export async function decryptXChaCha20Poly1305(cipherHex, key) {
  const raw = String(cipherHex).trim().replace(/^0x/i, '').replace(/\s+/g, '')
  if (raw.length < 48 + 32) throw new Error('密文过短')
  const keyBytes = /^[0-9a-fA-F]{64}$/.test(String(key).trim().replace(/^0x/i, ''))
    ? hexToBytes(String(key).trim().replace(/^0x/i, ''))
    : await deriveKeyFromPassword(key)
  const nonce = hexToBytes(raw.slice(0, 48))
  const ct = hexToBytes(raw.slice(48))
  const aead = xchacha20poly1305(keyBytes, nonce)
  const pt = aead.decrypt(ct)
  return new TextDecoder().decode(pt)
}

export async function encryptChaCha20Poly1305(plaintext, key) {
  const keyBytes = /^[0-9a-fA-F]{64}$/.test(String(key).trim().replace(/^0x/i, ''))
    ? hexToBytes(String(key).trim().replace(/^0x/i, ''))
    : await deriveKeyFromPassword(key)
  const nonce = randomBytes(12)
  const aead = chacha20poly1305(keyBytes, nonce)
  const ct = aead.encrypt(utf8ToBytes(plaintext))
  return bytesToHex(nonce) + bytesToHex(ct)
}

export async function decryptChaCha20Poly1305(cipherHex, key) {
  const raw = String(cipherHex).trim().replace(/^0x/i, '').replace(/\s+/g, '')
  if (raw.length < 24 + 32) throw new Error('密文过短')
  const keyBytes = /^[0-9a-fA-F]{64}$/.test(String(key).trim().replace(/^0x/i, ''))
    ? hexToBytes(String(key).trim().replace(/^0x/i, ''))
    : await deriveKeyFromPassword(key)
  const nonce = hexToBytes(raw.slice(0, 24))
  const ct = hexToBytes(raw.slice(24))
  const aead = chacha20poly1305(keyBytes, nonce)
  const pt = aead.decrypt(ct)
  return new TextDecoder().decode(pt)
}

export default {
  encryptXChaCha20Poly1305,
  decryptXChaCha20Poly1305,
  encryptChaCha20Poly1305,
  decryptChaCha20Poly1305,
  deriveKeyFromPassword,
}
