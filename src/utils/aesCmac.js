/**
 * AES-CMAC (RFC 4493) — 基于 CryptoJS AES-ECB
 */
import CryptoJS from 'crypto-js'

const BLOCK = 16

const hexToWA = (hex) => CryptoJS.enc.Hex.parse(hex.replace(/^0x/i, '').replace(/\s+/g, ''))

const strToWA = (str) => CryptoJS.enc.Utf8.parse(str)

const waToBytes = (wa) => {
  const hex = CryptoJS.enc.Hex.stringify(wa)
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16)
  return out
}

const bytesToWA = (bytes) => {
  let hex = ''
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0')
  return CryptoJS.enc.Hex.parse(hex)
}

const xorBytes = (a, b) => {
  const out = new Uint8Array(a.length)
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i]
  return out
}

const aesEncryptBlock = (keyWA, blockBytes) => {
  const enc = CryptoJS.AES.encrypt(bytesToWA(blockBytes), keyWA, {
    mode: CryptoJS.mode.ECB,
    padding: CryptoJS.pad.NoPadding,
  })
  return waToBytes(enc.ciphertext)
}

const leftShiftOne = (bytes) => {
  const out = new Uint8Array(BLOCK)
  let overflow = 0
  for (let i = BLOCK - 1; i >= 0; i--) {
    out[i] = ((bytes[i] << 1) | overflow) & 0xff
    overflow = (bytes[i] & 0x80) ? 1 : 0
  }
  return out
}

const generateSubkeys = (keyWA) => {
  const L = aesEncryptBlock(keyWA, new Uint8Array(BLOCK))
  const K1 = leftShiftOne(L)
  if (L[0] & 0x80) K1[BLOCK - 1] ^= 0x87
  const K2 = leftShiftOne(K1)
  if (K1[0] & 0x80) K2[BLOCK - 1] ^= 0x87
  return { K1, K2 }
}

/**
 * @param {string} key - hex（32/48/64 字符）或任意字符串（按 UTF-8 再截断/填充到 16 字节）
 * @param {string|Uint8Array} message
 * @param {'hex'|'utf8'} keyEncoding
 * @returns {string} hex CMAC
 */
export function aesCmac(key, message, keyEncoding = 'hex') {
  let keyWA
  if (keyEncoding === 'hex') {
    let hex = String(key).replace(/^0x/i, '').replace(/\s+/g, '')
    if (hex.length !== 32 && hex.length !== 48 && hex.length !== 64) {
      // 非标准长度：取 SHA256 截断为 16 字节
      keyWA = CryptoJS.SHA256(hexToWA(hex.length ? hex : '00')).clone()
      keyWA.sigBytes = 16
      keyWA.clamp()
    } else {
      keyWA = hexToWA(hex)
    }
  } else {
    const hash = CryptoJS.SHA256(strToWA(String(key)))
    hash.sigBytes = 16
    hash.clamp()
    keyWA = hash
  }

  const msgBytes =
    typeof message === 'string'
      ? new TextEncoder().encode(message)
      : message

  const { K1, K2 } = generateSubkeys(keyWA)

  const n = Math.ceil(msgBytes.length / BLOCK) || 1
  const lastComplete = msgBytes.length > 0 && msgBytes.length % BLOCK === 0

  let X = new Uint8Array(BLOCK)
  for (let i = 0; i < n - 1; i++) {
    const block = msgBytes.slice(i * BLOCK, (i + 1) * BLOCK)
    X = aesEncryptBlock(keyWA, xorBytes(X, block))
  }

  const lastRaw = msgBytes.slice((n - 1) * BLOCK)
  let last = new Uint8Array(BLOCK)
  if (lastComplete) {
    last.set(lastRaw)
    last = xorBytes(last, K1)
  } else {
    last.set(lastRaw)
    last[lastRaw.length] = 0x80
    last = xorBytes(last, K2)
  }

  const T = aesEncryptBlock(keyWA, xorBytes(X, last))
  return Array.from(T)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

export default { aesCmac }
