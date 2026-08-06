/**
 * ZUC 流密码封装（GB/T 33133）
 * 使用 esbuild 预打包的 ESM，避免 Vite 开发态直接加载 CJS 失败
 * 密文格式：ivHex(32) + cipherHex
 */
import zucApi from '../vendor/zuc-bundle.js'

const { zucGenerateKeystream } = zucApi

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')

const hexToBytes = (hex) => {
  const h = String(hex).replace(/\s+/g, '').toLowerCase()
  if (h.length % 2) throw new Error('无效 Hex')
  const out = new Uint8Array(h.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16)
  return out
}

const assertKeyIv = (keyHex, ivHex) => {
  const k = String(keyHex || '').trim().toLowerCase()
  const iv = String(ivHex || '').trim().toLowerCase()
  if (!/^[0-9a-f]{32}$/.test(k)) throw new Error('ZUC 密钥须为 32 位十六进制（128 bit）')
  if (!/^[0-9a-f]{32}$/.test(iv)) throw new Error('ZUC IV 须为 32 位十六进制（128 bit）')
  return { k, iv }
}

const randomIvHex = () => {
  const b = crypto.getRandomValues(new Uint8Array(16))
  return bytesToHex(b)
}

const xorCrypt = (dataBytes, keyHex, ivHex) => {
  const stream = zucGenerateKeystream(keyHex, ivHex, {
    byteLength: dataBytes.length,
    output: 'bytes',
  })
  const out = new Uint8Array(dataBytes.length)
  for (let i = 0; i < dataBytes.length; i++) out[i] = dataBytes[i] ^ stream[i]
  return out
}

/**
 * @param {string} plaintext utf8
 * @param {string} keyHex 32 hex
 * @returns {string} ivHex + cipherHex
 */
export function zucEncrypt(plaintext, keyHex, ivHex) {
  const iv = ivHex || randomIvHex()
  const { k, iv: ivN } = assertKeyIv(keyHex, iv)
  const plain = new TextEncoder().encode(plaintext)
  const cipher = xorCrypt(plain, k, ivN)
  return ivN + bytesToHex(cipher)
}

/**
 * @param {string} payload ivHex + cipherHex
 */
export function zucDecrypt(payload, keyHex) {
  const data = String(payload || '').trim().toLowerCase()
  if (data.length < 34 || data.length % 2) throw new Error('ZUC 密文格式无效')
  const iv = data.slice(0, 32)
  const cipherHex = data.slice(32)
  const { k, iv: ivN } = assertKeyIv(keyHex, iv)
  const cipher = hexToBytes(cipherHex)
  const plain = xorCrypt(cipher, k, ivN)
  return new TextDecoder().decode(plain)
}

export function zucKeystreamHex(keyHex, ivHex, byteLength) {
  const { k, iv } = assertKeyIv(keyHex, ivHex)
  return zucGenerateKeystream(k, iv, { byteLength, output: 'hex' })
}

export default { zucEncrypt, zucDecrypt, zucKeystreamHex }
