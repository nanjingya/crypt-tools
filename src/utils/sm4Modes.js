// sm4Modes.js — SM4 的 CTR 与 GCM 模式（NIST SP 800-38A / SP 800-38D）
//
// 设计：GCM 与 CTR 是对「分组加密函数」的通用构造。这里将它们实现为
// 接受 encBlocks(Uint8Array) → Uint8Array（ECB、无填充、按 16 字节整数倍批量加密）的函数，
// 再以 SM4 作为分组函数。这样可用 AES-GCM（Node crypto）对 GHASH / 计数器逻辑做向量校验。
//
// 输出格式（与工具页其它 SM4 模式一致，均为 hex）：
// - CTR：IV(32 hex, 16 字节) + 密文(hex)，不填充
// - GCM：IV(24 hex, 12 字节) + 密文(hex) + 认证标签(32 hex, 16 字节)

import smCrypto from 'sm-crypto'
import SM4 from './sm-crypto-sm4.js'

const { sm4 } = smCrypto

const BLOCK = 16
const TAG_BYTES = 16
const IV_GCM_BYTES = 12
const IV_CTR_BYTES = 16

const hexOf = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')

const bytesOf = (hex) => {
  if (hex.length % 2 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('无效的十六进制数据')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16)
  return out
}

const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n))

const xorBytes = (a, b) => {
  const out = new Uint8Array(a.length)
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i]
  return out
}

const bigFromBytes = (bytes) => {
  let n = 0n
  for (const b of bytes) n = (n << 8n) | BigInt(b)
  return n
}

const bigToBlock = (n) => {
  const out = new Uint8Array(BLOCK)
  let v = n
  for (let i = BLOCK - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}

// ─── SM4 分组（ECB，无填充，批量） ──────────────────────────────────────────

/** SM4-ECB 批量加密（无填充）：data 长度须为 16 的整数倍 */
export function sm4EcbBlocks(keyHex, data) {
  if (data.length === 0) return new Uint8Array(0)
  if (data.length % BLOCK) throw new Error('SM4 ECB 输入须为 16 字节的整数倍')
  return bytesOf(sm4.encrypt(Array.from(data), keyHex, { mode: 'ecb', padding: 'none' }))
}

// ─── CTR ─────────────────────────────────────────────────────────────────────

/** 计数器 +1（整个 128 位，大端，SP 800-38A CTR） */
const inc128 = (ctr) => {
  for (let i = BLOCK - 1; i >= 0; i--) {
    ctr[i] = (ctr[i] + 1) & 0xff
    if (ctr[i] !== 0) break
  }
}

/** GCM 计数器：仅递增最低 32 位（SP 800-38D inc32） */
const inc32 = (ctr) => {
  for (let i = BLOCK - 1; i >= BLOCK - 4; i--) {
    ctr[i] = (ctr[i] + 1) & 0xff
    if (ctr[i] !== 0) break
  }
}

/** 生成 nBytes 字节的密钥流：E(ctr0), E(ctr0+1), ...（inc 决定计数器递增方式） */
function keystream(encBlocks, ctr0, nBytes, inc) {
  if (nBytes === 0) return new Uint8Array(0)
  const nBlocks = Math.ceil(nBytes / BLOCK)
  const counters = new Uint8Array(nBlocks * BLOCK)
  const ctr = ctr0.slice()
  for (let i = 0; i < nBlocks; i++) {
    counters.set(ctr, i * BLOCK)
    inc(ctr)
  }
  return encBlocks(counters).subarray(0, nBytes)
}

// ─── GHASH / GCM（GF(2^128)，位序与 SP 800-38D 一致） ───────────────────────

const GCM_R = 0xe1n << 120n

/** GF(2^128) 乘法：X、Y 为 128 位整数，X 的最高位对应 SP 800-38D 中的第 0 位 */
function gfMul(X, Y) {
  let Z = 0n
  let V = Y
  for (let i = 127n; i >= 0n; i--) {
    if ((X >> i) & 1n) Z ^= V
    V = V & 1n ? (V >> 1n) ^ GCM_R : V >> 1n
  }
  return Z
}

/** GHASH_H(A || pad || C || pad || len(A)||len(C))，返回 128 位整数 */
function ghash(H, aad, ct) {
  let Y = 0n
  const absorb = (buf) => {
    for (let off = 0; off < buf.length; off += BLOCK) {
      const blk = new Uint8Array(BLOCK)
      blk.set(buf.subarray(off, off + BLOCK))
      Y = gfMul(Y ^ bigFromBytes(blk), H)
    }
  }
  absorb(aad)
  absorb(ct)
  const lens = new Uint8Array(BLOCK)
  const view = new DataView(lens.buffer)
  view.setBigUint64(0, BigInt(aad.length) * 8n)
  view.setBigUint64(8, BigInt(ct.length) * 8n)
  Y = gfMul(Y ^ bigFromBytes(lens), H)
  return Y
}

/**
 * GCM 加密（任意分组函数 encBlocks，128 位标签）
 * @returns {{ ciphertext: Uint8Array, tag: Uint8Array }}
 */
export function gcmSeal(encBlocks, iv, plaintext, aad = new Uint8Array(0)) {
  if (iv.length === 0) throw new Error('GCM IV 不能为空')
  const H = bigFromBytes(encBlocks(new Uint8Array(BLOCK)))
  let J0
  if (iv.length === IV_GCM_BYTES) {
    J0 = new Uint8Array(BLOCK)
    J0.set(iv)
    J0[BLOCK - 1] = 1
  } else {
    J0 = bigToBlock(ghash(H, new Uint8Array(0), iv))
  }
  const ctr0 = J0.slice()
  inc32(ctr0)
  const ciphertext = xorBytes(plaintext, keystream(encBlocks, ctr0, plaintext.length, inc32))
  const S = bigToBlock(ghash(H, aad, ciphertext))
  const tag = xorBytes(S, encBlocks(J0))
  return { ciphertext, tag }
}

/** GCM 解密并校验标签；标签不符抛错 */
export function gcmOpen(encBlocks, iv, ciphertext, tag, aad = new Uint8Array(0)) {
  if (tag.length !== TAG_BYTES) throw new Error('GCM 标签长度须为 16 字节')
  const H = bigFromBytes(encBlocks(new Uint8Array(BLOCK)))
  let J0
  if (iv.length === IV_GCM_BYTES) {
    J0 = new Uint8Array(BLOCK)
    J0.set(iv)
    J0[BLOCK - 1] = 1
  } else {
    J0 = bigToBlock(ghash(H, new Uint8Array(0), iv))
  }
  const S = bigToBlock(ghash(H, aad, ciphertext))
  const expected = xorBytes(S, encBlocks(J0))
  let diff = 0
  for (let i = 0; i < TAG_BYTES; i++) diff |= expected[i] ^ tag[i]
  if (diff !== 0) throw new Error('认证失败：密文、AAD 或密钥/IV 不正确，数据可能被篡改')
  const ctr0 = J0.slice()
  inc32(ctr0)
  return xorBytes(ciphertext, keystream(encBlocks, ctr0, ciphertext.length, inc32))
}

// ─── SM4 工具页接口（hex 密文，格式见文件头） ────────────────────────────────

const normalizeKey = (keyHex) => SM4.standardizeKey(keyHex)
const sm4Blocks = (keyHex) => (data) => sm4EcbBlocks(keyHex, data)
const decodeUtf8 = (bytes) => {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    throw new Error('解密结果不是有效的 UTF-8 文本，请检查密钥与模式')
  }
}

export function sm4CtrEncrypt(plainText, keyHex) {
  const key = normalizeKey(keyHex)
  const iv = randomBytes(IV_CTR_BYTES)
  const pt = new TextEncoder().encode(plainText)
  const ct = xorBytes(pt, keystream(sm4Blocks(key), iv, pt.length, inc128))
  return hexOf(iv) + hexOf(ct)
}

export function sm4CtrDecrypt(encryptedData, keyHex) {
  const key = normalizeKey(keyHex)
  if (!encryptedData || encryptedData.length < IV_CTR_BYTES * 2) throw new Error('密文格式无效：缺少 IV')
  const iv = bytesOf(encryptedData.slice(0, IV_CTR_BYTES * 2))
  const ct = bytesOf(encryptedData.slice(IV_CTR_BYTES * 2))
  return decodeUtf8(xorBytes(ct, keystream(sm4Blocks(key), iv, ct.length, inc128)))
}

export function sm4GcmEncrypt(plainText, keyHex) {
  const key = normalizeKey(keyHex)
  const iv = randomBytes(IV_GCM_BYTES)
  const { ciphertext, tag } = gcmSeal(sm4Blocks(key), iv, new TextEncoder().encode(plainText))
  return hexOf(iv) + hexOf(ciphertext) + hexOf(tag)
}

export function sm4GcmDecrypt(encryptedData, keyHex) {
  const key = normalizeKey(keyHex)
  const minLen = (IV_GCM_BYTES + TAG_BYTES) * 2
  if (!encryptedData || encryptedData.length < minLen) throw new Error('密文格式无效：缺少 IV 或认证标签')
  const iv = bytesOf(encryptedData.slice(0, IV_GCM_BYTES * 2))
  const tag = bytesOf(encryptedData.slice(-TAG_BYTES * 2))
  const ct = bytesOf(encryptedData.slice(IV_GCM_BYTES * 2, -TAG_BYTES * 2))
  return decodeUtf8(gcmOpen(sm4Blocks(key), iv, ct, tag))
}

export const SM4_STREAM_MODES = ['CTR', 'GCM']
