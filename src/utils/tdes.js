// tdes.js — 3DES（TripleDES / DES-EDE3，24 字节密钥 K1|K2|K3），基于 crypto-js
//
// 约定（与 cryptojs-aes.js 保持一致）：
// - 密钥为 48 位十六进制（24 字节）；不足右侧补 '0'，超出截断
// - ECB：输出 Base64 密文
// - CBC / CFB / OFB / CTR：输出 = IV(16 位 hex, 8 字节) + Base64 密文
// - 分组模式（ECB/CBC）使用 PKCS#7 填充；流式反馈模式（CFB/OFB/CTR）不填充，
//   与 OpenSSL / 标准实现的密文长度一致

import CryptoJS from 'crypto-js'

export const TDES_KEY_HEX_LEN = 48
const IV_HEX_LEN = 16
const STREAM_MODES = ['CFB', 'OFB', 'CTR']
export const TDES_MODES = ['ECB', 'CBC', 'CFB', 'OFB', 'CTR']

const MODE_OBJ = {
  ECB: CryptoJS.mode.ECB,
  CBC: CryptoJS.mode.CBC,
  CFB: CryptoJS.mode.CFB,
  OFB: CryptoJS.mode.OFB,
  CTR: CryptoJS.mode.CTR,
}

export function normalizeTdesKey(keyHex) {
  let hex = String(keyHex || '').trim().toLowerCase()
  if (!/^[0-9a-f]*$/.test(hex)) throw new Error('3DES 密钥必须为十六进制字符串')
  while (hex.length < TDES_KEY_HEX_LEN) hex += '0'
  return hex.slice(0, TDES_KEY_HEX_LEN)
}

function resolveMode(mode) {
  const m = String(mode || 'CBC').toUpperCase()
  if (!MODE_OBJ[m]) throw new Error(`3DES 不支持的模式: ${mode}`)
  return m
}

function randomIvHex() {
  const bytes = crypto.getRandomValues(new Uint8Array(IV_HEX_LEN / 2))
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * @param {string} plainText UTF-8 明文
 * @param {string} keyHex 48 位 hex
 * @param {{mode?: string}} options
 */
export function tdesEncrypt(plainText, keyHex, options = {}) {
  const mode = resolveMode(options.mode)
  const key = CryptoJS.enc.Hex.parse(normalizeTdesKey(keyHex))
  const padding = STREAM_MODES.includes(mode) ? CryptoJS.pad.NoPadding : CryptoJS.pad.Pkcs7
  if (mode === 'ECB') {
    return CryptoJS.TripleDES.encrypt(plainText, key, { mode: MODE_OBJ.ECB, padding }).toString()
  }
  const ivHex = randomIvHex()
  const cipher = CryptoJS.TripleDES.encrypt(plainText, key, {
    iv: CryptoJS.enc.Hex.parse(ivHex),
    mode: MODE_OBJ[mode],
    padding,
  }).toString()
  return ivHex + cipher
}

export function tdesDecrypt(encryptedData, keyHex, options = {}) {
  const mode = resolveMode(options.mode)
  const key = CryptoJS.enc.Hex.parse(normalizeTdesKey(keyHex))
  const padding = STREAM_MODES.includes(mode) ? CryptoJS.pad.NoPadding : CryptoJS.pad.Pkcs7
  if (mode === 'ECB') {
    return CryptoJS.TripleDES.decrypt(encryptedData, key, { mode: MODE_OBJ.ECB, padding }).toString(CryptoJS.enc.Utf8)
  }
  if (!encryptedData || encryptedData.length < IV_HEX_LEN) {
    throw new Error('密文格式无效：缺少 IV')
  }
  const iv = CryptoJS.enc.Hex.parse(encryptedData.slice(0, IV_HEX_LEN))
  const body = encryptedData.slice(IV_HEX_LEN)
  return CryptoJS.TripleDES.decrypt(body, key, { iv, mode: MODE_OBJ[mode], padding }).toString(CryptoJS.enc.Utf8)
}
