/**
 * PKCS#8 私钥加密 / 解密（PBES2 = PBKDF2 + AES-CBC，RFC 8018 / PKCS#5 v2.1）
 *
 * - 加密：EncryptedPrivateKeyInfo（-----BEGIN ENCRYPTED PRIVATE KEY-----）
 * - 解密：支持 PBKDF2 的 PRF：HMAC-SHA1 / SHA256 / SHA384 / SHA512；
 *         加密算法：AES-128/192/256-CBC
 * - 与 OpenSSL 互通：openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256
 *
 * 安全提示：PBES2 只提供机密性，没有完整性校验（CBC 无 MAC）。错误口令通常表现为 padding 错误，
 * 但仍有极小概率解出“看似合法”的数据，解密结果应再用 pkcs8 解析/公钥比对确认。
 */
import {
  decodeOid,
  derInteger,
  derNull,
  derOctetString,
  derOid,
  derSeq,
  derToPem,
  parseDerNode,
  pemBlocks,
} from './derCodec.js'

export const OID_PBES2 = '1.2.840.113549.1.5.13'
export const OID_PBKDF2 = '1.2.840.113549.1.5.12'

/** PRF OID → WebCrypto 哈希名 */
const PRF_BY_OID = {
  '1.2.840.113549.2.7': { name: 'SHA-1', oid: '1.2.840.113549.2.7' },
  '1.2.840.113549.2.9': { name: 'SHA-256', oid: '1.2.840.113549.2.9' },
  '1.2.840.113549.2.10': { name: 'SHA-384', oid: '1.2.840.113549.2.10' },
  '1.2.840.113549.2.11': { name: 'SHA-512', oid: '1.2.840.113549.2.11' },
}

/** 加密算法 OID → 密钥长度（字节） */
const CIPHER_BY_OID = {
  '2.16.840.1.101.3.4.1.2': { keyLen: 16, label: 'AES-128-CBC' },
  '2.16.840.1.101.3.4.1.22': { keyLen: 24, label: 'AES-192-CBC' },
  '2.16.840.1.101.3.4.1.42': { keyLen: 32, label: 'AES-256-CBC' },
}

const CIPHER_OID_BY_BITS = { 128: '2.16.840.1.101.3.4.1.2', 192: '2.16.840.1.101.3.4.1.22', 256: '2.16.840.1.101.3.4.1.42' }

const PRF_LABEL = {
  'SHA-1': 'hmacWithSHA1',
  'SHA-256': 'hmacWithSHA256',
  'SHA-384': 'hmacWithSHA384',
  'SHA-512': 'hmacWithSHA512',
}

export const MIN_ITERATIONS = 10000
export const MAX_ITERATIONS = 10000000
export const DEFAULT_ITERATIONS = 600000

function randomBytes(n) {
  const out = new Uint8Array(n)
  crypto.getRandomValues(out)
  return out
}

/** PBKDF2 派生 AES 密钥并执行 AES-CBC（WebCrypto 自动 PKCS#7 填充） */
async function deriveAesKey(password, salt, iterations, hashName, keyLen) {
  const pwKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: hashName },
    pwKey,
    { name: 'AES-CBC', length: keyLen * 8 },
    false,
    ['encrypt', 'decrypt']
  )
}

/**
 * 加密 PKCS#8 私钥 DER，返回 EncryptedPrivateKeyInfo DER
 * @param {Uint8Array} pkcs8Der
 * @param {string} password
 * @param {{ iterations?: number, prf?: 'SHA-1'|'SHA-256'|'SHA-384'|'SHA-512', cipherBits?: 128|192|256 }} [opts]
 */
export async function encryptPkcs8Der(pkcs8Der, password, opts = {}) {
  if (!password) throw new Error('口令不能为空')
  const iterations = Number(opts.iterations ?? DEFAULT_ITERATIONS)
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error(`迭代次数需在 ${MIN_ITERATIONS} 与 ${MAX_ITERATIONS} 之间`)
  }
  const prfName = opts.prf || 'SHA-256'
  const prfOid = Object.keys(PRF_BY_OID).find((k) => PRF_BY_OID[k].name === prfName)
  if (!prfOid) throw new Error(`不支持的 PRF：${prfName}`)
  const cipherBits = Number(opts.cipherBits || 256)
  const cipherOid = CIPHER_OID_BY_BITS[cipherBits]
  if (!cipherOid) throw new Error(`不支持的 AES 密钥长度：${cipherBits}`)
  const keyLen = CIPHER_BY_OID[cipherOid].keyLen

  const salt = randomBytes(16)
  const iv = randomBytes(16)
  const aesKey = await deriveAesKey(password, salt, iterations, prfName, keyLen)
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, pkcs8Der))

  const pbkdf2Params = derSeq([
    derOctetString(salt),
    derInteger(iterations),
    derInteger(keyLen),
    derSeq([derOid(prfOid), derNull()]),
  ])
  const kdf = derSeq([derOid(OID_PBKDF2), pbkdf2Params])
  const scheme = derSeq([derOid(cipherOid), derOctetString(iv)])
  const algId = derSeq([derOid(OID_PBES2), derSeq([kdf, scheme])])
  return derSeq([algId, derOctetString(ciphertext)])
}

/**
 * 解析 EncryptedPrivateKeyInfo（不解密），返回参数信息
 * @returns {{ prf: string, prfOid: string, iterations: number, keyLen: number, cipherOid: string, cipherLabel: string, salt: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array }}
 */
export function parseEncryptedPkcs8Der(der) {
  const root = parseDerNode(der, 0)
  if (root.tag !== 0x30 || root.children.length !== 2) throw new Error('不是有效的 EncryptedPrivateKeyInfo')
  const [algNode, dataNode] = root.children
  if (dataNode.tag !== 0x04) throw new Error('EncryptedPrivateKeyInfo 缺少加密数据')
  const algOid = decodeOid(algNode.children[0].value)
  if (algOid !== OID_PBES2) throw new Error(`暂不支持的加密方案：${algOid}（仅支持 PBES2）`)
  const params = algNode.children[1]
  const kdfSeq = params.children[0]
  const schemeSeq = params.children[1]
  if (decodeOid(kdfSeq.children[0].value) !== OID_PBKDF2) {
    throw new Error('PBES2 的密钥派生函数不是 PBKDF2')
  }
  const kdfParams = kdfSeq.children[1]
  const saltNode = kdfParams.children[0]
  const iterNode = kdfParams.children[1]
  let keyLen = null
  let prfOid = '1.2.840.113549.2.7' // 默认 hmacWithSHA1
  for (const child of kdfParams.children.slice(2)) {
    if (child.tag === 0x02) keyLen = child.value.reduce((acc, b) => acc * 256 + b, 0)
    else if (child.tag === 0x30) prfOid = decodeOid(child.children[0].value)
  }
  const prf = PRF_BY_OID[prfOid]
  if (!prf) throw new Error(`不支持的 PBKDF2 PRF：${prfOid}`)
  const cipherOid = decodeOid(schemeSeq.children[0].value)
  const cipher = CIPHER_BY_OID[cipherOid]
  if (!cipher) throw new Error(`不支持的加密算法：${cipherOid}（支持 AES-128/192/256-CBC）`)
  if (keyLen !== null && keyLen !== cipher.keyLen) throw new Error('PBKDF2 keyLength 与加密算法不一致')
  const iterations = iterNode.value.reduce((acc, b) => acc * 256 + b, 0)
  return {
    prf: prf.name,
    prfOid,
    prfLabel: PRF_LABEL[prf.name],
    iterations,
    keyLen: cipher.keyLen,
    cipherOid,
    cipherLabel: cipher.label,
    salt: saltNode.value,
    iv: schemeSeq.children[1].value,
    ciphertext: dataNode.value,
  }
}

/**
 * 解密 EncryptedPrivateKeyInfo DER，返回 PKCS#8 PrivateKeyInfo DER
 * @returns {Promise<{ pkcs8Der: Uint8Array, info: object }>}
 */
export async function decryptPkcs8Der(encDer, password) {
  const info = parseEncryptedPkcs8Der(encDer)
  const aesKey = await deriveAesKey(password, info.salt, info.iterations, info.prf, info.keyLen)
  let plain
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: info.iv }, aesKey, info.ciphertext))
  } catch {
    throw new Error('解密失败：口令错误或数据已损坏（PBES2/AES-CBC 填充校验未通过）')
  }
  // 基本结构校验：必须是 PKCS#8 SEQUENCE
  try {
    const n = parseDerNode(plain, 0)
    if (n.tag !== 0x30) throw new Error('not seq')
  } catch {
    throw new Error('解密失败：口令错误或数据已损坏（解出的内容不是 PKCS#8 结构）')
  }
  return { pkcs8Der: plain, info }
}

// ==================== PEM 辅助 ====================

/** 从 PEM 中提取私钥 PKCS#8 DER 或 EncryptedPrivateKeyInfo DER */
export function readPrivateKeyPem(text) {
  const blocks = pemBlocks(text)
  const enc = blocks.find((b) => b.label === 'ENCRYPTED PRIVATE KEY')
  if (enc) return { encrypted: true, der: enc.der }
  const plain = blocks.find((b) => b.label === 'PRIVATE KEY')
  if (plain) return { encrypted: false, der: plain.der }
  throw new Error('未找到 PRIVATE KEY 或 ENCRYPTED PRIVATE KEY 块（请输入 PKCS#8 格式私钥）')
}

export function encryptedPem(der) {
  return derToPem(der, 'ENCRYPTED PRIVATE KEY')
}

export function plainPem(der) {
  return derToPem(der, 'PRIVATE KEY')
}

/** 将 PEM 私钥加密为 ENCRYPTED PRIVATE KEY PEM */
export async function encryptPrivateKeyPem(pem, password, opts = {}) {
  const { encrypted, der } = readPrivateKeyPem(pem)
  if (encrypted) throw new Error('输入已是加密私钥，请使用解密功能')
  const enc = await encryptPkcs8Der(der, password, opts)
  return { pem: encryptedPem(enc), info: parseEncryptedPkcs8Der(enc) }
}

/** 将 ENCRYPTED PRIVATE KEY PEM 解密为 PKCS#8 PRIVATE KEY PEM */
export async function decryptPrivateKeyPem(pem, password) {
  const { encrypted, der } = readPrivateKeyPem(pem)
  if (!encrypted) throw new Error('输入不是加密私钥（ENCRYPTED PRIVATE KEY）')
  const { pkcs8Der, info } = await decryptPkcs8Der(der, password)
  return { pem: plainPem(pkcs8Der), info }
}

export { PRF_LABEL, CIPHER_OID_BY_BITS }
