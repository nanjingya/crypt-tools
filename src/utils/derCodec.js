/**
 * 共享 ASN.1 DER 工具：编码器（构造）、解析器（只读树）、PEM 转换与常用 OID 名称表。
 * 供 PQC 证书/CSR、X.509 原生验签、ASN.1 查看器与私钥加密模块复用，避免多处各自实现。
 */

const utf8Encoder = new TextEncoder()
const utf8Decoder = new TextDecoder('utf-8', { fatal: false })

// ==================== 字节与十六进制 / Base64 ====================

export function concatBytes(...chunks) {
  let total = 0
  for (const c of chunks) total += c.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.length
  }
  return out
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function hexToBytes(hex) {
  const clean = String(hex || '').replace(/\s+/g, '').replace(/^0x/i, '')
  if (clean.length % 2 !== 0) throw new Error('无效的十六进制字符串长度')
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error('包含非十六进制字符')
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16)
  return out
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64')
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

export function base64ToBytes(b64) {
  const clean = String(b64 || '').replace(/[^A-Za-z0-9+/=]/g, '')
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(clean, 'base64'))
  const bin = atob(clean)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

// ==================== PEM ====================

/** 提取全部 PEM 块：返回 [{ label, der }] */
export function pemBlocks(text) {
  const out = []
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g
  let m
  while ((m = re.exec(String(text || '')))) {
    out.push({ label: m[1], der: base64ToBytes(m[2]) })
  }
  return out
}

/** 单个 PEM（或裸 Base64）转 DER；不做标签校验 */
export function pemToDer(pem) {
  const blocks = pemBlocks(pem)
  if (blocks.length) return blocks[0].der
  return base64ToBytes(String(pem || '').replace(/\s+/g, ''))
}

export function derToPem(derBytes, label) {
  const b64 = bytesToBase64(derBytes)
  const lines = b64.match(/.{1,64}/g) || [b64]
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}

// ==================== DER 构造 ====================

export function encodeLength(len) {
  if (len < 0x80) return new Uint8Array([len])
  const bytes = []
  let n = len
  while (n > 0) {
    bytes.unshift(n & 0xff)
    n = Math.floor(n / 256)
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes])
}

export function derTag(tag, content) {
  return concatBytes(new Uint8Array([tag]), encodeLength(content.length), content)
}

export const derSeq = (items) => derTag(0x30, concatBytes(...items))
export const derSet = (items) => derTag(0x31, concatBytes(...items))

/** 上下文标签 [tagNo]；constructed=true 时为 EXPLICIT 包装 */
export function derContext(tagNo, items, constructed = true) {
  const tag = (constructed ? 0xa0 : 0x80) | (tagNo & 0x1f)
  const body = items instanceof Uint8Array ? items : concatBytes(...items)
  return derTag(tag, body)
}

export const derBoolean = (val) => new Uint8Array([0x01, 0x01, val ? 0xff : 0x00])

export function derInteger(val) {
  let bytes
  if (typeof val === 'number') {
    bytes = []
    let n = val
    if (n === 0) bytes = [0]
    while (n > 0) {
      bytes.unshift(n & 0xff)
      n = Math.floor(n / 256)
    }
  } else {
    bytes = Array.from(val)
    while (bytes.length > 1 && bytes[0] === 0 && (bytes[1] & 0x80) === 0) bytes.shift()
  }
  if (bytes.length === 0) bytes = [0]
  if (bytes[0] & 0x80) bytes.unshift(0)
  return derTag(0x02, new Uint8Array(bytes))
}

export const derBitString = (bytes, unusedBits = 0) =>
  derTag(0x03, concatBytes(new Uint8Array([unusedBits]), bytes))

export const derOctetString = (bytes) => derTag(0x04, bytes)

export const derNull = () => new Uint8Array([0x05, 0x00])

export function derOid(oidStr) {
  const parts = String(oidStr).split('.').map(Number)
  if (parts.length < 2 || parts.some((n) => Number.isNaN(n))) throw new Error(`无效 OID: ${oidStr}`)
  const out = [parts[0] * 40 + parts[1]]
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]
    const enc = [v & 0x7f]
    v = Math.floor(v / 128)
    while (v > 0) {
      enc.unshift((v & 0x7f) | 0x80)
      v = Math.floor(v / 128)
    }
    out.push(...enc)
  }
  return derTag(0x06, new Uint8Array(out))
}

export const derUtf8 = (str) => derTag(0x0c, utf8Encoder.encode(String(str)))
export const derPrintable = (str) => derTag(0x13, utf8Encoder.encode(String(str)))

/** UTCTime（1950–2049）或 GeneralizedTime，统一使用 UTC "Z" 格式 */
export function derTime(date) {
  const pad = (n) => String(n).padStart(2, '0')
  const y = date.getUTCFullYear()
  const body = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(
    date.getUTCMinutes()
  )}${pad(date.getUTCSeconds())}Z`
  if (y >= 1950 && y <= 2049) return derTag(0x17, utf8Encoder.encode(`${String(y % 100).padStart(2, '0')}${body}`))
  return derTag(0x18, utf8Encoder.encode(`${y}${body}`))
}

export const derAlgId = (oid, paramBytes = null) =>
  paramBytes ? derSeq([derOid(oid), paramBytes]) : derSeq([derOid(oid)])

export const derSpki = (algIdBytes, pubKeyRawBytes) => derSeq([algIdBytes, derBitString(pubKeyRawBytes)])

/** PKCS#8 PrivateKeyInfo（version 0） */
export const derPrivateKeyInfo = (algIdBytes, privateKeyBytes) =>
  derSeq([derInteger(0), algIdBytes, derOctetString(privateKeyBytes)])

// ==================== DER 解析（只读树） ====================

/**
 * 解析单个 TLV，返回 { tag, tagClass, tagNumber, constructed, start, valueStart, end, raw, value, children }
 * 支持多字节标签号；不支持不定长编码（BER indefinite），遇到即抛错。
 */
export function parseDerNode(bytes, offset = 0) {
  if (offset >= bytes.length) throw new Error('DER 解析越界')
  const start = offset
  const tag = bytes[offset++]
  let tagNumber = tag & 0x1f
  if (tagNumber === 0x1f) {
    tagNumber = 0
    let b
    do {
      if (offset >= bytes.length) throw new Error('DER 标签截断')
      b = bytes[offset++]
      tagNumber = tagNumber * 128 + (b & 0x7f)
    } while (b & 0x80)
  }
  if (offset >= bytes.length) throw new Error('DER 长度缺失')
  const lenByte = bytes[offset++]
  let length
  if ((lenByte & 0x80) === 0) {
    length = lenByte
  } else {
    const numBytes = lenByte & 0x7f
    if (numBytes === 0) throw new Error('不支持不定长 (indefinite) 编码')
    if (numBytes > 4) throw new Error('DER 长度字段过长')
    length = 0
    for (let i = 0; i < numBytes; i++) {
      if (offset >= bytes.length) throw new Error('DER 长度截断')
      length = length * 256 + bytes[offset++]
    }
  }
  const valueStart = offset
  const end = valueStart + length
  if (end > bytes.length) throw new Error('DER 节点长度超过缓冲区')
  const constructed = (tag & 0x20) !== 0
  const children = []
  if (constructed) {
    let cur = valueStart
    while (cur < end) {
      const child = parseDerNode(bytes.subarray(0, end), cur)
      children.push(child)
      cur = child.end
    }
  }
  return {
    tag,
    tagClass: tag >> 6, // 0 universal, 1 application, 2 context, 3 private
    tagNumber,
    constructed,
    start,
    valueStart,
    end,
    raw: bytes.subarray(start, end),
    value: bytes.subarray(valueStart, end),
    children,
  }
}

export function decodeOid(valueBytes) {
  if (!valueBytes || !valueBytes.length) return ''
  const first = valueBytes[0]
  const parts = [Math.floor(first / 40), first % 40]
  let acc = 0
  for (let i = 1; i < valueBytes.length; i++) {
    const b = valueBytes[i]
    acc = acc * 128 + (b & 0x7f)
    if ((b & 0x80) === 0) {
      parts.push(acc)
      acc = 0
    }
  }
  return parts.join('.')
}

/** BIT STRING 的有效载荷（去掉 unused-bits 字节） */
export function decodeBitStringBytes(node) {
  if (!node || node.tag !== 0x03 || node.value.length < 1) throw new Error('无效的 BIT STRING 节点')
  return node.value.subarray(1)
}

/** 解析字符串类型节点（UTF8 / Printable / IA5 / T61 / BMP） */
export function decodeStringNode(node) {
  if (!node) return ''
  if (node.tag === 0x1e) {
    // BMPString: UTF-16BE
    let s = ''
    for (let i = 0; i + 1 < node.value.length; i += 2) {
      s += String.fromCharCode((node.value[i] << 8) | node.value[i + 1])
    }
    return s
  }
  if (node.tag === 0x0c) return utf8Decoder.decode(node.value)
  return Array.from(node.value, (b) => String.fromCharCode(b)).join('')
}

/** UTCTime / GeneralizedTime → Date（无法解析返回 null） */
export function decodeTimeNode(node) {
  if (!node) return null
  const s = String(decodeStringNode(node)).trim()
  let m
  if (node.tag === 0x17 && (m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/))) {
    const yy = Number(m[1])
    const year = yy >= 50 ? 1900 + yy : 2000 + yy
    return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])))
  }
  if (node.tag === 0x18 && (m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/))) {
    return new Date(
      Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]))
    )
  }
  return null
}

// ==================== 常用 OID 名称 ====================

export const OID_NAMES = {
  // DN 属性
  '2.5.4.3': 'CN',
  '2.5.4.4': 'SN',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.9': 'street',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.12': 'title',
  '2.5.4.42': 'GN',
  '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC',
  // 公钥算法
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.10045.2.1': 'ecPublicKey',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '1.2.156.10197.1.301': 'SM2 曲线 (sm2p256v1)',
  '1.2.840.10045.3.1.7': 'P-256 (secp256r1)',
  '1.3.132.0.34': 'P-384 (secp384r1)',
  '1.3.132.0.35': 'P-521 (secp521r1)',
  '1.3.132.0.10': 'secp256k1',
  // 签名算法
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.2.156.10197.1.501': 'SM2-with-SM3',
  // 对称 / KDF / PBES2（私钥加密）
  '1.2.840.113549.1.5.12': 'PBKDF2',
  '1.2.840.113549.1.5.13': 'PBES2',
  '1.2.840.113549.2.7': 'hmacWithSHA1',
  '1.2.840.113549.2.9': 'hmacWithSHA256',
  '1.2.840.113549.2.11': 'hmacWithSHA512',
  '2.16.840.1.101.3.4.1.2': 'aes128-CBC',
  '2.16.840.1.101.3.4.1.22': 'aes192-CBC',
  '2.16.840.1.101.3.4.1.42': 'aes256-CBC',
  // NIST PQC
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44 (FIPS 204)',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65 (FIPS 204)',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87 (FIPS 204)',
  '2.16.840.1.101.3.4.4.1': 'ML-KEM-512 (FIPS 203)',
  '2.16.840.1.101.3.4.4.2': 'ML-KEM-768 (FIPS 203)',
  '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024 (FIPS 203)',
  '1.3.9999.3.6': 'Falcon-512 (FN-DSA Draft)',
  '1.3.9999.3.9': 'Falcon-1024 (FN-DSA Draft)',
  // X.509 扩展
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.37': 'extKeyUsage',
  '2.5.29.72': 'subjectAltPublicKeyInfo (Catalyst)',
  '2.5.29.73': 'altSignatureAlgorithm (Catalyst)',
  '2.5.29.74': 'altSignatureValue (Catalyst)',
  '1.2.156.112562.2.3.2.1': 'deltaCertificateRequest (XuanKey)',
  '1.2.156.112562.2.3.2.2': 'deltaCertificateRequestSignature (XuanKey)',
  '1.2.156.112562.2.3.2.3': 'pqcExtensionProtectionKey (ML-KEM)',
  // CSR 属性
  '1.2.840.113549.1.9.7': 'challengePassword',
  '1.2.840.113549.1.9.14': 'extensionRequest',
  // PKCS#7 / CMS
  '1.2.840.113549.1.7.1': 'data',
  '1.2.840.113549.1.7.2': 'signedData',
  '1.2.840.113549.1.7.3': 'envelopedData',
  '1.2.840.113549.1.7.6': 'encryptedData',
}

export const oidName = (oid) => OID_NAMES[oid] || ''

// ==================== 通用标签名 ====================

const UNIVERSAL_TAG_NAMES = {
  1: 'BOOLEAN',
  2: 'INTEGER',
  3: 'BIT STRING',
  4: 'OCTET STRING',
  5: 'NULL',
  6: 'OBJECT IDENTIFIER',
  10: 'ENUMERATED',
  12: 'UTF8String',
  16: 'SEQUENCE',
  17: 'SET',
  19: 'PrintableString',
  20: 'T61String',
  22: 'IA5String',
  23: 'UTCTime',
  24: 'GeneralizedTime',
  30: 'BMPString',
}

/** 人类可读的标签名，例如 "SEQUENCE"、"[0] (context)" */
export function tagLabel(node) {
  if (node.tagClass === 0) return UNIVERSAL_TAG_NAMES[node.tagNumber] || `UNIVERSAL ${node.tagNumber}`
  if (node.tagClass === 2) return `[${node.tagNumber}] CONTEXT`
  if (node.tagClass === 1) return `[APPLICATION ${node.tagNumber}]`
  return `[PRIVATE ${node.tagNumber}]`
}
