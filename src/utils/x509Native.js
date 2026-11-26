/**
 * 原生 X.509 证书 / PKCS#10 CSR 解析与签名验证（不依赖 node-forge 对 SM2 / PQC 的支持）。
 *
 * 支持的签名算法：
 * - SM2withSM3（GM/T 0003 / 0004，sm-crypto）
 * - RSA PKCS#1 v1.5（SHA-1 / 224 / 256 / 384 / 512，node-forge，按需动态加载）
 * - ECDSA（P-256 / P-384 / P-521，@noble/curves）
 * - Ed25519（tweetnacl）
 * - 抗量子：ML-DSA / Falcon / SLH-DSA（@noble/post-quantum）
 *
 * 其它算法（如 RSASSA-PSS、Ed448）会抛出 UnsupportedSignatureError，由调用方决定如何展示。
 */
import smCrypto from 'sm-crypto'
import nacl from 'tweetnacl'
import { p256, p384, p521 } from '@noble/curves/nist.js'
import {
  bytesToHex,
  bytesEqual,
  decodeBitStringBytes,
  decodeOid,
  decodeStringNode,
  decodeTimeNode,
  oidName,
  parseDerNode,
  pemBlocks,
  pemToDer,
} from './derCodec.js'
import { PQC_OIDS, PQC_OID_LABELS, OID_TO_PQC_SIGNER } from './pqcAlgorithms.js'

const { sm2 } = smCrypto

export class UnsupportedSignatureError extends Error {
  constructor(oid) {
    super(`暂不支持验证该签名算法：${oidName(oid) || oid}`)
    this.name = 'UnsupportedSignatureError'
    this.oid = oid
  }
}

const RSA_HASH = {
  '1.2.840.113549.1.1.5': 'sha1',
  '1.2.840.113549.1.1.11': 'sha256',
  '1.2.840.113549.1.1.12': 'sha384',
  '1.2.840.113549.1.1.13': 'sha512',
}

const ECDSA_HASH = {
  '1.2.840.10045.4.1': 'sha1',
  '1.2.840.10045.4.3.2': 'sha256',
  '1.2.840.10045.4.3.3': 'sha384',
  '1.2.840.10045.4.3.4': 'sha512',
}

const ED25519_OID = '1.3.101.112'

const NIST_CURVES = {
  '1.2.840.10045.3.1.7': p256,
  '1.3.132.0.34': p384,
  '1.3.132.0.35': p521,
}

const KEY_USAGE_NAMES = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
]

const OID_EXT_BASIC_CONSTRAINTS = '2.5.29.19'
const OID_EXT_KEY_USAGE = '2.5.29.15'
const OID_EXT_SAN = '2.5.29.17'
const OID_CN = '2.5.4.3'
const OID_PKCS9_EXT_REQUEST = '1.2.840.113549.1.9.14'

const binaryOf = (bytes) => {
  let s = ''
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i])
  return s
}

const bytesOfBinary = (bin) => {
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

// ==================== 解析 ====================

/** DN → { fields: [{oid, short, value}], str: 'CN=..., O=...', cn } */
export function parseName(node) {
  const fields = []
  for (const rdn of node.children) {
    for (const atv of rdn.children) {
      const oid = decodeOid(atv.children[0].value)
      fields.push({ oid, short: oidName(oid) || oid, value: decodeStringNode(atv.children[1]) })
    }
  }
  const cnField = fields.find((f) => f.oid === OID_CN)
  return {
    fields,
    str: fields.map((f) => `${f.short}=${f.value}`).join(', '),
    cn: cnField ? cnField.value : '',
  }
}

/** SubjectPublicKeyInfo → { node, raw, algOid, paramOid, keyBytes } */
export function parseSpki(spkiNode) {
  const algSeq = spkiNode.children[0]
  const paramNode = algSeq.children[1]
  return {
    node: spkiNode,
    raw: spkiNode.raw,
    algOid: decodeOid(algSeq.children[0].value),
    paramOid: paramNode && paramNode.tag === 0x06 ? decodeOid(paramNode.value) : '',
    keyBytes: decodeBitStringBytes(spkiNode.children[1]),
  }
}

/** Extensions SEQUENCE → [{ oid, name, critical, valueNode }] */
export function parseExtensionList(seqNode) {
  return seqNode.children.map((ext) => {
    const oid = decodeOid(ext.children[0].value)
    let critical = false
    let idx = 1
    if (ext.children[1] && ext.children[1].tag === 0x01) {
      critical = ext.children[1].value[0] !== 0
      idx = 2
    }
    let valueNode = null
    try {
      valueNode = parseDerNode(ext.children[idx].value, 0)
    } catch {
      valueNode = null
    }
    return { oid, name: oidName(oid) || oid, critical, valueNode }
  })
}

function keyUsageFromNode(valueNode) {
  if (!valueNode || valueNode.tag !== 0x03) return null
  const unused = valueNode.value[0]
  const bytes = valueNode.value.subarray(1)
  const total = bytes.length * 8 - unused
  const usage = {}
  KEY_USAGE_NAMES.forEach((name, i) => {
    if (i < total) usage[name] = ((bytes[Math.floor(i / 8)] >> (7 - (i % 8))) & 1) === 1
  })
  return usage
}

function sansFromNode(valueNode) {
  if (!valueNode || !valueNode.children) return []
  const out = []
  for (const gn of valueNode.children) {
    if (gn.tag === 0x82) out.push(`DNS:${binaryOf(gn.value)}`)
    else if (gn.tag === 0x87) {
      const ip = gn.value.length === 4 ? Array.from(gn.value).join('.') : bytesToHex(gn.value)
      out.push(`IP:${ip}`)
    }
  }
  return out
}

function serialHexOf(valueBytes) {
  let hex = bytesToHex(valueBytes).toUpperCase()
  if (hex.length > 2 && hex.startsWith('00')) hex = hex.slice(2)
  return hex
}

/**
 * 解析 X.509 证书 DER
 * @returns {object} 包含 tbsRaw / sigAlgOid / sigBytes / spki / subject / issuer / 时间 / 扩展等字段
 */
export function parseCertificateDer(der) {
  const root = parseDerNode(der, 0)
  if (root.tag !== 0x30 || root.children.length < 3) {
    throw new Error('不是有效的 X.509 证书（ASN.1 结构错误）')
  }
  const [tbs, sigAlgNode, sigValNode] = root.children
  const c = tbs.children
  let i = 0
  let version = 1
  if (c[0].tagClass === 2 && c[0].tagNumber === 0) {
    version = c[0].children[0].value[0] + 1
    i = 1
  }
  const serialNode = c[i]
  const issuerNode = c[i + 2]
  const validityNode = c[i + 3]
  const subjectNode = c[i + 4]
  const spkiNode = c[i + 5]
  const extWrapper = c.find((n) => n.tagClass === 2 && n.tagNumber === 3)
  const extensions = extWrapper ? parseExtensionList(extWrapper.children[0]) : []
  const getExt = (oid) => extensions.find((e) => e.oid === oid) || null

  const bc = getExt(OID_EXT_BASIC_CONSTRAINTS)
  const isCA = Boolean(
    bc && bc.valueNode && bc.valueNode.children.some((n) => n.tag === 0x01 && n.value[0] !== 0)
  )
  const ku = getExt(OID_EXT_KEY_USAGE)
  const san = getExt(OID_EXT_SAN)

  return {
    kind: 'cert',
    der,
    version,
    tbsRaw: tbs.raw,
    serialHex: serialHexOf(serialNode.value),
    sigAlgOid: decodeOid(sigAlgNode.children[0].value),
    sigBytes: decodeBitStringBytes(sigValNode),
    issuerRaw: issuerNode.raw,
    subjectRaw: subjectNode.raw,
    issuer: parseName(issuerNode),
    subject: parseName(subjectNode),
    notBefore: decodeTimeNode(validityNode.children[0]),
    notAfter: decodeTimeNode(validityNode.children[1]),
    spki: parseSpki(spkiNode),
    extensions,
    isCA,
    keyUsage: ku ? keyUsageFromNode(ku.valueNode) : null,
    sans: san ? sansFromNode(san.valueNode) : [],
    selfIssued: bytesEqual(issuerNode.raw, subjectNode.raw),
  }
}

/**
 * 解析 PKCS#10 CSR DER
 * @returns {object} 包含 criRaw / sigAlgOid / sigBytes / spki / subject / 扩展与属性列表
 */
export function parseCsrDer(der) {
  const root = parseDerNode(der, 0)
  if (root.tag !== 0x30 || root.children.length < 3) {
    throw new Error('不是有效的 PKCS#10 CSR（ASN.1 结构错误）')
  }
  const [cri, sigAlgNode, sigValNode] = root.children
  const subjectNode = cri.children[1]
  const spkiNode = cri.children[2]
  const attrs = cri.children.find((n) => n.tagClass === 2 && n.tagNumber === 0)
  const attributes = []
  let extensions = []
  if (attrs) {
    for (const attr of attrs.children) {
      const oid = decodeOid(attr.children[0].value)
      attributes.push({ oid, name: oidName(oid) || oid })
      if (oid === OID_PKCS9_EXT_REQUEST && attr.children[1] && attr.children[1].children[0]) {
        extensions = parseExtensionList(attr.children[1].children[0])
      }
    }
  }
  const san = extensions.find((e) => e.oid === OID_EXT_SAN)
  return {
    kind: 'csr',
    der,
    criRaw: cri.raw,
    sigAlgOid: decodeOid(sigAlgNode.children[0].value),
    sigBytes: decodeBitStringBytes(sigValNode),
    subject: parseName(subjectNode),
    subjectRaw: subjectNode.raw,
    spki: parseSpki(spkiNode),
    attributes,
    extensions,
    sans: san ? sansFromNode(san.valueNode) : [],
  }
}

/**
 * 从 PEM 文本解析证书或 CSR。若为多个 PEM 块，取第一个可识别块。
 * @returns {{kind: 'cert'|'csr', ...}}
 */
export function parseX509Pem(text) {
  const blocks = pemBlocks(text)
  if (blocks.length) {
    for (const b of blocks) {
      if (/CERTIFICATE REQUEST/.test(b.label)) return parseCsrDer(b.der)
      if (/^(X509 )?CERTIFICATE$/.test(b.label) || b.label === 'TRUSTED CERTIFICATE') {
        return parseCertificateDer(b.der)
      }
    }
    throw new Error('PEM 中未找到证书或 CSR 块')
  }
  // 非 PEM：尝试裸 Base64 / DER
  const der = pemToDer(text)
  try {
    return parseCertificateDer(der)
  } catch {
    return parseCsrDer(der)
  }
}

// ==================== 验签 ====================

/**
 * 用给定 SPKI 验证签名。
 * @returns {Promise<{algorithm: string, valid: boolean}>}
 * @throws {UnsupportedSignatureError} 不支持的算法
 */
export async function verifySignatureWithSpki(sigAlgOid, spkiNode, msgBytes, sigBytes) {
  const spki = spkiNode.children ? parseSpki(spkiNode) : spkiNode

  // 1) 抗量子
  const pqc = OID_TO_PQC_SIGNER.get(sigAlgOid)
  if (pqc) {
    return {
      algorithm: PQC_OID_LABELS[sigAlgOid] || pqc.label,
      valid: Boolean(pqc.impl.verify(sigBytes, msgBytes, spki.keyBytes)),
    }
  }

  // 2) SM2withSM3
  if (sigAlgOid === PQC_OIDS.SM2_WITH_SM3) {
    const ok = sm2.doVerifySignature(Array.from(msgBytes), bytesToHex(sigBytes), bytesToHex(spki.keyBytes), {
      hash: true,
      der: true,
    })
    return { algorithm: 'SM2withSM3', valid: Boolean(ok) }
  }

  // 3) RSA PKCS#1 v1.5（动态加载 node-forge，避免主包体积膨胀）
  if (RSA_HASH[sigAlgOid]) {
    const forge = (await import('node-forge')).default
    const pubKey = forge.pki.publicKeyFromAsn1(forge.asn1.fromDer(binaryOf(spki.raw)))
    const md = forge.md[RSA_HASH[sigAlgOid]].create()
    md.update(binaryOf(msgBytes), 'raw')
    return {
      algorithm: oidName(sigAlgOid) || sigAlgOid,
      valid: Boolean(pubKey.verify(md.digest().getBytes(), binaryOf(sigBytes))),
    }
  }

  // 4) ECDSA（DER 签名，按曲线选择 noble 实现）
  if (ECDSA_HASH[sigAlgOid]) {
    const curve = NIST_CURVES[spki.paramOid]
    if (!curve) throw new UnsupportedSignatureError(sigAlgOid)
    const forge = (await import('node-forge')).default
    const md = forge.md[ECDSA_HASH[sigAlgOid]].create()
    md.update(binaryOf(msgBytes), 'raw')
    const digest = bytesOfBinary(md.digest().getBytes())
    // lowS: false —— X.509 签名不要求低 S（OpenSSL 等实现不做规范化），必须接受两种形式
    const ok = curve.verify(sigBytes, digest, spki.keyBytes, { prehash: false, format: 'der', lowS: false })
    return { algorithm: oidName(sigAlgOid) || sigAlgOid, valid: Boolean(ok) }
  }

  // 5) Ed25519
  if (sigAlgOid === ED25519_OID && spki.algOid === ED25519_OID) {
    const ok = nacl.sign.detached.verify(msgBytes, sigBytes, spki.keyBytes)
    return { algorithm: 'Ed25519', valid: Boolean(ok) }
  }

  throw new UnsupportedSignatureError(sigAlgOid)
}

/** 自签名校验：使用证书/CSR 自身公钥验证自身签名 */
export function verifySelf(parsed) {
  return verifySignatureWithSpki(parsed.sigAlgOid, parsed.spki.node, parsed.kind === 'cert' ? parsed.tbsRaw : parsed.criRaw, parsed.sigBytes)
}

/** 链验证：用颁发者公钥验证子证书签名 */
export function verifyIssuedBy(child, issuer) {
  return verifySignatureWithSpki(child.sigAlgOid, issuer.spki.node, child.tbsRaw, child.sigBytes)
}
