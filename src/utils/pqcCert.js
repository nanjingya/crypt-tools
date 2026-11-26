/**
 * 抗量子证书 (X.509 v3) 与 CSR (PKCS#10) 生成与验证工具
 *
 * 参考 XuanKey (BJCA Gaia P10Util) 的抗量子 CSR 设计，并扩展支持自签名 X.509 v3 证书：
 * - 算法形态 (shape):
 *   - pure   : 纯抗量子（ML-DSA / Falcon / SLH-DSA）
 *   - hybrid : 传统 + 抗量子混合（外层 SM2 或 RSA-2048，内层 PQC）
 *     * CSR 采用 XuanKey / BJCA Gaia DeltaCertificateRequest 扩展属性：
 *       - 1.2.156.112562.2.3.2.1 (deltaCertificateRequest): DeltaCertificateRequestValue
 *       - 1.2.156.112562.2.3.2.2 (deltaCertificateRequestSignature): PQC 对不含该属性的 CRI 的签名
 *     * X.509 v3 证书采用 ITU-T X.509 Catalyst 混合扩展：
 *       - 2.5.29.72 (subjectAltPublicKeyInfo)
 *       - 2.5.29.73 (altSignatureAlgorithm)
 *       - 2.5.29.74 (altSignatureValue)
 * - 证书模式 (certificate):
 *   - single : 单证书（仅签名密钥）
 *   - double : 双证书（额外生成 ML-KEM-512/768/1024 加密/保护密钥对，并以 SPKI 形式写入属性/扩展 1.2.156.112562.2.3.2.3）
 *
 * 模块分层：
 * - pqcAlgorithms.js : OID、参数集与 @noble/post-quantum 实现注册表
 * - derCodec.js      : DER 编码/解码、PEM 工具（与 ASN.1 查看器等共享）
 * - x509Native.js    : X.509 / CSR 解析与签名验证（SM2 / RSA / ECDSA / Ed25519 / PQC）
 *
 * 注：本工具基于 NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) 与 Falcon 草案实现，
 * 用于抗量子迁移研究、联调与演示；当前尚无公开的国密抗量子标准。
 * 与 XuanKey 的互通性需使用其生成的样本进行交叉验证（见 scripts/interop-openssl.mjs 与联调说明）。
 */

import smCrypto from 'sm-crypto'
import {
  bytesToHex,
  hexToBytes,
  decodeOid,
  decodeBitStringBytes,
  parseDerNode,
  pemToDer,
  derToPem,
  derSeq,
  derSet,
  derContext,
  derBoolean,
  derInteger,
  derBitString,
  derOctetString,
  derNull,
  derOid,
  derUtf8,
  derPrintable,
  derTime,
  derAlgId,
  derSpki,
  derPrivateKeyInfo,
} from './derCodec.js'
import {
  PQC_OIDS,
  PQC_OID_LABELS,
  PQC_SIGN_PROFILES,
  PQC_KEM_PROFILES,
  getSignProfile,
  getKemProfile,
} from './pqcAlgorithms.js'
import { verifySignatureWithSpki } from './x509Native.js'

const { sm2 } = smCrypto

export { PQC_OIDS, PQC_OID_LABELS, PQC_SIGN_PROFILES, PQC_KEM_PROFILES, derToPem, pemToDer }

const utf8Encoder = new TextEncoder()

// ==================== Subject DN 与扩展构造 ====================

const DN_FIELDS = [
  { key: 'C', oid: '2.5.4.6', printable: true },
  { key: 'ST', oid: '2.5.4.8', printable: false },
  { key: 'L', oid: '2.5.4.7', printable: false },
  { key: 'O', oid: '2.5.4.10', printable: false },
  { key: 'OU', oid: '2.5.4.11', printable: false },
  { key: 'CN', oid: '2.5.4.3', printable: false },
]

function encodeSubjectName(subject = {}) {
  const rdns = []
  for (const field of DN_FIELDS) {
    const raw = subject[field.key]
    const val = raw == null ? '' : String(raw).trim()
    if (!val) continue
    const strNode =
      field.printable && /^[A-Za-z0-9 '()+,\-./:=?]+$/.test(val) ? derPrintable(val) : derUtf8(val)
    rdns.push(derSet([derSeq([derOid(field.oid), strNode])]))
  }
  if (rdns.length === 0) {
    rdns.push(derSet([derSeq([derOid('2.5.4.3'), derUtf8('pqc.example.com')])]))
  }
  return derSeq(rdns)
}

function encodeExtension(oid, valueBytes, critical = false) {
  const items = [derOid(oid)]
  if (critical) items.push(derBoolean(true))
  items.push(derOctetString(valueBytes))
  return derSeq(items)
}

function encodeBasicConstraints(isCA) {
  return isCA ? derSeq([derBoolean(true)]) : derSeq([])
}

function encodeKeyUsage(isCA, isDouble) {
  // Bit positions: 0=digitalSignature, 1=nonRepudiation, 2=keyEncipherment, 5=keyCertSign, 6=cRLSign
  let byte0 = 0x80 // digitalSignature (bit 0 -> 0x80)
  if (isCA) {
    byte0 |= 0x04 | 0x02 // keyCertSign (bit 5 -> 0x04), cRLSign (bit 6 -> 0x02)
  } else if (isDouble) {
    byte0 |= 0x40 | 0x20 // contentCommitment + keyEncipherment
  } else {
    byte0 |= 0x40 // contentCommitment
  }
  // 计算尾部未用位数
  let unused = 0
  let mask = 1
  while (unused < 8 && (byte0 & mask) === 0) {
    unused++
    mask <<= 1
  }
  return derBitString(new Uint8Array([byte0]), unused)
}

function encodeSanExtension(sanList) {
  const names = []
  for (const raw of sanList || []) {
    const entry = String(raw || '').trim()
    if (!entry) continue
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(entry)) {
      const parts = entry.split('.').map(Number)
      if (parts.every((n) => n >= 0 && n <= 255)) {
        names.push(derContext(7, new Uint8Array(parts), false))
        continue
      }
    }
    names.push(derContext(2, utf8Encoder.encode(entry), false)) // dNSName
  }
  if (!names.length) return null
  return encodeExtension(PQC_OIDS.SUBJECT_ALT_NAME, derSeq(names), false)
}

function randomSerialBytes() {
  const buf = new Uint8Array(16)
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(buf)
  } else {
    for (let i = 0; i < buf.length; i++) buf[i] = Math.floor(Math.random() * 256)
  }
  buf[0] = (buf[0] & 0x7f) | 0x01 // 确保正数且非零
  return buf
}

// ==================== 传统算法（SM2 / RSA-2048）密钥与签名 ====================

function generateSm2KeyPair() {
  const kp = sm2.generateKeyPairHex()
  // SM2 公钥为 04 || X || Y (65 字节 = 130 hex)
  let pubHex = kp.publicKey
  if (pubHex.length === 128) pubHex = '04' + pubHex
  const pubBytes = hexToBytes(pubHex)
  const privBytes = hexToBytes(kp.privateKey.padStart(64, '0'))
  const algId = derAlgId(PQC_OIDS.EC_PUBLIC_KEY, derOid(PQC_OIDS.SM2_CURVE))
  const spkiDer = derSpki(algId, pubBytes)
  const ecPrivateKey = derSeq([
    derInteger(1),
    derOctetString(privBytes),
    derContext(0, [derOid(PQC_OIDS.SM2_CURVE)]),
    derContext(1, [derBitString(pubBytes)]),
  ])
  const pkcs8Der = derPrivateKeyInfo(algId, ecPrivateKey)
  return {
    type: 'sm2',
    algorithm: 'SM2-256',
    oid: PQC_OIDS.SM2_CURVE,
    signAlgOid: PQC_OIDS.SM2_WITH_SM3,
    signAlgIdDer: derAlgId(PQC_OIDS.SM2_WITH_SM3),
    spkiDer,
    publicKeyHex: pubHex,
    privateKeyHex: kp.privateKey,
    publicKeyPem: derToPem(spkiDer, 'PUBLIC KEY'),
    privateKeyPem: derToPem(pkcs8Der, 'PRIVATE KEY'),
    sign(tbsBytes) {
      const sigHex = sm2.doSignature(Array.from(tbsBytes), kp.privateKey, { hash: true, der: true })
      return hexToBytes(sigHex)
    },
  }
}

async function generateRsaKeyPair(rsaSignature = 'SHA256WithRSA') {
  const forge = (await import('node-forge')).default
  const kp = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 })
  const spkiDerStr = forge.asn1.toDer(forge.pki.publicKeyToAsn1(kp.publicKey)).getBytes()
  const spkiDer = new Uint8Array(spkiDerStr.length)
  for (let i = 0; i < spkiDerStr.length; i++) spkiDer[i] = spkiDerStr.charCodeAt(i)

  const privPem = forge.pki.privateKeyToPem(kp.privateKey)
  const pubPem = forge.pki.publicKeyToPem(kp.publicKey)
  const useSha1 = rsaSignature === 'SHA1WithRSA'
  const signAlgOid = useSha1 ? PQC_OIDS.SHA1_WITH_RSA : PQC_OIDS.SHA256_WITH_RSA
  const signAlgIdDer = derAlgId(signAlgOid, derNull())

  return {
    type: 'rsa',
    algorithm: `RSA-2048 (${useSha1 ? 'SHA1WithRSA' : 'SHA256WithRSA'})`,
    oid: PQC_OIDS.RSA_ENCRYPTION,
    signAlgOid,
    signAlgIdDer,
    spkiDer,
    publicKeyHex: bytesToHex(spkiDer),
    privateKeyHex: '',
    publicKeyPem: pubPem,
    privateKeyPem: privPem,
    sign(tbsBytes) {
      const md = useSha1 ? forge.md.sha1.create() : forge.md.sha256.create()
      let bin = ''
      for (let i = 0; i < tbsBytes.length; i++) bin += String.fromCharCode(tbsBytes[i])
      md.update(bin, 'raw')
      const sigBin = kp.privateKey.sign(md)
      const out = new Uint8Array(sigBin.length)
      for (let i = 0; i < sigBin.length; i++) out[i] = sigBin.charCodeAt(i)
      return out
    },
  }
}

// ==================== PQC 密钥对（ML-DSA / Falcon / SLH-DSA / ML-KEM） ====================

function generatePqcSignKeyPair(family, param) {
  const profile = getSignProfile(family, param)
  const { publicKey, secretKey } = profile.impl.keygen()
  const algIdDer = derAlgId(profile.oid)
  const spkiDer = derSpki(algIdDer, publicKey)
  const pkcs8Der = derPrivateKeyInfo(algIdDer, secretKey)
  return {
    family,
    param: profile.value,
    algorithm: profile.label,
    oid: profile.oid,
    algIdDer,
    spkiDer,
    publicKey,
    secretKey,
    publicKeyBytes: publicKey.length,
    privateKeyBytes: secretKey.length,
    publicKeyHex: bytesToHex(publicKey),
    privateKeyHex: bytesToHex(secretKey),
    publicKeyPem: derToPem(spkiDer, 'PUBLIC KEY'),
    privateKeyPem: derToPem(pkcs8Der, 'PRIVATE KEY'),
    sign(msgBytes) {
      return profile.impl.sign(msgBytes, secretKey)
    },
  }
}

function generateMlKemKeyPair(bits) {
  const profile = getKemProfile(bits)
  const { publicKey, secretKey } = profile.impl.keygen()
  const algIdDer = derAlgId(profile.oid)
  const spkiDer = derSpki(algIdDer, publicKey)
  const pkcs8Der = derPrivateKeyInfo(algIdDer, secretKey)
  return {
    bits: profile.value,
    algorithm: profile.label,
    oid: profile.oid,
    algIdDer,
    spkiDer,
    publicKey,
    secretKey,
    publicKeyBytes: publicKey.length,
    privateKeyBytes: secretKey.length,
    publicKeyHex: bytesToHex(publicKey),
    privateKeyHex: bytesToHex(secretKey),
    publicKeyPem: derToPem(spkiDer, 'PUBLIC KEY'),
    privateKeyPem: derToPem(pkcs8Der, 'PRIVATE KEY'),
  }
}

// ==================== CSR (PKCS#10) 构造（对齐 XuanKey / Gaia P10Util 的结构） ====================

function buildAttribute(oid, valueNode) {
  return derSeq([derOid(oid), derSet([valueNode])])
}

/**
 * 构造 DeltaCertificateRequestValue（与 XuanKey gaia-provider 字节结构一致）：
 * SEQUENCE {
 *   subject            [0] EXPLICIT Name OPTIONAL,
 *   subjectPKInfo      SubjectPublicKeyInfo,
 *   extensions         [1] EXPLICIT Extensions OPTIONAL,
 *   signatureAlgorithm [2] EXPLICIT AlgorithmIdentifier OPTIONAL
 * }
 */
function buildDeltaCertificateRequestValue(pqcSpkiDer, pqcAlgIdDer) {
  return derSeq([pqcSpkiDer, derContext(2, [pqcAlgIdDer], true)])
}

function buildCsr({ shape, subjectDer, pqcKey, tradKey, kemKey, sanList }) {
  const baseAttrs = []

  // 可选 SAN 作为 PKCS#9 extensionRequest
  const sanExt = encodeSanExtension(sanList)
  if (sanExt) {
    baseAttrs.push(buildAttribute(PQC_OIDS.PKCS9_EXTENSION_REQUEST, derSeq([sanExt])))
  }

  // 双证书模式：附加 ML-KEM 加密公钥（1.2.156.112562.2.3.2.3）
  if (kemKey) {
    baseAttrs.push(buildAttribute(PQC_OIDS.PQC_EXT_PROTECTION_KEY, kemKey.spkiDer))
  }

  if (shape === 'pure') {
    const cri = derSeq([derInteger(0), subjectDer, pqcKey.spkiDer, derContext(0, baseAttrs, true)])
    const sig = pqcKey.sign(cri)
    const csrDer = derSeq([cri, pqcKey.algIdDer, derBitString(sig)])
    return { csrDer, csrPem: derToPem(csrDer, 'CERTIFICATE REQUEST') }
  }

  // Hybrid 模式：按 XuanKey P10Util.generatorP10PQCMix 两阶段签名
  // 1) 加入 deltaCertificateRequest 属性（不含 deltaCertificateRequestSignature）
  const deltaValue = buildDeltaCertificateRequestValue(pqcKey.spkiDer, pqcKey.algIdDer)
  const deltaAttr = buildAttribute(PQC_OIDS.DELTA_CERT_REQUEST, deltaValue)
  const attrsForPqc = [...baseAttrs, deltaAttr]
  const criForPqc = derSeq([derInteger(0), subjectDer, tradKey.spkiDer, derContext(0, attrsForPqc, true)])

  // 2) 用 PQC 私钥对不含签名属性的 CRI 签名，并追加 deltaCertificateRequestSignature 属性
  const pqcSig = pqcKey.sign(criForPqc)
  const deltaSigAttr = buildAttribute(PQC_OIDS.DELTA_CERT_REQUEST_SIG, derBitString(pqcSig))
  const finalAttrs = [...attrsForPqc, deltaSigAttr]
  const finalCri = derSeq([derInteger(0), subjectDer, tradKey.spkiDer, derContext(0, finalAttrs, true)])

  // 3) 用传统私钥（SM2 / RSA）对完整 CRI 进行外层签名
  const tradSig = tradKey.sign(finalCri)
  const csrDer = derSeq([finalCri, tradKey.signAlgIdDer, derBitString(tradSig)])
  return { csrDer, csrPem: derToPem(csrDer, 'CERTIFICATE REQUEST') }
}

// ==================== X.509 v3 自签名证书构造 ====================

function buildSelfSignedCert({ shape, subjectDer, pqcKey, tradKey, kemKey, days, isCA, sanList }) {
  const serialBytes = randomSerialBytes()
  const now = new Date()
  const notBefore = new Date(now.getTime() - 60 * 1000)
  const notAfter = new Date(now.getTime() + Math.max(1, Number(days) || 365) * 86400 * 1000)
  const validity = derSeq([derTime(notBefore), derTime(notAfter)])

  const commonExts = [
    encodeExtension(PQC_OIDS.BASIC_CONSTRAINTS, encodeBasicConstraints(Boolean(isCA)), true),
    encodeExtension(PQC_OIDS.KEY_USAGE, encodeKeyUsage(Boolean(isCA), Boolean(kemKey)), true),
  ]
  const sanExt = encodeSanExtension(sanList)
  if (sanExt) commonExts.push(sanExt)
  if (kemKey) {
    commonExts.push(encodeExtension(PQC_OIDS.PQC_EXT_PROTECTION_KEY, kemKey.spkiDer, false))
  }

  if (shape === 'pure') {
    const tbs = derSeq([
      derContext(0, [derInteger(2)], true), // v3
      derInteger(serialBytes),
      pqcKey.algIdDer,
      subjectDer, // issuer = subject
      validity,
      subjectDer,
      pqcKey.spkiDer,
      derContext(3, [derSeq(commonExts)], true),
    ])
    const sig = pqcKey.sign(tbs)
    const certDer = derSeq([tbs, pqcKey.algIdDer, derBitString(sig)])
    return {
      certDer,
      certPem: derToPem(certDer, 'CERTIFICATE'),
      serialHex: bytesToHex(serialBytes).toUpperCase(),
      notBefore: notBefore.toISOString(),
      notAfter: notAfter.toISOString(),
    }
  }

  // Hybrid X.509 v3（ITU-T X.509 Catalyst 混合证书两阶段签名）：
  // 1) TBS（含 subjectAltPublicKeyInfo + altSignatureAlgorithm，不含 altSignatureValue）
  const extsForAlt = [
    ...commonExts,
    encodeExtension(PQC_OIDS.SUBJECT_ALT_PUBLIC_KEY_INFO, pqcKey.spkiDer, false),
    encodeExtension(PQC_OIDS.ALT_SIGNATURE_ALGORITHM, pqcKey.algIdDer, false),
  ]
  const tbsForAlt = derSeq([
    derContext(0, [derInteger(2)], true),
    derInteger(serialBytes),
    tradKey.signAlgIdDer,
    subjectDer,
    validity,
    subjectDer,
    tradKey.spkiDer,
    derContext(3, [derSeq(extsForAlt)], true),
  ])

  // 2) PQC 私钥签出 altSignatureValue，再写入扩展
  const pqcAltSig = pqcKey.sign(tbsForAlt)
  const finalExts = [...extsForAlt, encodeExtension(PQC_OIDS.ALT_SIGNATURE_VALUE, derBitString(pqcAltSig), false)]
  const finalTbs = derSeq([
    derContext(0, [derInteger(2)], true),
    derInteger(serialBytes),
    tradKey.signAlgIdDer,
    subjectDer,
    validity,
    subjectDer,
    tradKey.spkiDer,
    derContext(3, [derSeq(finalExts)], true),
  ])

  // 3) 传统私钥（SM2 / RSA）签出外层 signatureValue
  const tradSig = tradKey.sign(finalTbs)
  const certDer = derSeq([finalTbs, tradKey.signAlgIdDer, derBitString(tradSig)])
  return {
    certDer,
    certPem: derToPem(certDer, 'CERTIFICATE'),
    serialHex: bytesToHex(serialBytes).toUpperCase(),
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
  }
}

// ==================== 验证（CSR & X.509 证书） ====================

/**
 * 解析并验证纯抗量子 / 混合 PKCS#10 CSR（支持 XuanKey DeltaCertificateRequest 双重验签）
 * @returns {Promise<{valid, isHybrid, hasProtectionKey, outer, pqc}>}
 */
export async function verifyPqcCsrPem(csrPem) {
  const der = pemToDer(csrPem)
  const root = parseDerNode(der, 0)
  const criNode = root.children[0]
  const sigAlgNode = root.children[1]
  const sigBitNode = root.children[2]

  const outerAlgOid = decodeOid(sigAlgNode.children[0].value)
  const outerSpkiNode = criNode.children[2]
  const outerSigBytes = decodeBitStringBytes(sigBitNode)
  const outer = await verifySignatureWithSpki(outerAlgOid, outerSpkiNode, criNode.raw, outerSigBytes)

  // 检查是否存在混合 Delta 属性
  const attrsNode = criNode.children[3]
  let deltaSpkiNode = null
  let deltaAlgOid = null
  let deltaSigBytes = null
  let hasProtectionKey = false
  const keptAttrRaws = []

  if (attrsNode && attrsNode.tag === 0xa0) {
    for (const attr of attrsNode.children) {
      const attrOid = decodeOid(attr.children[0].value)
      const attrSet = attr.children[1]
      if (attrOid === PQC_OIDS.DELTA_CERT_REQUEST) {
        const deltaSeq = attrSet.children[0]
        // 找到 subjectPKInfo（第一个 SEQUENCE）和 [2] signatureAlgorithm
        for (const child of deltaSeq.children) {
          if (child.tag === 0x30 && !deltaSpkiNode) {
            deltaSpkiNode = child
          } else if (child.tag === 0xa2 && child.children[0]) {
            deltaAlgOid = decodeOid(child.children[0].children[0].value)
          }
        }
        keptAttrRaws.push(attr.raw)
      } else if (attrOid === PQC_OIDS.DELTA_CERT_REQUEST_SIG) {
        deltaSigBytes = decodeBitStringBytes(attrSet.children[0])
      } else {
        if (attrOid === PQC_OIDS.PQC_EXT_PROTECTION_KEY) hasProtectionKey = true
        keptAttrRaws.push(attr.raw)
      }
    }
  }

  let pqc = null
  if (deltaSpkiNode && deltaAlgOid && deltaSigBytes) {
    const reconstructedCri = derSeq([
      criNode.children[0].raw,
      criNode.children[1].raw,
      criNode.children[2].raw,
      derContext(0, keptAttrRaws, true),
    ])
    pqc = await verifySignatureWithSpki(deltaAlgOid, deltaSpkiNode, reconstructedCri, deltaSigBytes)
  }

  return {
    valid: outer.valid && (pqc ? pqc.valid : true),
    isHybrid: Boolean(pqc),
    hasProtectionKey,
    outer,
    pqc,
  }
}

/**
 * 解析并验证纯抗量子 / Catalyst 混合自签名 X.509 v3 证书
 * @returns {Promise<{valid, isHybrid, hasProtectionKey, outer, pqc}>}
 */
export async function verifyPqcCertPem(certPem) {
  const der = pemToDer(certPem)
  const root = parseDerNode(der, 0)
  const tbsNode = root.children[0]
  const sigAlgNode = root.children[1]
  const sigBitNode = root.children[2]

  const outerAlgOid = decodeOid(sigAlgNode.children[0].value)
  // v3 TBS: [0]version, serial, sigAlg, issuer, validity, subject, spki, [3]extensions
  const hasExplicitVersion = tbsNode.children[0].tag === 0xa0
  const spkiIndex = hasExplicitVersion ? 6 : 5
  const outerSpkiNode = tbsNode.children[spkiIndex]
  const outerSigBytes = decodeBitStringBytes(sigBitNode)
  const outer = await verifySignatureWithSpki(outerAlgOid, outerSpkiNode, tbsNode.raw, outerSigBytes)

  // 检查 Catalyst 混合扩展 (2.5.29.72 / 73 / 74)
  const extsWrapper = tbsNode.children.find((c) => c.tag === 0xa3)
  let altSpkiNode = null
  let altAlgOid = null
  let altSigBytes = null
  let hasProtectionKey = false
  const keptExtRaws = []

  if (extsWrapper && extsWrapper.children[0]) {
    for (const ext of extsWrapper.children[0].children) {
      const extOid = decodeOid(ext.children[0].value)
      const extValOctet = ext.children[ext.children.length - 1]
      if (extOid === PQC_OIDS.SUBJECT_ALT_PUBLIC_KEY_INFO) {
        altSpkiNode = parseDerNode(extValOctet.value, 0)
        keptExtRaws.push(ext.raw)
      } else if (extOid === PQC_OIDS.ALT_SIGNATURE_ALGORITHM) {
        const algSeq = parseDerNode(extValOctet.value, 0)
        altAlgOid = decodeOid(algSeq.children[0].value)
        keptExtRaws.push(ext.raw)
      } else if (extOid === PQC_OIDS.ALT_SIGNATURE_VALUE) {
        const bitNode = parseDerNode(extValOctet.value, 0)
        altSigBytes = decodeBitStringBytes(bitNode)
      } else {
        if (extOid === PQC_OIDS.PQC_EXT_PROTECTION_KEY) hasProtectionKey = true
        keptExtRaws.push(ext.raw)
      }
    }
  }

  let pqc = null
  if (altSpkiNode && altAlgOid && altSigBytes) {
    const tbsParts = []
    for (const child of tbsNode.children) {
      if (child.tag === 0xa3) {
        tbsParts.push(derContext(3, [derSeq(keptExtRaws)], true))
      } else {
        tbsParts.push(child.raw)
      }
    }
    const reconstructedTbs = derSeq(tbsParts)
    pqc = await verifySignatureWithSpki(altAlgOid, altSpkiNode, reconstructedTbs, altSigBytes)
  }

  return {
    valid: outer.valid && (pqc ? pqc.valid : true),
    isHybrid: Boolean(pqc),
    hasProtectionKey,
    outer,
    pqc,
  }
}

// ==================== 统一入口：生成抗量子证书 / CSR 套件 ====================

/**
 * @returns {Promise<object>} 生成结果（csrPem / certPem / keys / verification / summary）
 */
export async function generatePqcCertBundle(options = {}) {
  const startedAt = Date.now()
  const {
    outputMode = 'both', // 'both' | 'cert' | 'csr'
    shape = 'pure', // 'pure' | 'hybrid'
    signatureFamily = 'mldsa', // 'mldsa' | 'falcon' | 'slh-dsa'
    signatureParam = '65',
    traditional = 'sm2', // 'sm2' | 'rsa'
    rsaSignature = 'SHA256WithRSA',
    certificate = 'single', // 'single' | 'double'
    mlkem = '768',
    subject = { CN: 'pqc.example.com', O: 'Crypt Tools Lab', OU: 'PQC', C: 'CN' },
    days = 365,
    isCA = false,
    san = [],
  } = options

  if (shape !== 'pure' && shape !== 'hybrid') {
    throw new Error('算法形态仅支持 pure 或 hybrid')
  }
  if (certificate !== 'single' && certificate !== 'double') {
    throw new Error('证书模式仅支持 single 或 double')
  }

  // 1. 生成 PQC 签名密钥对
  const pqcKey = generatePqcSignKeyPair(signatureFamily, signatureParam)

  // 2. 如为混合模式，生成传统密钥对（SM2 / RSA-2048）
  let tradKey = null
  if (shape === 'hybrid') {
    tradKey = traditional === 'rsa' ? await generateRsaKeyPair(rsaSignature) : generateSm2KeyPair()
  }

  // 3. 如为双证书模式，生成 ML-KEM 加密/保护密钥对
  const kemKey = certificate === 'double' ? generateMlKemKeyPair(mlkem) : null

  const subjectDer = encodeSubjectName(subject)
  const sanList = Array.isArray(san)
    ? san
    : String(san || '')
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)

  let csrResult = null
  let certResult = null
  let csrVerify = null
  let certVerify = null

  if (outputMode === 'both' || outputMode === 'csr') {
    csrResult = buildCsr({ shape, subjectDer, pqcKey, tradKey, kemKey, sanList })
    csrVerify = await verifyPqcCsrPem(csrResult.csrPem)
  }

  if (outputMode === 'both' || outputMode === 'cert') {
    certResult = buildSelfSignedCert({ shape, subjectDer, pqcKey, tradKey, kemKey, days, isCA, sanList })
    certVerify = await verifyPqcCertPem(certResult.certPem)
  }

  const elapsedMs = Date.now() - startedAt

  return {
    csrPem: csrResult?.csrPem || '',
    certPem: certResult?.certPem || '',
    keys: {
      pqcSign: {
        algorithm: pqcKey.algorithm,
        oid: pqcKey.oid,
        publicKeyPem: pqcKey.publicKeyPem,
        privateKeyPem: pqcKey.privateKeyPem,
        publicKeyHex: pqcKey.publicKeyHex,
        privateKeyHex: pqcKey.privateKeyHex,
        publicKeyBytes: pqcKey.publicKeyBytes,
        privateKeyBytes: pqcKey.privateKeyBytes,
      },
      traditional: tradKey
        ? {
            type: tradKey.type,
            algorithm: tradKey.algorithm,
            oid: tradKey.oid,
            signAlgOid: tradKey.signAlgOid,
            publicKeyPem: tradKey.publicKeyPem,
            privateKeyPem: tradKey.privateKeyPem,
          }
        : null,
      mlkem: kemKey
        ? {
            algorithm: kemKey.algorithm,
            oid: kemKey.oid,
            publicKeyPem: kemKey.publicKeyPem,
            privateKeyPem: kemKey.privateKeyPem,
            publicKeyHex: kemKey.publicKeyHex,
            privateKeyHex: kemKey.privateKeyHex,
            publicKeyBytes: kemKey.publicKeyBytes,
            privateKeyBytes: kemKey.privateKeyBytes,
          }
        : null,
    },
    verification: {
      csr: csrVerify,
      cert: certVerify,
      allValid: (csrVerify ? csrVerify.valid : true) && (certVerify ? certVerify.valid : true),
    },
    summary: {
      shape,
      certificate,
      pqcAlgorithm: pqcKey.algorithm,
      pqcOid: pqcKey.oid,
      traditionalAlgorithm: tradKey ? tradKey.algorithm : null,
      mlkemAlgorithm: kemKey ? kemKey.algorithm : null,
      serialHex: certResult?.serialHex || null,
      notBefore: certResult?.notBefore || null,
      notAfter: certResult?.notAfter || null,
      elapsedMs,
    },
  }
}
