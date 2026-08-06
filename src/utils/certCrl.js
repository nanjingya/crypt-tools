/**
 * X.509 CRL 生成（SM2 / RSA / ECC）
 * SM2 走自研 sm2SelfSignCert；RSA/ECC 用 node-forge 取 DN + WebCrypto(X509) 或 forge 签名
 */
import forge from 'node-forge'
import sm2SelfSignCert, { ASN1 } from './sm2SelfSignCert.js'
import { ensureX509 } from './loadX509.js'

const OID_SHA256_RSA = '1.2.840.113549.1.1.11'
const OID_SHA256_ECDSA = '1.2.840.10045.4.3.2'
const OID_AKI = '2.5.29.35'
const OID_CRL_NUMBER = '2.5.29.20'
const OID_REASON = '2.5.29.21'

const REASON_OPTIONS = [
  { value: 0, label: '未指定 (unspecified)' },
  { value: 1, label: '密钥泄露 (keyCompromise)' },
  { value: 2, label: 'CA 泄露 (cACompromise)' },
  { value: 3, label: '从属关系变更 (affiliationChanged)' },
  { value: 4, label: '被取代 (superseded)' },
  { value: 5, label: '停止运营 (cessationOfOperation)' },
  { value: 6, label: '证书挂起 (certificateHold)' },
  { value: 8, label: '从 CRL 移除 (removeFromCRL)' },
  { value: 9, label: '权限撤回 (privilegeWithdrawn)' },
  { value: 10, label: 'AA 泄露 (aACompromise)' }
]

const encodeAlgId = (oid, withNull = true) => {
  const kids = [ASN1.encodeOID(oid)]
  if (withNull) kids.push(ASN1.encodeNull())
  return ASN1.encodeSequence(kids)
}

const encodeNameFromForgeAttrs = (attrs) => {
  const rdns = []
  const map = {
    CN: '2.5.4.3',
    O: '2.5.4.10',
    OU: '2.5.4.11',
    C: '2.5.4.6',
    ST: '2.5.4.8',
    L: '2.5.4.7',
    Street: '2.5.4.9',
    E: '1.2.840.113549.1.9.1',
    emailAddress: '1.2.840.113549.1.9.1'
  }
  for (const a of attrs || []) {
    const short = a.shortName || a.name
    const oid = map[short] || a.type
    if (!oid || a.value == null) continue
    const encValue = (short === 'C')
      ? ASN1.encodePrintableString(String(a.value))
      : ASN1.encodeUTF8String(String(a.value))
    rdns.push(ASN1.encodeSet([
      ASN1.encodeSequence([ASN1.encodeOID(oid), encValue])
    ]))
  }
  return ASN1.encodeSequence(rdns)
}

const encodeRevokedEntry = (item) => {
  const serialHex = String(item.serial || '').replace(/[\s:]/g, '')
  if (!serialHex) throw new Error('吊销条目缺少序列号')
  const padded = serialHex.length % 2 ? '0' + serialHex : serialHex
  const serialBytes = ASN1.hexToBytes(padded)
  const revDate = item.date instanceof Date
    ? item.date
    : (item.date ? new Date(item.date) : new Date())
  if (Number.isNaN(revDate.getTime())) throw new Error(`无效吊销时间: ${item.serial}`)

  const parts = [
    ASN1.encodeInteger(serialBytes),
    ASN1.encodeUTCTime(revDate)
  ]
  if (item.reason != null && item.reason !== '' && !Number.isNaN(Number(item.reason))) {
    const reasonEnum = [0x0a, 0x01, Number(item.reason) & 0xff]
    parts.push(ASN1.encodeSequence([
      ASN1.encodeSequence([
        ASN1.encodeOID(OID_REASON),
        ASN1.encodeOctetString(reasonEnum)
      ])
    ]))
  }
  return ASN1.encodeSequence(parts)
}

const buildTbsCertList = ({ issuerNameDer, sigAlgDer, thisUpdate, nextUpdate, revoked, crlNumber, akiHex }) => {
  const elements = [
    ASN1.encodeInteger(1),
    sigAlgDer,
    issuerNameDer,
    ASN1.encodeUTCTime(thisUpdate)
  ]
  if (nextUpdate) elements.push(ASN1.encodeUTCTime(nextUpdate))
  if (revoked?.length) {
    elements.push(ASN1.encodeSequence(revoked.map(encodeRevokedEntry)))
  }

  const extList = []
  if (crlNumber !== undefined && crlNumber !== null && String(crlNumber) !== '') {
    let num = crlNumber
    if (typeof num === 'string') {
      const hex = num.replace(/[\s:]/g, '')
      num = /[a-fA-F]/.test(hex) ? ASN1.hexToBytes(hex) : parseInt(hex, 10)
    }
    extList.push(ASN1.encodeSequence([
      ASN1.encodeOID(OID_CRL_NUMBER),
      ASN1.encodeOctetString(ASN1.encodeInteger(num))
    ]))
  }
  if (akiHex) {
    const clean = String(akiHex).replace(/[\s:]/g, '')
    extList.push(ASN1.encodeSequence([
      ASN1.encodeOID(OID_AKI),
      ASN1.encodeOctetString(ASN1.encodeSequence([
        ASN1.encodeContextSpecific(0, ASN1.hexToBytes(clean), false)
      ]))
    ]))
  }
  if (extList.length) {
    elements.push(ASN1.encodeContextSpecific(0, [ASN1.encodeSequence(extList)]))
  }
  return ASN1.encodeSequence(elements)
}

const toPem = (derBytes, type) => sm2SelfSignCert.exportToPEM(derBytes, type)

const bytesToForgeBinary = (bytes) => String.fromCharCode(...bytes)

const getSkiFromForgeCert = (cert) => {
  try {
    const ext = cert.getExtension('subjectKeyIdentifier')
    if (ext?.subjectKeyIdentifier) {
      return forge.util.bytesToHex(ext.subjectKeyIdentifier)
    }
  } catch (e) { /* ignore */ }
  return ''
}

/**
 * RSA CRL：forge 签名
 */
const generateRsaCrl = (caCertPem, caKeyPem, options) => {
  const cert = forge.pki.certificateFromPem(caCertPem)
  const privateKey = forge.pki.privateKeyFromPem(caKeyPem)
  const now = new Date()
  const thisUpdate = options.thisUpdate instanceof Date ? options.thisUpdate : now
  const nextUpdate = options.nextUpdate instanceof Date
    ? options.nextUpdate
    : new Date(thisUpdate.getTime() + (options.nextUpdateDays || 30) * 86400000)

  const sigAlgDer = encodeAlgId(OID_SHA256_RSA, true)
  const issuerNameDer = encodeNameFromForgeAttrs(cert.subject.attributes)
  const tbs = buildTbsCertList({
    issuerNameDer,
    sigAlgDer,
    thisUpdate,
    nextUpdate,
    revoked: options.revoked || [],
    crlNumber: options.crlNumber,
    akiHex: getSkiFromForgeCert(cert)
  })

  const md = forge.md.sha256.create()
  md.update(bytesToForgeBinary(tbs))
  const sigBin = privateKey.sign(md)
  const sigBytes = Array.from(sigBin, c => c.charCodeAt(0))

  const crlDer = ASN1.encodeSequence([
    tbs,
    sigAlgDer,
    ASN1.encodeBitString(sigBytes)
  ])

  return {
    crl: toPem(crlDer, 'X509 CRL'),
    revokedCount: (options.revoked || []).length,
    thisUpdate: thisUpdate.toISOString(),
    nextUpdate: nextUpdate.toISOString(),
    algorithm: 'SHA256withRSA'
  }
}

/**
 * ECC CRL：优先用页面全局 X509.generateSignature
 */
const generateEccCrl = async (caCertPem, caKeyPem, options) => {
  const X509 = await ensureX509()
  if (!X509.generateSignature) {
    throw new Error('当前 x509.js 不支持 generateSignature，无法生成 ECC CRL')
  }
  const cert = forge.pki.certificateFromPem(caCertPem)
  const now = new Date()
  const thisUpdate = options.thisUpdate instanceof Date ? options.thisUpdate : now
  const nextUpdate = options.nextUpdate instanceof Date
    ? options.nextUpdate
    : new Date(thisUpdate.getTime() + (options.nextUpdateDays || 30) * 86400000)

  // ECDSA AlgId 通常无 NULL 参数
  const sigAlgDer = encodeAlgId(OID_SHA256_ECDSA, false)
  const issuerNameDer = encodeNameFromForgeAttrs(cert.subject.attributes)
  const tbs = buildTbsCertList({
    issuerNameDer,
    sigAlgDer,
    thisUpdate,
    nextUpdate,
    revoked: options.revoked || [],
    crlNumber: options.crlNumber,
    akiHex: getSkiFromForgeCert(cert)
  })

  const { signature } = await X509.generateSignature(caKeyPem, new Uint8Array(tbs))
  const sigBytes = Array.from(signature instanceof Uint8Array ? signature : new Uint8Array(signature))

  const crlDer = ASN1.encodeSequence([
    tbs,
    sigAlgDer,
    ASN1.encodeBitString(sigBytes)
  ])

  return {
    crl: toPem(crlDer, 'X509 CRL'),
    revokedCount: (options.revoked || []).length,
    thisUpdate: thisUpdate.toISOString(),
    nextUpdate: nextUpdate.toISOString(),
    algorithm: 'SHA256withECDSA'
  }
}

const detectKeyType = (caKeyPem, caCertPem) => {
  if (sm2SelfSignCert.isSM2Certificate(caCertPem) || /1\.2\.156\.10197/.test(caKeyPem)) {
    return 'SM2'
  }
  try {
    const key = forge.pki.privateKeyFromPem(caKeyPem)
    if (key.n && key.e) return 'RSA'
  } catch (e) { /* not RSA forge */ }
  if (/BEGIN EC PRIVATE KEY|BEGIN PRIVATE KEY/.test(caKeyPem)) {
    // PKCS8 EC — try X509 path
    return 'ECC'
  }
  return 'UNKNOWN'
}

/**
 * 统一入口
 * @returns {Promise<{crl, revokedCount, thisUpdate, nextUpdate, algorithm}>}
 */
export async function generateCrl(caCertPem, caKeyPem, options = {}) {
  if (!caCertPem?.trim() || !caKeyPem?.trim()) {
    throw new Error('请填写 CA 证书与 CA 私钥')
  }
  const kind = detectKeyType(caKeyPem, caCertPem)
  if (kind === 'SM2') {
    const r = sm2SelfSignCert.generateCRL(caCertPem, caKeyPem, options)
    return { ...r, algorithm: 'SM2withSM3' }
  }
  if (kind === 'RSA') {
    return generateRsaCrl(caCertPem, caKeyPem, options)
  }
  if (kind === 'ECC') {
    return await generateEccCrl(caCertPem, caKeyPem, options)
  }
  throw new Error('无法识别 CA 私钥类型，请使用 SM2 / RSA / ECC PKCS#8 私钥')
}

/**
 * PKCS#12 打包：RSA（forge 原生）+ SM2/ECC（原始证书 DER + PKCS#8 私钥）
 */
const pemToBinary = (pem) => {
  const m = String(pem).match(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/)
  if (!m) throw new Error('无效 PEM')
  return forge.util.decode64(m[2].replace(/\s+/g, ''))
}

const binaryToUint8 = (bin) => {
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return bytes
}

const buildFriendlyAttrs = (friendlyName, localKeyIdHex) => {
  const asn1 = forge.asn1
  const pki = forge.pki
  const attrs = []
  if (localKeyIdHex) {
    attrs.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
        asn1.oidToDer(pki.oids.localKeyId).getBytes()),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false,
          forge.util.hexToBytes(localKeyIdHex))
      ])
    ]))
  }
  if (friendlyName) {
    attrs.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
        asn1.oidToDer(pki.oids.friendlyName).getBytes()),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BMPSTRING, false, friendlyName)
      ])
    ]))
  }
  return attrs.length
    ? asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, attrs)
    : undefined
}

/**
 * 用 PKCS#8 ASN.1 + 证书 DER 字节构建 PFX（支持 SM2 / ECC / 任意 PKCS#8）
 */
const buildPkcs12FromPkcs8AndCertDer = (pkcs8Asn1, certDerBinary, password, friendlyName) => {
  const asn1 = forge.asn1
  const pki = forge.pki
  const p12 = forge.pkcs12
  const localKeyId = forge.util.bytesToHex(forge.random.getBytes(20))
  const bagAttrs = buildFriendlyAttrs(friendlyName, localKeyId)
  const encOpts = { algorithm: 'aes256', count: 2048, saltSize: 8 }

  // cert SafeBag（原始 DER，不依赖 forge 解析 X.509）
  const certSafeBag = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
      asn1.oidToDer(pki.oids.certBag).getBytes()),
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
          asn1.oidToDer(pki.oids.x509Certificate).getBytes()),
        asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
          asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, certDerBinary)
        ])
      ])
    ]),
    bagAttrs
  ].filter(Boolean))

  const certCI = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
      asn1.oidToDer(pki.oids.data).getBytes()),
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false,
        asn1.toDer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [certSafeBag])).getBytes())
    ])
  ])

  let keyBag
  if (password === null || password === undefined) {
    keyBag = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
        asn1.oidToDer(pki.oids.keyBag).getBytes()),
      asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [pkcs8Asn1]),
      bagAttrs
    ].filter(Boolean))
  } else {
    keyBag = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
        asn1.oidToDer(pki.oids.pkcs8ShroudedKeyBag).getBytes()),
      asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
        pki.encryptPrivateKeyInfo(pkcs8Asn1, password, encOpts)
      ]),
      bagAttrs
    ].filter(Boolean))
  }

  const keyCI = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
      asn1.oidToDer(pki.oids.data).getBytes()),
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false,
        asn1.toDer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [keyBag])).getBytes())
    ])
  ])

  const safe = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [certCI, keyCI])

  // MAC
  const sha1 = forge.md.sha1.create()
  const macSalt = new forge.util.ByteBuffer(forge.random.getBytes(8))
  const count = 2048
  const macKey = p12.generateKey(password == null ? '' : password, macSalt, 3, count, 20)
  const mac = forge.hmac.create()
  mac.start(sha1, macKey)
  mac.update(asn1.toDer(safe).getBytes())
  const macValue = mac.getMac()
  const macData = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
          asn1.oidToDer(pki.oids.sha1).getBytes()),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.NULL, false, '')
      ]),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, macValue.getBytes())
    ]),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, macSalt.getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, asn1.integerToDer(count).getBytes())
  ])

  return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, asn1.integerToDer(3).getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false,
        asn1.oidToDer(pki.oids.data).getBytes()),
      asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(safe).getBytes())
      ])
    ]),
    macData
  ])
}

/**
 * PKCS#12 打包：RSA / ECC / SM2（私钥需为 PKCS#8 BEGIN PRIVATE KEY，或 RSA PKCS#1）
 */
export async function createPkcs12({ certPem, keyPem, password = '', friendlyName = '' }) {
  if (!certPem?.trim() || !keyPem?.trim()) {
    throw new Error('需要证书与私钥')
  }
  const pwd = password === '' ? null : password
  const opts = { algorithm: '3des' }
  if (friendlyName) opts.friendlyName = friendlyName

  // 优先 RSA 原生路径
  try {
    const cert = forge.pki.certificateFromPem(certPem.trim())
    const privateKey = forge.pki.privateKeyFromPem(keyPem.trim())
    if (privateKey.n) {
      const p12Asn1 = forge.pkcs12.toPkcs12Asn1(privateKey, [cert], pwd, opts)
      return binaryToUint8(forge.asn1.toDer(p12Asn1).getBytes())
    }
  } catch (_) {
    // fall through — SM2 / ECC / 非 forge 可解析证书
  }

  // 通用路径：证书 DER + PKCS#8
  let keyPemNorm = keyPem.trim()
  if (/BEGIN EC PRIVATE KEY/.test(keyPemNorm)) {
    throw new Error('请使用 PKCS#8 私钥（-----BEGIN PRIVATE KEY-----）。SEC1 EC PRIVATE KEY 请先在格式转换中转换。')
  }
  if (/BEGIN RSA PRIVATE KEY/.test(keyPemNorm)) {
    // 已尝试 forge，仍失败
    throw new Error('RSA 私钥解析失败，请检查 PEM')
  }
  if (!/BEGIN PRIVATE KEY/.test(keyPemNorm)) {
    throw new Error('私钥须为 PKCS#8（BEGIN PRIVATE KEY）或 RSA PKCS#1')
  }

  const certDer = pemToBinary(certPem.trim())
  const keyDer = pemToBinary(keyPemNorm)
  const pkcs8Asn1 = forge.asn1.fromDer(keyDer)
  const pfx = buildPkcs12FromPkcs8AndCertDer(pkcs8Asn1, certDer, pwd, friendlyName || 'certificate')
  return binaryToUint8(forge.asn1.toDer(pfx).getBytes())
}

export function downloadBytes(bytes, filename, mime = 'application/octet-stream') {
  const blob = new Blob([bytes], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export function downloadPem(pem, filename) {
  downloadBytes(new TextEncoder().encode(pem), filename, 'application/x-pem-file')
}

export { REASON_OPTIONS }
