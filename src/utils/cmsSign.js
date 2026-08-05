/**
 * 最小 CMS / PKCS#7 SignedData（RSA）签名与验签
 * 注：node-forge 的 pkcs7.verify 尚未实现，验签为手写逻辑。
 */
import forge from 'node-forge'

/**
 * @param {string} content - 明文
 * @param {string} certPem
 * @param {string} keyPem - RSA 私钥
 * @returns {string} PEM PKCS#7
 */
export function cmsSignDetached(content, certPem, keyPem) {
  const cert = forge.pki.certificateFromPem(certPem)
  const key = forge.pki.privateKeyFromPem(keyPem)
  if (!key.n) throw new Error('CMS 签名目前仅支持 RSA 私钥')

  const p7 = forge.pkcs7.createSignedData()
  p7.content = forge.util.createBuffer(content, 'utf8')
  p7.addCertificate(cert)
  p7.addSigner({
    key,
    certificate: cert,
    digestAlgorithm: forge.pki.oids.sha256,
    authenticatedAttributes: [
      { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
      { type: forge.pki.oids.messageDigest },
      { type: forge.pki.oids.signingTime, value: new Date() }
    ]
  })
  p7.sign({ detached: false })
  return forge.pkcs7.messageToPem(p7)
}

/**
 * 从 rawCapture 取出内嵌内容（OCTET STRING）
 */
const extractEmbeddedContent = (p7) => {
  const contentNode = p7.rawCapture?.content
  if (!contentNode) return ''
  // [0] EXPLICIT → OCTET STRING
  const inner = contentNode.value?.[0]
  if (inner && typeof inner.value === 'string') return inner.value
  if (typeof contentNode.value === 'string') return contentNode.value
  return ''
}

/**
 * ASN.1 OID 节点或 ByteBuffer → 点分 OID
 */
const oidFromNode = (nodeOrBytes) => {
  if (!nodeOrBytes) return ''
  if (typeof nodeOrBytes === 'string') {
    return forge.asn1.derToOid(forge.util.createBuffer(nodeOrBytes))
  }
  if (nodeOrBytes.value != null && typeof nodeOrBytes.value === 'string') {
    return forge.asn1.derToOid(forge.util.createBuffer(nodeOrBytes.value))
  }
  // ByteBuffer-like
  if (typeof nodeOrBytes.getByte === 'function') {
    return forge.asn1.derToOid(nodeOrBytes)
  }
  return forge.asn1.derToOid(forge.util.createBuffer(nodeOrBytes))
}

/**
 * 校验 authenticatedAttributes 中的 messageDigest 是否匹配内容
 */
const checkMessageDigest = (p7, contentBytes) => {
  const attrs = p7.rawCapture?.authenticatedAttributes
  if (!attrs?.length) return true

  const digestOid = oidFromNode(p7.rawCapture.digestAlgorithm)
  const mdName = forge.pki.oids[digestOid]
  if (!mdName || !forge.md[mdName]) return false

  const md = forge.md[mdName].create()
  md.update(contentBytes)
  const expected = md.digest().getBytes()

  for (const attr of attrs) {
    const typeNode = attr.value?.[0]
    if (!typeNode) continue
    const oid = oidFromNode(typeNode)
    if (oid !== forge.pki.oids.messageDigest) continue
    const setNode = attr.value?.[1]
    const digestNode = setNode?.value?.[0]
    const actual = digestNode?.value
    if (typeof actual !== 'string') return false
    return actual === expected
  }
  return true
}

/**
 * @param {string} p7Pem
 * @returns {{ valid: boolean, content: string, signerCertSubject: string }}
 */
export function cmsVerify(p7Pem) {
  const p7 = forge.pkcs7.messageFromPem(p7Pem)
  if (p7.type !== forge.pki.oids.signedData) {
    throw new Error('不是 SignedData 类型')
  }

  const contentBytes = extractEmbeddedContent(p7)
  let text = contentBytes
  try {
    text = forge.util.decodeUtf8(contentBytes)
  } catch (_) {
    /* keep raw */
  }

  const cert = p7.certificates?.[0]
  let subject = ''
  if (cert) {
    subject = cert.subject.getField('CN')?.value || ''
  }

  const attrs = p7.rawCapture?.authenticatedAttributes
  const signature = p7.rawCapture?.signature
  if (!cert || !attrs?.length || !signature) {
    return { valid: false, content: text, signerCertSubject: subject }
  }

  if (!checkMessageDigest(p7, contentBytes)) {
    return { valid: false, content: text, signerCertSubject: subject }
  }

  // 签名覆盖 authenticatedAttributes 的 SET 编码
  const set = forge.asn1.create(
    forge.asn1.Class.UNIVERSAL,
    forge.asn1.Type.SET,
    true,
    attrs
  )
  const der = forge.asn1.toDer(set)

  const digestOid = oidFromNode(p7.rawCapture.digestAlgorithm)
  const mdName = forge.pki.oids[digestOid]
  if (!mdName || !forge.md[mdName]) {
    return { valid: false, content: text, signerCertSubject: subject }
  }

  const md = forge.md[mdName].create()
  md.update(der.getBytes())

  let valid = false
  try {
    valid = cert.publicKey.verify(md.digest().getBytes(), signature, 'RSASSA-PKCS1-V1_5')
  } catch (_) {
    valid = false
  }

  return { valid: !!valid, content: text, signerCertSubject: subject }
}

export default { cmsSignDetached, cmsVerify }
