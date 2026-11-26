/**
 * 原生 X.509 / CSR 解析与签名验证自测（sm2_verify）
 *
 * - SM2withSM3 已知答案（GM/T 0003 附录示例）
 * - 项目 SM2 自签名证书 / CSR / 子证书链（sm2SelfSignCert）
 * - 篡改检测（TBS / 签名值）
 * - RSA（node-forge 生成）自签名证书
 * - 抗量子纯算法证书 / CSR 自验
 * - 证书解析页使用的 verifyX509Signature 结果语义
 * - 未知签名算法抛出 UnsupportedSignatureError
 *
 * 与 OpenSSL / GmSSL 的外部互通检查见 scripts/interop-openssl.mjs
 */
import assert from 'node:assert/strict'
import smCrypto from 'sm-crypto'
import forge from 'node-forge'
import sm2SelfSign from '../src/utils/sm2SelfSignCert.js'
import {
  parseX509Pem,
  parseCertificateDer,
  verifySelf,
  verifyIssuedBy,
  verifySignatureWithSpki,
  UnsupportedSignatureError,
} from '../src/utils/x509Native.js'
import { parseDerNode, pemToDer, derSeq, derOid, derAlgId, derSpki, hexToBytes } from '../src/utils/derCodec.js'
import { generatePqcCertBundle, verifyPqcCertPem } from '../src/utils/pqcCert.js'
import { verifyX509Signature } from '../src/utils/certParseHelpers.js'

const { sm2 } = smCrypto
const log = (name, detail = '') => console.log(`[OK] ${name}${detail ? ` — ${detail}` : ''}`)

// ---------- 1. SM2withSM3 已知答案（GM/T 0003.5 示例：私钥 d、消息 "message digest"、ID 1234567812345678） ----------
{
  const d = '3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8'
  const pubHex = sm2.getPublicKeyFromPrivateKey(d)
  const r = 'F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3'
  const s = 'B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA'
  // 用 SPKI 形式调用原生验签入口，覆盖 SPKI 解析路径
  const spkiDer = derSpki(derAlgId('1.2.840.10045.2.1', derOid('1.2.156.10197.1.301')), hexToBytes(pubHex))
  const spkiNode = parseDerNode(spkiDer, 0)
  const sigDer = derSeq([
    new Uint8Array([0x02, 0x21, 0x00, ...hexToBytes(r)]),
    new Uint8Array([0x02, 0x21, 0x00, ...hexToBytes(s)]),
  ])
  const res = await verifySignatureWithSpki(
    '1.2.156.10197.1.501',
    spkiNode,
    new TextEncoder().encode('message digest'),
    sigDer
  )
  assert.equal(res.valid, true, 'GM/T 0003 SM2 known-answer must verify')
  log('SM2withSM3 known-answer (GM/T 0003)')
}

// ---------- 2. 项目 SM2 自签名根 / CSR / 子证书链 ----------
const root = sm2SelfSign.generateSelfSignedCertificate({ commonName: 'SM2 Root CA', isCA: true, days: 3650, country: 'CN' })
const csr = sm2SelfSign.generateCSR({ commonName: 'leaf.sm2.example.com', organization: 'Lab' })
const leaf = sm2SelfSign.issueCertificate(csr.csr, root.certificate, root.privateKey, { days: 365 })
const rootP = parseX509Pem(root.certificate)
const leafP = parseX509Pem(leaf.cer)
const csrP = parseX509Pem(csr.csr)
{
  assert.equal(rootP.kind, 'cert')
  assert.equal(rootP.selfIssued, true)
  assert.equal(rootP.isCA, true)
  assert.equal(rootP.spki.algOid, '1.2.840.10045.2.1')
  assert.equal(rootP.spki.paramOid, '1.2.156.10197.1.301')
  assert.equal(rootP.sigAlgOid, '1.2.156.10197.1.501')
  assert.equal(leafP.selfIssued, false)
  assert.equal(leafP.issuer.cn, 'SM2 Root CA')
  assert.equal(csrP.kind, 'csr')
  assert.equal(csrP.subject.cn, 'leaf.sm2.example.com')
  log('SM2 cert/CSR parsing fields')
}
{
  const r1 = await verifySelf(rootP)
  assert.deepEqual(r1, { algorithm: 'SM2withSM3', valid: true }, 'SM2 root self-signature')
  const r2 = await verifyIssuedBy(leafP, rootP)
  assert.equal(r2.valid, true, 'leaf signed by SM2 root')
  const r3 = await verifySelf(csrP)
  assert.equal(r3.valid, true, 'SM2 CSR self-signature')
  log('SM2 root self / leaf by root / CSR self verify')
}
{
  // 篡改 TBS 中的一个字节（改动 DN 之后的任意字节即可）
  const tampered = parseCertificateDer(new Uint8Array(leafP.der))
  const tbs = new Uint8Array(tampered.tbsRaw)
  tbs[tbs.length - 20] ^= 0x01
  const badChild = { ...tampered, tbsRaw: tbs }
  assert.equal((await verifyIssuedBy(badChild, rootP)).valid, false, 'tampered TBS must fail')
  // 篡改签名值
  const sig = new Uint8Array(leafP.sigBytes)
  sig[sig.length - 1] ^= 0x01
  assert.equal((await verifyIssuedBy({ ...leafP, sigBytes: sig }, rootP)).valid, false, 'tampered signature must fail')
  // 错误颁发者
  const other = sm2SelfSign.generateSelfSignedCertificate({ commonName: 'Other Root', isCA: true, days: 365 })
  assert.equal((await verifyIssuedBy(leafP, parseX509Pem(other.certificate))).valid, false, 'wrong issuer must fail')
  log('SM2 tamper / wrong issuer detection')
}

// ---------- 3. RSA（node-forge）自签名证书 ----------
{
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 })
  const cert = forge.pki.createCertificate()
  cert.publicKey = keys.publicKey
  cert.serialNumber = '01'
  cert.validity.notBefore = new Date(Date.now() - 60000)
  cert.validity.notAfter = new Date(Date.now() + 86400000)
  const attrs = [{ name: 'commonName', value: 'rsa.selftest' }]
  cert.setSubject(attrs)
  cert.setIssuer(attrs)
  cert.sign(keys.privateKey, forge.md.sha256.create())
  const pem = forge.pki.certificateToPem(cert)
  const p = parseX509Pem(pem)
  const v = await verifySelf(p)
  assert.equal(v.valid, true, 'RSA self-signed must verify')
  assert.match(v.algorithm, /sha256|SHA256/i)
  log('RSA-2048 SHA256 self-signed cert', v.algorithm)
}

// ---------- 4. 抗量子纯算法证书 / CSR（ML-DSA-65 与 SLH-DSA） ----------
{
  const res = await generatePqcCertBundle({
    shape: 'pure',
    signatureFamily: 'mldsa',
    signatureParam: '65',
    certificate: 'single',
    subject: { CN: 'native-mldsa65.test' },
  })
  const cp = parseX509Pem(res.certPem)
  const v = await verifySelf(cp)
  assert.equal(v.valid, true, 'pure ML-DSA-65 cert verify')
  assert.match(v.algorithm, /ML-DSA-65/)
  const sp = parseX509Pem(res.csrPem)
  assert.equal((await verifySelf(sp)).valid, true, 'pure ML-DSA-65 CSR verify')
  const pv = await verifyPqcCertPem(res.certPem)
  assert.equal(pv.valid, true)
  log('pure ML-DSA-65 cert/CSR via native verifier')
}

// ---------- 5. 证书解析页语义：verifyX509Signature ----------
{
  const selfRes = await verifyX509Signature(root.certificate, 'cert')
  assert.equal(selfRes.ok, true)
  assert.equal(selfRes.selfSignedByDN, true)
  assert.match(selfRes.message, /自签名证书/)

  const notSelf = await verifyX509Signature(leaf.cer, 'cert')
  assert.equal(notSelf.ok, null, 'non-self-signed cert must be undetermined, not failed')
  assert.equal(notSelf.selfSignedByDN, false)

  const csrRes = await verifyX509Signature(csr.csr, 'csr')
  assert.equal(csrRes.ok, true)

  const wrongKind = await verifyX509Signature(csr.csr, 'cert')
  assert.equal(wrongKind.ok, null)

  const garbage = await verifyX509Signature('not a certificate', 'cert')
  assert.equal(garbage.ok, null)

  const hybrid = await generatePqcCertBundle({
    shape: 'hybrid',
    traditional: 'sm2',
    signatureFamily: 'mldsa',
    signatureParam: '44',
    certificate: 'single',
    subject: { CN: 'hybrid-helper.test' },
  })
  const hybridRes = await verifyX509Signature(hybrid.certPem, 'cert')
  assert.equal(hybridRes.ok, true)
  assert.match(hybridRes.message, /备用签名.*验证通过/)
  log('verifyX509Signature: self / non-self / CSR / hybrid / invalid input')
}

// ---------- 6. 未知签名算法 ----------
{
  const dummySpki = parseDerNode(derSpki(derAlgId('1.2.840.10045.2.1'), new Uint8Array([0x04, 1, 2])), 0)
  await assert.rejects(
    () => verifySignatureWithSpki('1.2.3.4.5', dummySpki, new Uint8Array([1]), new Uint8Array([2])),
    (err) => err instanceof UnsupportedSignatureError
  )
  log('unknown signature OID -> UnsupportedSignatureError')
}

// ---------- 7. PEM 输入形式 ----------
{
  const der = pemToDer(root.certificate)
  const p = parseCertificateDer(der)
  assert.equal(p.serialHex.length > 0, true)
  const again = parseX509Pem(Buffer.from(der).toString('base64'))
  assert.equal(again.kind, 'cert', 'bare base64 DER should be accepted')
  log('PEM / bare base64 input handling')
}

console.log('X509 NATIVE VERIFY SELF-TESTS PASSED')
