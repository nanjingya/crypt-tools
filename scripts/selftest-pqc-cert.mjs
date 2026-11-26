/**
 * 抗量子证书 (X.509 v3) 与 CSR (PKCS#10) 生成与双重验签自测
 */
import assert from 'node:assert/strict'
import { generatePqcCertBundle, verifyPqcCsrPem, verifyPqcCertPem } from '../src/utils/pqcCert.js'

async function runCase(name, opts) {
  const res = await generatePqcCertBundle(opts)
  assert.ok(res.csrPem.includes('BEGIN CERTIFICATE REQUEST'), `${name}: CSR PEM missing`)
  assert.ok(res.certPem.includes('BEGIN CERTIFICATE'), `${name}: Cert PEM missing`)
  assert.equal(res.verification.allValid, true, `${name}: verification failed`)

  const csrV = await verifyPqcCsrPem(res.csrPem)
  assert.equal(csrV.valid, true, `${name}: standalone CSR verify failed`)
  assert.equal(csrV.isHybrid, opts.shape === 'hybrid', `${name}: CSR hybrid flag mismatch`)
  assert.equal(csrV.hasProtectionKey, opts.certificate === 'double', `${name}: CSR protectionKey mismatch`)

  const certV = await verifyPqcCertPem(res.certPem)
  assert.equal(certV.valid, true, `${name}: standalone Cert verify failed`)
  assert.equal(certV.isHybrid, opts.shape === 'hybrid', `${name}: Cert hybrid flag mismatch`)
  assert.equal(certV.hasProtectionKey, opts.certificate === 'double', `${name}: Cert protectionKey mismatch`)

  console.log(
    `[OK] ${name} (${res.summary.elapsedMs}ms) — outer: ${csrV.outer.algorithm}` +
      (csrV.pqc ? `, pqc: ${csrV.pqc.algorithm}` : '') +
      (res.summary.mlkemAlgorithm ? `, kem: ${res.summary.mlkemAlgorithm}` : '')
  )
}

// 1. 纯抗量子 ML-DSA-65 单证书
await runCase('Pure ML-DSA-65 Single', {
  shape: 'pure',
  signatureFamily: 'mldsa',
  signatureParam: '65',
  certificate: 'single',
  subject: { CN: 'mldsa65.example.com', O: 'PQC Lab', C: 'CN' },
  san: ['mldsa65.example.com', '127.0.0.1']
})

// 2. 纯抗量子 ML-DSA-44 双证书 (ML-KEM-768)
await runCase('Pure ML-DSA-44 Double (ML-KEM-768)', {
  shape: 'pure',
  signatureFamily: 'mldsa',
  signatureParam: '44',
  certificate: 'double',
  mlkem: '768',
  subject: { CN: 'dual-pqc.example.com', O: 'PQC Lab', OU: 'Dual', C: 'CN' }
})

// 3. 混合 SM2 + ML-DSA-65 双证书 (ML-KEM-768) —— XuanKey 核心场景
await runCase('Hybrid SM2 + ML-DSA-65 Double (ML-KEM-768)', {
  shape: 'hybrid',
  traditional: 'sm2',
  signatureFamily: 'mldsa',
  signatureParam: '65',
  certificate: 'double',
  mlkem: '768',
  subject: { CN: 'hybrid-sm2.example.com', O: 'XuanKey Demo', C: 'CN' },
  isCA: true
})

// 4. 混合 RSA-2048 + Falcon-512 单证书
await runCase('Hybrid RSA-2048 + Falcon-512 Single', {
  shape: 'hybrid',
  traditional: 'rsa',
  rsaSignature: 'SHA256WithRSA',
  signatureFamily: 'falcon',
  signatureParam: '512',
  certificate: 'single',
  subject: { CN: 'hybrid-rsa-falcon.example.com', O: 'PQC Lab', C: 'CN' }
})

// 5. 纯抗量子 SLH-DSA-SHA2-128f 单证书
await runCase('Pure SLH-DSA-SHA2-128f Single', {
  shape: 'pure',
  signatureFamily: 'slh-dsa',
  signatureParam: 'SHA2-F/128',
  certificate: 'single',
  subject: { CN: 'slh-dsa.example.com', O: 'PQC Lab', C: 'CN' }
})

console.log('ALL PQC CERT/CSR SELF-TESTS PASSED')
