/**
 * 与外部实现的互通性检查（需本机已安装对应工具，缺失则跳过，不计为失败）：
 *
 * - OpenSSL ≥ 3.5：ML-DSA 证书/CSR 双向互验；ECDSA / Ed25519 / RSA 自签名证书 → 原生验签
 * - GmSSL（国密参考实现）：SM2 证书/CSR/签名 双向互验
 *
 * 注意：OpenSSL 3.6.3 的 SM2 签名路径与 GmSSL / GM/T 0003 示例不一致（其签名不能被标准实现验证），
 * 因此 SM2 互通以 GmSSL 为参考，OpenSSL 的 SM2 结果仅作信息记录，不作为判定依据。
 *
 * XuanKey（BJCA Gaia）生成的样本需要用户提供后，另行加入 samples/ 目录做互通验证。
 */
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import assert from 'node:assert/strict'
import { generatePqcCertBundle } from '../src/utils/pqcCert.js'
import { parseX509Pem, verifySelf, verifySignatureWithSpki } from '../src/utils/x509Native.js'
import { parseDerNode } from '../src/utils/derCodec.js'
import sm2SelfSign from '../src/utils/sm2SelfSignCert.js'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'interop-'))
const cwd = { cwd: tmp, encoding: 'utf8' }
const sh = (bin, args) => spawnSync(bin, args, { ...cwd, stdio: ['ignore', 'pipe', 'pipe'] })
const has = (bin) => spawnSync('sh', ['-c', `command -v ${bin}`], { encoding: 'utf8' }).status === 0
const write = (name, data) => {
  const p = path.join(tmp, name)
  fs.writeFileSync(p, data)
  return p
}
const read = (name) => fs.readFileSync(path.join(tmp, name), 'utf8')
const log = (name, detail = '') => console.log(`[OK] ${name}${detail ? ` — ${detail}` : ''}`)
const skip = (name, why) => console.log(`[SKIP] ${name} — ${why}`)

const opensslVersion = has('openssl') ? sh('openssl', ['version']).stdout || '' : ''
const opensslPqc = /OpenSSL 3\.(5|6|7|8|9)/.test(opensslVersion) || /OpenSSL [4-9]\./.test(opensslVersion)
const hasGmssl = has('gmssl')

// ---------- A. OpenSSL ML-DSA：OpenSSL 生成 → 原生验签 ----------
if (!opensslPqc) {
  skip('OpenSSL ML-DSA interop', `需要 OpenSSL ≥ 3.5（当前：${opensslVersion.trim() || '未安装'}）`)
} else {
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    const tag = alg.replace(/\W/g, '')
    const key = `${tag}.key.pem`
    const cert = `${tag}.crt`
    const req = `${tag}.csr`
    assert.equal(sh('openssl', ['genpkey', '-algorithm', alg, '-out', key]).status, 0, `genpkey ${alg}`)
    assert.equal(
      sh('openssl', ['req', '-x509', '-new', '-key', key, '-subj', `/CN=${tag}.openssl.test`, '-days', '1', '-out', cert]).status,
      0,
      `req -x509 ${alg}`
    )
    assert.equal(
      sh('openssl', ['req', '-new', '-key', key, '-subj', `/CN=${tag}.openssl.test`, '-out', req]).status,
      0,
      `req -new ${alg}`
    )
    const c = await verifySelf(parseX509Pem(read(cert)))
    assert.equal(c.valid, true, `${alg} OpenSSL cert native verify`)
    assert.ok(c.algorithm.includes(alg), `label should contain ${alg}, got ${c.algorithm}`)
    const r = await verifySelf(parseX509Pem(read(req)))
    assert.equal(r.valid, true, `${alg} OpenSSL CSR native verify`)
    log(`OpenSSL ${alg} cert + CSR → native verify`, c.algorithm)
  }

  // ---------- B. 原生 ML-DSA 生成 → OpenSSL 验签 ----------
  for (const param of ['44', '65', '87']) {
    const res = await generatePqcCertBundle({
      shape: 'pure',
      signatureFamily: 'mldsa',
      signatureParam: param,
      certificate: 'single',
      subject: { CN: `native-mldsa${param}.test`, O: 'Interop' },
    })
    const tag = `native${param}`
    const certPem = write(`${tag}.crt`, res.certPem)
    const csrPem = write(`${tag}.csr`, res.csrPem)
    const csrOut = sh('openssl', ['req', '-in', csrPem, '-noout', '-verify'])
    assert.equal(csrOut.status, 0, `OpenSSL must verify native ML-DSA-${param} CSR:\n${csrOut.stdout}${csrOut.stderr}`)
    const certOut = sh('openssl', ['verify', '-check_ss_sig', '-CAfile', certPem, certPem])
    assert.equal(certOut.status, 0, `OpenSSL must verify native ML-DSA-${param} cert:\n${certOut.stdout}${certOut.stderr}`)
    log(`native ML-DSA-${param} cert + CSR → OpenSSL verify`)
  }
}

// ---------- C. OpenSSL 其它传统算法 → 原生验签 ----------
if (has('openssl')) {
  const cases = [
    { name: 'Ed25519', args: ['-algorithm', 'ED25519'] },
    { name: 'ECDSA P-256', args: ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256'] },
    { name: 'ECDSA P-384', args: ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384'] },
    { name: 'ECDSA P-521', args: ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-521'] },
    { name: 'RSA-2048', args: ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'] },
  ]
  for (const c of cases) {
    const tag = c.name.replace(/\W/g, '')
    const key = `${tag}.key`
    const crt = `${tag}.crt`
    const gen = sh('openssl', ['genpkey', ...c.args, '-out', key])
    if (gen.status !== 0) {
      skip(`OpenSSL ${c.name}`, 'genpkey 不支持')
      continue
    }
    assert.equal(sh('openssl', ['req', '-x509', '-new', '-key', key, '-subj', `/CN=${tag}.test`, '-days', '1', '-out', crt]).status, 0)
    const v = await verifySelf(parseX509Pem(read(crt)))
    assert.equal(v.valid, true, `${c.name} OpenSSL self-signed must verify natively`)
    log(`OpenSSL ${c.name} self-signed → native verify`, v.algorithm)
  }
} else {
  skip('OpenSSL traditional algorithms', '未检测到 openssl')
}

// ---------- D. SM2：GmSSL 为参考实现 ----------
if (!hasGmssl) {
  skip('GmSSL SM2 interop', '未检测到 gmssl（可 brew install gmssl）')
} else {
  // D1. 项目生成的 SM2 根证书 / 子证书 / CSR → GmSSL 验签
  const root = sm2SelfSign.generateSelfSignedCertificate({ commonName: 'Interop SM2 Root', isCA: true, days: 365 })
  const csr = sm2SelfSign.generateCSR({ commonName: 'interop-leaf.sm2', organization: 'Lab' })
  const leaf = sm2SelfSign.issueCertificate(csr.csr, root.certificate, root.privateKey, { days: 30 })
  const rootPem = write('sm2_root.pem', root.certificate)
  const rootP = parseX509Pem(root.certificate)
  const leafP = parseX509Pem(leaf.cer)
  const csrP = parseX509Pem(csr.csr)
  write('sm2_root.tbs', rootP.tbsRaw)
  write('sm2_root.sig', rootP.sigBytes)
  write('sm2_leaf.tbs', leafP.tbsRaw)
  write('sm2_leaf.sig', leafP.sigBytes)
  write('sm2_csr.tbs', csrP.criRaw)
  write('sm2_csr.sig', csrP.sigBytes)
  write('sm2_csr.pub.pem', sm2PublicPem(csrP))

  const g1 = sh('gmssl', ['sm2verify', '-cert', rootPem, '-in', 'sm2_root.tbs', '-sig', 'sm2_root.sig'])
  assert.match(g1.stdout, /success/, `GmSSL must verify project SM2 root:\n${g1.stdout}${g1.stderr}`)
  const g2 = sh('gmssl', ['sm2verify', '-cert', rootPem, '-in', 'sm2_leaf.tbs', '-sig', 'sm2_leaf.sig'])
  assert.match(g2.stdout, /success/, `GmSSL must verify project SM2 leaf:\n${g2.stdout}${g2.stderr}`)
  const g3 = sh('gmssl', ['sm2verify', '-pubkey', 'sm2_csr.pub.pem', '-in', 'sm2_csr.tbs', '-sig', 'sm2_csr.sig'])
  assert.match(g3.stdout, /success/, `GmSSL must verify project SM2 CSR:\n${g3.stdout}${g3.stderr}`)
  log('project SM2 root / leaf / CSR → GmSSL verify')

  // D2. GmSSL 签名 → 原生 SM2 验签
  const pass = 'interop-pass'
  assert.equal(sh('gmssl', ['sm2keygen', '-pass', pass, '-out', 'gm_key.pem', '-pubout', 'gm_pub.pem']).status, 0)
  write('gm_msg.bin', 'interop message from GmSSL')
  const gs = sh('gmssl', ['sm2sign', '-key', 'gm_key.pem', '-pass', pass, '-in', 'gm_msg.bin', '-out', 'gm_msg.sig'])
  assert.equal(gs.status, 0, `GmSSL sign failed:\n${gs.stdout}${gs.stderr}`)
  assert.equal(sh('openssl', ['pkey', '-pubin', '-in', 'gm_pub.pem', '-outform', 'DER', '-out', 'gm_pub.der']).status, 0, 'OpenSSL must parse GmSSL public key')
  const spkiDer = new Uint8Array(fs.readFileSync(path.join(tmp, 'gm_pub.der')))
  const spkiNode = parseDerNode(spkiDer, 0)
  const msg = new Uint8Array(fs.readFileSync(path.join(tmp, 'gm_msg.bin')))
  const sig = new Uint8Array(fs.readFileSync(path.join(tmp, 'gm_msg.sig')))
  const native = await verifySignatureWithSpki('1.2.156.10197.1.501', spkiNode, msg, sig)
  assert.equal(native.valid, true, 'native SM2 must verify GmSSL signature')
  log('GmSSL SM2 signature → native verify')

  // D3. 信息性：OpenSSL 对 SM2 的结果（不作为失败条件）
  if (sh('openssl', ['version']).status === 0) {
    const pemOut = sh('openssl', ['verify', '-check_ss_sig', '-CAfile', rootPem, rootPem])
    console.log(`[INFO] OpenSSL 校验项目 SM2 根证书签名（仅记录，不作为判定）：${pemOut.status === 0 ? 'OK' : 'FAIL'}`)
  }
}

console.log(`\nINTEROP CHECKS PASSED (temp dir: ${tmp})`)

/** 从 CSR 公钥构造 PEM（供 GmSSL 使用） */
function sm2PublicPem(csrP) {
  const spkiDer = csrP.spki.node.raw
  return `-----BEGIN PUBLIC KEY-----\n${Buffer.from(spkiDer).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`
}

