/**
 * PKCS#8 PBES2（PBKDF2 + AES-CBC）加解密自测
 * - 自身往返：多种 PRF / AES 长度 / 错误口令
 * - 与 OpenSSL 双向互通（OpenSSL 缺失则跳过）
 */
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import {
  encryptPkcs8Der,
  decryptPkcs8Der,
  parseEncryptedPkcs8Der,
  encryptPrivateKeyPem,
  decryptPrivateKeyPem,
} from '../src/utils/pkcs8Pbes2.js'
import { pemBlocks, parseDerNode } from '../src/utils/derCodec.js'

const log = (name, detail = '') => console.log(`[OK] ${name}${detail ? ` — ${detail}` : ''}`)
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pbes2-'))
// stdin 必须忽略：否则 OpenSSL 在口令路径上会尝试打开控制台（ttyget）而失败
const sh = (args) => spawnSync('openssl', args, { cwd: tmp, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
const hasOpenssl = spawnSync('sh', ['-c', 'command -v openssl'], { encoding: 'utf8' }).status === 0
const derOf = (pem) => pemBlocks(pem)[0].der
const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0

// 1) 自身往返：EC P-256 PKCS#8
const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
const plainPkcs8 = new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' }))

{
  const enc = await encryptPkcs8Der(plainPkcs8, 'pw-default')
  const info = parseEncryptedPkcs8Der(enc)
  assert.equal(info.prf, 'SHA-256')
  assert.equal(info.keyLen, 32)
  assert.equal(info.cipherLabel, 'AES-256-CBC')
  assert.ok(info.iterations >= 600000)
  const dec = await decryptPkcs8Der(enc, 'pw-default')
  assert.ok(eq(dec.pkcs8Der, plainPkcs8), 'round-trip default parameters')
  log('PBES2 round-trip (PBKDF2-SHA256 / AES-256-CBC)', `iterations=${info.iterations}`)
}

for (const prf of ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']) {
  for (const bits of [128, 192, 256]) {
    const enc = await encryptPkcs8Der(plainPkcs8, 'pw-matrix', { prf, cipherBits: bits, iterations: 20000 })
    const { pkcs8Der, info } = await decryptPkcs8Der(enc, 'pw-matrix')
    assert.ok(eq(pkcs8Der, plainPkcs8), `round-trip ${prf}/AES-${bits}`)
    assert.equal(info.keyLen * 8, bits)
  }
}
log('PBES2 round-trip matrix', 'PRF SHA-1/256/384/512 × AES-128/192/256')

// 2) 错误口令 / 空口令 / 非法迭代次数
{
  const enc = await encryptPkcs8Der(plainPkcs8, 'right', { iterations: 20000 })
  let wrongRejected = 0
  for (const pw of ['wrong', 'Right', '']) {
    await assert.rejects(() => decryptPkcs8Der(enc, pw))
    wrongRejected++
  }
  await assert.rejects(() => encryptPkcs8Der(plainPkcs8, ''), /口令不能为空/)
  await assert.rejects(() => encryptPkcs8Der(plainPkcs8, 'x', { iterations: 5 }), /迭代次数/)
  log('PBES2 wrong / empty password rejected', `${wrongRejected} cases`)
}

// 3) PEM 层往返
{
  const plainPem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(plainPkcs8).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PRIVATE KEY-----\n`
  const { pem: encPem } = await encryptPrivateKeyPem(plainPem, 'pem-pw', { iterations: 20000 })
  assert.match(encPem, /BEGIN ENCRYPTED PRIVATE KEY/)
  const { pem: back } = await decryptPrivateKeyPem(encPem, 'pem-pw')
  assert.ok(eq(derOf(back), plainPkcs8), 'PEM round-trip')
  await assert.rejects(() => decryptPrivateKeyPem(plainPem, 'x'), /不是加密私钥/)
  log('PBES2 PEM round-trip')
}

// 4) 结构校验：非 PBES2 输入
{
  const node = parseDerNode(plainPkcs8, 0)
  assert.equal(node.tag, 0x30)
  await assert.rejects(() => decryptPkcs8Der(plainPkcs8, 'x'), /加密方案|EncryptedPrivateKeyInfo/)
  log('PBES2 rejects non-encrypted input')
}

// 5) 与 OpenSSL 互通
if (!hasOpenssl) {
  console.log('[SKIP] OpenSSL PBES2 interop — 未检测到 openssl')
} else {
  const pw = 'interop-pw'
  // 5a) OpenSSL 加密 → 本项目解密
  const plainFile = path.join(tmp, 'plain.pem')
  const gen = sh(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384', '-out', plainFile])
  assert.equal(gen.status, 0, gen.stderr)
  const opensslMatrix = [
    ['aes-256-cbc', 'hmacWithSHA256'],
    ['aes-128-cbc', 'hmacWithSHA1'],
    ['aes-192-cbc', 'hmacWithSHA384'],
    ['aes-256-cbc', 'hmacWithSHA512'],
  ]
  const plainDer = derOf(fs.readFileSync(plainFile, 'utf8'))
  for (const [cipher, prf] of opensslMatrix) {
    const out = path.join(tmp, `os_${cipher}_${prf}.pem`)
    const r = sh(['pkcs8', '-topk8', '-v2', cipher, '-v2prf', prf, '-iter', '100000', '-passout', `pass:${pw}`, '-in', plainFile, '-out', out])
    assert.equal(r.status, 0, `openssl pkcs8 ${cipher} ${prf}: ${r.stderr}`)
    const { pem } = await decryptPrivateKeyPem(fs.readFileSync(out, 'utf8'), pw)
    assert.ok(eq(derOf(pem), plainDer), `OpenSSL ${cipher}/${prf} decrypt`)
  }
  log('OpenSSL → 本项目解密', opensslMatrix.map(([c, p]) => `${c}/${p}`).join(', '))

  // 5b) 本项目加密 → OpenSSL 解密（含 ML-DSA-65 私钥）
  const mldsaFile = path.join(tmp, 'mldsa.pem')
  assert.equal(sh(['genpkey', '-algorithm', 'ML-DSA-65', '-out', mldsaFile]).status, 0)
  const mldsaPem = fs.readFileSync(mldsaFile, 'utf8')
  const { pem: encPem } = await encryptPrivateKeyPem(mldsaPem, pw, { iterations: 100000, prf: 'SHA-256', cipherBits: 256 })
  const encFile = path.join(tmp, 'ours_enc.pem')
  fs.writeFileSync(encFile, encPem)
  const bad = sh(['pkey', '-in', encFile, '-passin', 'pass:not-the-pw', '-noout'])
  assert.notEqual(bad.status, 0, 'OpenSSL must reject wrong password')
  const good = sh(['pkey', '-in', encFile, '-passin', `pass:${pw}`, '-pubout', '-out', path.join(tmp, 'ours_pub.pem')])
  assert.equal(good.status, 0, `OpenSSL must decrypt ours: ${good.stderr}`)
  const orig = sh(['pkey', '-in', mldsaFile, '-pubout', '-out', path.join(tmp, 'orig_pub.pem')])
  assert.equal(orig.status, 0, `orig pkey failed: ${orig.stderr}`)
  assert.equal(fs.readFileSync(path.join(tmp, 'ours_pub.pem'), 'utf8'), fs.readFileSync(path.join(tmp, 'orig_pub.pem'), 'utf8'))
  log('本项目加密 → OpenSSL 解密（ML-DSA-65 PKCS#8）')
}

console.log('PKCS#8 PBES2 SELF-TESTS PASSED')
