/**
 * 密钥协商自测：P-521 / secp256k1 / FFDHE（RFC 7919）
 * - 自身一致性：所有算法 A×B == B×A
 * - FFDHE 群参数为安全素数，g = 2（OpenSSL prime 检查，缺失时跳过）
 * - 非法对端 DH 公钥被拒绝（范围、子群、群参数不一致）
 * - 与 OpenSSL（pkeyutl -derive）双向互通：P-521 / secp256k1 / ffdhe2048|3072|4096
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import {
  KEX_ALGORITHMS,
  generateKeyPair,
  deriveSharedSecret,
  generateFfdhePair,
  deriveFfdheShared,
} from '../src/utils/keyExchange.js'
import { FFDHE_GROUPS } from '../src/utils/dhGroups.js'
import { derToPem, hexToBytes, bytesToHex, derAlgId, derSeq, derInteger, derSpki } from '../src/utils/derCodec.js'

const modPowTest = (base, exp, mod) => {
  let r = 1n
  let b = base % mod
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % mod
    b = (b * b) % mod
  }
  return r
}

const log = (name, detail = '') => console.log(`[OK] ${name}${detail ? ` — ${detail}` : ''}`)
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kex-'))
// stdin 必须忽略，否则 OpenSSL 在部分路径上会尝试打开控制台而失败
const sh = (args) => spawnSync('openssl', args, { cwd: tmp, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
const hasOpenssl = spawnSync('sh', ['-c', 'command -v openssl'], { encoding: 'utf8' }).status === 0
const run = (args) => {
  const r = sh(args)
  assert.equal(r.status, 0, `openssl ${args.join(' ')} failed: ${r.stderr}`)
  return r
}

// 1) 自身一致性
for (const algo of [...KEX_ALGORITHMS.ecdh, ...KEX_ALGORITHMS.dh]) {
  if (algo === 'SM2') continue // SM2 单独用 GM 向量覆盖，此处仅确认能跑通
  const a = await generateKeyPair(algo)
  const b = await generateKeyPair(algo)
  const ab = await deriveSharedSecret(algo, a.privateKeyHex, b.publicKeyHex)
  const ba = await deriveSharedSecret(algo, b.privateKeyHex, a.publicKeyHex)
  assert.equal(ab, ba, `${algo}: shared secrets differ`)
  log(`${algo} 双方共享密钥一致`, `${ab.length / 2} bytes`)
}
{
  const a = await generateKeyPair('SM2')
  const b = await generateKeyPair('SM2')
  assert.equal(
    await deriveSharedSecret('SM2', a.privateKeyHex, b.publicKeyHex),
    await deriveSharedSecret('SM2', b.privateKeyHex, a.publicKeyHex),
    'SM2: shared secrets differ'
  )
  log('SM2 ECDH 双方共享密钥一致')
}

// 共享密钥长度：P-521 = 66 字节，secp256k1 = 32 字节
assert.equal((await deriveSharedSecret('P-521', (await generateKeyPair('P-521')).privateKeyHex, (await generateKeyPair('P-521')).publicKeyHex)).length, 132)
assert.equal((await deriveSharedSecret('secp256k1', (await generateKeyPair('secp256k1')).privateKeyHex, (await generateKeyPair('secp256k1')).publicKeyHex)).length, 64)

// 2) FFDHE 群参数：p 为安全素数（p 与 q=(p-1)/2 均为素数），g = 2
for (const [name, grp] of Object.entries(FFDHE_GROUPS)) {
  const p = BigInt('0x' + grp.p)
  assert.equal(p.toString(2).length, grp.bits, `${name}: bit length`)
  assert.equal(grp.g, 2n)
  if (hasOpenssl) {
    const q = (p - 1n) / 2n
    const pHex = p.toString(16)
    const qHex = q.toString(16)
    assert.match(run(['prime', '-hex', pHex]).stdout, /is prime/, `${name}: p not prime`)
    assert.match(run(['prime', '-hex', qHex]).stdout, /is prime/, `${name}: q not prime`)
    log(`${name} 群参数为安全素数`, `${grp.bits} bit`)
  }
}

// 3) 非法对端 DH 公钥被拒绝（用同一群参数构造任意 y 的 SPKI）
{
  const name = 'ffdhe2048'
  const grp = FFDHE_GROUPS[name]
  const P = BigInt('0x' + grp.p)
  const Q = (P - 1n) / 2n
  const algId = derAlgId('1.2.840.113549.1.3.1', derSeq([derInteger(hexToBytes(grp.p)), derInteger(new Uint8Array([2]))]))
  const spkiFor = (y) => {
    let h = y.toString(16)
    if (h.length % 2) h = '0' + h
    return bytesToHex(derSpki(algId, derInteger(hexToBytes(h))))
  }
  const mine = generateFfdhePair(name)
  // 合法对端通过
  const legit = generateFfdhePair(name)
  assert.equal(deriveFfdheShared(name, mine.privateKeyHex, legit.publicKeyHex).length, grp.bits / 4)
  // 范围：y = 0, 1, p-1 应被拒绝
  for (const y of [0n, 1n, P - 1n]) {
    assert.throws(() => deriveFfdheShared(name, mine.privateKeyHex, spkiFor(y)), /超出合法范围/, `y=${y}`)
  }
  // 子群：y = p-2 = -2 满足范围，但 (-2)^q ≡ -1，不在 q 阶子群中
  assert.equal(modPowTest(P - 2n, Q, P), P - 1n)
  assert.throws(() => deriveFfdheShared(name, mine.privateKeyHex, spkiFor(P - 2n)), /子群/)
  // 群参数不一致：ffdhe3072 的公钥解 ffdhe2048
  const other = generateFfdhePair('ffdhe3072')
  assert.throws(() => deriveFfdheShared(name, mine.privateKeyHex, other.publicKeyHex), /群参数与所选群不一致/)
  log('FFDHE 非法对端被拒绝', 'y∈{0,1,p-1} 范围；p-2 子群；群参数不一致')
}

// 4) 与 OpenSSL 双向互通
if (!hasOpenssl) {
  console.log('[SKIP] 未找到 openssl，跳过与 OpenSSL 互通测试')
} else {
  const versionLine = run(['version']).stdout.trim()
  console.log(`[INFO] ${versionLine}`)

  // 4a) ECDH：P-521 / secp256k1
  for (const [algo, curve] of [
    ['P-521', 'P-521'],
    ['secp256k1', 'secp256k1'],
  ]) {
    const id = algo.replace(/[^a-z0-9]/gi, '')
    const aPem = path.join(tmp, `${id}-a.pem`)
    const aDer = path.join(tmp, `${id}-a.der`)
    const aPubDer = path.join(tmp, `${id}-a-pub.der`)
    run(['genpkey', '-algorithm', 'EC', '-pkeyopt', `ec_paramgen_curve:${curve}`, '-out', aPem])
    run(['pkey', '-in', aPem, '-outform', 'DER', '-out', aDer])
    run(['pkey', '-in', aPem, '-pubout', '-outform', 'DER', '-out', aPubDer])

    const b = await generateKeyPair(algo)
    // 我们生成的密钥需能被 OpenSSL 解析
    const bPriv = path.join(tmp, `${id}-b-priv.der`)
    const bPub = path.join(tmp, `${id}-b-pub.der`)
    fs.writeFileSync(bPriv, hexToBytes(b.privateKeyHex))
    fs.writeFileSync(bPub, hexToBytes(b.publicKeyHex))
    run(['pkey', '-inform', 'DER', '-in', bPriv, '-noout'])
    run(['pkey', '-pubin', '-inform', 'DER', '-in', bPub, '-noout'])

    // OpenSSL 派生 vs 我们派生（我方私钥 × OpenSSL 公钥）
    const bPubPem = path.join(tmp, `${id}-b-pub.pem`)
    fs.writeFileSync(bPubPem, derToPem(hexToBytes(b.publicKeyHex), 'PUBLIC KEY'))
    const sslOut = path.join(tmp, `${id}-ssl.bin`)
    run(['pkeyutl', '-derive', '-inkey', aPem, '-peerkey', bPubPem, '-out', sslOut])
    const sslShared = fs.readFileSync(sslOut).toString('hex')
    const ours = await deriveSharedSecret(algo, b.privateKeyHex, bytesToHex(new Uint8Array(fs.readFileSync(aPubDer))))
    assert.equal(ours, sslShared, `${algo}: ours(B priv, A pub) != OpenSSL`)

    // 反向：OpenSSL 私钥（PKCS#8 DER）× 我方公钥
    const oursRev = await deriveSharedSecret(algo, bytesToHex(new Uint8Array(fs.readFileSync(aDer))), b.publicKeyHex)
    assert.equal(oursRev, sslShared, `${algo}: ours(A priv, B pub) != OpenSSL`)
    log(`${algo} 与 OpenSSL 双向互通`, `${sslShared.length / 2} bytes`)
  }

  // 4b) FFDHE：OpenSSL 生成参数与密钥，双向互通
  for (const name of Object.keys(FFDHE_GROUPS)) {
    const params = path.join(tmp, `${name}-params.pem`)
    const aPem = path.join(tmp, `${name}-a.pem`)
    const aDer = path.join(tmp, `${name}-a.der`)
    const aPubDer = path.join(tmp, `${name}-a-pub.der`)
    run(['genpkey', '-genparam', '-algorithm', 'DH', '-pkeyopt', `group:${name}`, '-out', params])
    run(['genpkey', '-paramfile', params, '-out', aPem])
    run(['pkey', '-in', aPem, '-outform', 'DER', '-out', aDer])
    run(['pkey', '-in', aPem, '-pubout', '-outform', 'DER', '-out', aPubDer])

    const b = generateFfdhePair(name)
    const bPriv = path.join(tmp, `${name}-b-priv.der`)
    const bPub = path.join(tmp, `${name}-b-pub.der`)
    fs.writeFileSync(bPriv, hexToBytes(b.privateKeyHex))
    fs.writeFileSync(bPub, hexToBytes(b.publicKeyHex))
    run(['pkey', '-inform', 'DER', '-in', bPriv, '-noout'])
    run(['pkey', '-pubin', '-inform', 'DER', '-in', bPub, '-noout'])

    const bPubPem = path.join(tmp, `${name}-b-pub.pem`)
    fs.writeFileSync(bPubPem, derToPem(hexToBytes(b.publicKeyHex), 'PUBLIC KEY'))
    const sslOut = path.join(tmp, `${name}-ssl.bin`)
    run(['pkeyutl', '-derive', '-inkey', aPem, '-peerkey', bPubPem, '-out', sslOut])
    const sslShared = fs.readFileSync(sslOut).toString('hex')

    const ours = await deriveSharedSecret(name, b.privateKeyHex, bytesToHex(new Uint8Array(fs.readFileSync(aPubDer))))
    assert.equal(ours, sslShared, `${name}: ours(B priv, A pub) != OpenSSL`)
    const oursRev = await deriveSharedSecret(name, bytesToHex(new Uint8Array(fs.readFileSync(aDer))), b.publicKeyHex)
    assert.equal(oursRev, sslShared, `${name}: ours(A priv, B pub) != OpenSSL`)
    log(`${name} 与 OpenSSL 双向互通`, `${sslShared.length / 2} bytes`)
  }
}

fs.rmSync(tmp, { recursive: true, force: true })
console.log('KEY EXCHANGE SELF-TESTS PASSED')
