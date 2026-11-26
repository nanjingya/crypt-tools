/**
 * 对称加密模式自测：3DES（ECB/CBC/CFB/OFB/CTR）、SM4-CTR、SM4-GCM
 * - SM4 分组向量（GB/T 32907 示例）
 * - GCM 核心：用 AES-GCM（Node crypto）作为对照，校验 GHASH / 计数器 / 标签逻辑
 * - SM4-CTR、3DES：与 OpenSSL 双向互通（OpenSSL 缺失时跳过）；3DES-CTR 用 Node 手工构造核对
 * - 篡改检测、非法密文
 */
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { sm4EcbBlocks, gcmSeal, gcmOpen, sm4CtrEncrypt, sm4CtrDecrypt, sm4GcmEncrypt, sm4GcmDecrypt } from '../src/utils/sm4Modes.js'
import { tdesEncrypt, tdesDecrypt } from '../src/utils/tdes.js'

const log = (name, detail = '') => console.log(`[OK] ${name}${detail ? ` — ${detail}` : ''}`)
const hex = (b) => Buffer.from(b).toString('hex')
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'))
const rand = (n) => crypto.randomBytes(n)
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sym-'))
const sh = (args) => spawnSync('openssl', args, { cwd: tmp, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
const hasOpenssl = spawnSync('sh', ['-c', 'command -v openssl'], { encoding: 'utf8' }).status === 0
const opensslHasSm4 = hasOpenssl && sh(['enc', '-list']).stdout.includes('sm4-ctr')

// Node AES-ECB（无填充）作为分组函数，用于 GCM 核心对照
const aesEcbBlocks = (key) => (d) => {
  const c = crypto.createCipheriv(`aes-${key.length * 8}-ecb`, key, null)
  c.setAutoPadding(false)
  return new Uint8Array(Buffer.concat([c.update(d), c.final()]))
}

// 1) SM4 分组向量（GB/T 32907-2016 示例 1）
{
  const key = '0123456789abcdeffedcba9876543210'
  const ct = hex(sm4EcbBlocks(key, fromHex(key)))
  assert.equal(ct, '681edf34d206965e86b3e94f536e4246')
  log('SM4 分组向量（GB/T 32907 示例 1）', ct)
}

// 2) GCM 核心 vs Node AES-GCM
{
  const cases = [
    [32, 12, 0, 0],
    [32, 12, 1, 0],
    [32, 12, 16, 0],
    [32, 12, 17, 20],
    [32, 12, 100, 33],
    [16, 12, 50, 16],
    [32, 16, 40, 5], // 非 96 位 IV：J0 由 GHASH 派生
    [32, 8, 33, 0],
  ]
  for (const [keyLen, ivLen, ptLen, aadLen] of cases) {
    const key = rand(keyLen)
    const iv = rand(ivLen)
    const pt = rand(ptLen)
    const aad = rand(aadLen)
    const enc = crypto.createCipheriv(`aes-${keyLen * 8}-gcm`, key, iv)
    enc.setAAD(aad)
    const refCt = Buffer.concat([enc.update(pt), enc.final()])
    const refTag = enc.getAuthTag()
    const ours = gcmSeal(aesEcbBlocks(key), iv, pt, aad)
    assert.equal(hex(ours.ciphertext), hex(refCt), `GCM ct mismatch key=${keyLen} iv=${ivLen} pt=${ptLen} aad=${aadLen}`)
    assert.equal(hex(ours.tag), hex(refTag), `GCM tag mismatch key=${keyLen} iv=${ivLen} pt=${ptLen} aad=${aadLen}`)
    // 解密回环
    assert.equal(hex(gcmOpen(aesEcbBlocks(key), iv, ours.ciphertext, ours.tag, aad)), hex(pt))
  }
  log('GCM 核心与 AES-GCM（Node）逐位一致', `${cases.length} 组，含非 96 位 IV 与 AAD`)

  // 篡改：AAD、密文、标签任一被改动都应失败
  const key = rand(32)
  const iv = rand(12)
  const pt = Buffer.from('tamper check')
  const { ciphertext, tag } = gcmSeal(aesEcbBlocks(key), iv, pt, Buffer.from('aad'))
  const badCt = Uint8Array.from(ciphertext)
  badCt[0] ^= 1
  const badTag = Uint8Array.from(tag)
  badTag[15] ^= 0x80
  assert.throws(() => gcmOpen(aesEcbBlocks(key), iv, badCt, tag, Buffer.from('aad')), /认证失败/)
  assert.throws(() => gcmOpen(aesEcbBlocks(key), iv, ciphertext, badTag, Buffer.from('aad')), /认证失败/)
  assert.throws(() => gcmOpen(aesEcbBlocks(key), iv, ciphertext, tag, Buffer.from('AAD')), /认证失败/)
  log('GCM 篡改检测（密文 / 标签 / AAD）')
}

// 3) SM4-CTR / SM4-GCM 工具接口：回环、篡改、空明文、中文
{
  const key = '0123456789abcdeffedcba9876543210'
  for (const text of ['', 'hello', '中文 SM4 CTR 测试 与 任意长度 ' .repeat(5)]) {
    assert.equal(sm4CtrDecrypt(sm4CtrEncrypt(text, key), key), text)
    assert.equal(sm4GcmDecrypt(sm4GcmEncrypt(text, key), key), text)
  }
  // 篡改 GCM 密文（中间一位）
  const g = sm4GcmEncrypt('tamper', key)
  const flip = g.slice(0, 26) + (g[26] === '0' ? '1' : '0') + g.slice(27)
  assert.throws(() => sm4GcmDecrypt(flip, key), /认证失败/)
  // 错误密钥
  assert.throws(() => sm4GcmDecrypt(g, 'ff'.repeat(16)), /认证失败/)
  assert.throws(() => sm4GcmDecrypt('00'.repeat(5), key), /格式无效/)
  // CTR 输出长度 = 16 字节 IV + 明文字节数（无填充）
  assert.equal(sm4CtrEncrypt('abc', key).length, 32 + 6)
  log('SM4-CTR / SM4-GCM 回环、篡改检测、空明文、中文')
}

// 4) SM4-CTR 与 OpenSSL 双向互通
if (!opensslHasSm4) {
  console.log('[SKIP] 未找到支持 sm4-ctr 的 openssl，跳过 SM4-CTR 互通')
} else {
  const key = '0123456789abcdeffedcba9876543210'
  for (const len of [0, 1, 15, 16, 17, 100]) {
    const text = 'sm4-ctr-'.repeat(20).slice(0, len)
    // OpenSSL 加密 → 我方解密
    const iv = rand(16).toString('hex')
    const pIn = path.join(tmp, `sm4p-${len}.bin`)
    const cOut = path.join(tmp, `sm4c-${len}.bin`)
    fs.writeFileSync(pIn, Buffer.from(text, 'utf8'))
    const r1 = sh(['enc', '-sm4-ctr', '-K', key, '-iv', iv, '-in', pIn, '-out', cOut])
    assert.equal(r1.status, 0, r1.stderr)
    const sslCt = fs.readFileSync(cOut)
    assert.equal(sslCt.length, Buffer.byteLength(text), 'CTR 不应改变长度')
    assert.equal(sm4CtrDecrypt(iv + sslCt.toString('hex'), key), text, `OpenSSL→ours sm4-ctr len=${len}`)
    // 我方加密 → OpenSSL 解密
    const ours = sm4CtrEncrypt(text, key)
    const oIv = ours.slice(0, 32)
    const oCt = path.join(tmp, `sm4o-${len}.bin`)
    const oPt = path.join(tmp, `sm4d-${len}.bin`)
    fs.writeFileSync(oCt, Buffer.from(ours.slice(32), 'hex'))
    const r2 = sh(['enc', '-d', '-sm4-ctr', '-K', key, '-iv', oIv, '-in', oCt, '-out', oPt])
    assert.equal(r2.status, 0, r2.stderr)
    assert.equal(fs.readFileSync(oPt).toString('utf8'), text, `ours→OpenSSL sm4-ctr len=${len}`)
  }
  log('SM4-CTR 与 OpenSSL 双向互通', '长度 0/1/15/16/17/100 字节')
}

// 5) 3DES：与 OpenSSL 双向互通（ECB/CBC/CFB/OFB）；CTR 用 Node 手工构造核对
const TDES_KEY = '0123456789abcdef23456789abcdef01456789abcdef0123' // 24 字节 K1|K2|K3
const OSSL_CIPHER = { ECB: 'des-ede3', CBC: 'des-ede3-cbc', CFB: 'des-ede3-cfb', OFB: 'des-ede3-ofb' }

const tdesCtrManual = (keyHex, ivHex, data) => {
  const key = Buffer.from(keyHex, 'hex')
  const ctr = Buffer.from(ivHex, 'hex')
  const n = Math.ceil(data.length / 8)
  const ks = Buffer.alloc(n * 8)
  for (let i = 0; i < n; i++) {
    const c = crypto.createCipheriv('des-ede3', key, null)
    c.setAutoPadding(false)
    Buffer.from(c.update(ctr)).copy(ks, i * 8)
    c.final()
    for (let j = 7; j >= 0; j--) {
      ctr[j] = (ctr[j] + 1) & 0xff
      if (ctr[j] !== 0) break
    }
  }
  return Buffer.from(Array.from(data, (b, i) => b ^ ks[i]))
}

const osslArgs = ({ dec, cipher, ivHex, inFile, outFile }) => [
  'enc',
  ...(dec ? ['-d'] : []),
  `-${cipher}`,
  '-K',
  TDES_KEY,
  ...(ivHex ? ['-iv', ivHex] : []),
  '-in',
  inFile,
  '-out',
  outFile,
]

for (const mode of ['ECB', 'CBC', 'CFB', 'OFB', 'CTR']) {
  for (const len of [0, 1, 8, 9, 31, 64]) {
    const text = 'x'.repeat(len) + '3DES'
    const bytes = Buffer.from(text, 'utf8')
    if (mode === 'CTR') {
      // Node 手工 CTR 密文 → 我方解密
      const iv = rand(8).toString('hex')
      const ct = tdesCtrManual(TDES_KEY, iv, bytes)
      assert.equal(tdesDecrypt(iv + ct.toString('base64'), TDES_KEY, { mode }), text, `3DES CTR(node→ours) len=${len}`)
      // 我方加密 → Node 手工 CTR 解密
      const enc = tdesEncrypt(text, TDES_KEY, { mode })
      const dec = tdesCtrManual(TDES_KEY, enc.slice(0, 16), Buffer.from(enc.slice(16), 'base64'))
      assert.equal(dec.toString('utf8'), text, `3DES CTR(ours→node) len=${len}`)
      continue
    }
    const cipher = OSSL_CIPHER[mode]
    if (hasOpenssl) {
      // 我方加密 → OpenSSL 解密
      const enc = tdesEncrypt(text, TDES_KEY, { mode })
      const ivHex = mode === 'ECB' ? null : enc.slice(0, 16)
      const ctBytes = Buffer.from(mode === 'ECB' ? enc : enc.slice(16), 'base64')
      const cFile = path.join(tmp, `td-${mode}-${len}.bin`)
      const pFile = path.join(tmp, `td-${mode}-${len}.out`)
      fs.writeFileSync(cFile, ctBytes)
      const r = sh(osslArgs({ dec: true, cipher, ivHex, inFile: cFile, outFile: pFile }))
      assert.equal(r.status, 0, `OpenSSL decrypt ${mode} len=${len}: ${r.stderr}`)
      assert.equal(fs.readFileSync(pFile).toString('utf8'), text, `ours→OpenSSL ${mode} len=${len}`)

      // OpenSSL 加密 → 我方解密
      const ivSsl = mode === 'ECB' ? null : rand(8).toString('hex')
      const pFile2 = path.join(tmp, `td2-${mode}-${len}.bin`)
      const cFile2 = path.join(tmp, `td2-${mode}-${len}.out`)
      fs.writeFileSync(pFile2, bytes)
      const r2 = sh(osslArgs({ dec: false, cipher, ivHex: ivSsl, inFile: pFile2, outFile: cFile2 }))
      assert.equal(r2.status, 0, `OpenSSL encrypt ${mode} len=${len}: ${r2.stderr}`)
      const sslCt = fs.readFileSync(cFile2)
      const oursIn = (ivSsl ?? '') + sslCt.toString('base64')
      assert.equal(tdesDecrypt(oursIn, TDES_KEY, { mode }), text, `OpenSSL→ours ${mode} len=${len}`)
    }
  }
  log(
    `3DES-${mode} 回环`,
    mode === 'CTR' ? '与 Node 手工 CTR 双向一致（OpenSSL 无 des-ede3-ctr）' : hasOpenssl ? '与 OpenSSL 双向互通' : '（未找到 openssl，跳过互通）'
  )
}

fs.rmSync(tmp, { recursive: true, force: true })
console.log('SYMMETRIC MODE SELF-TESTS PASSED')
