/**
 * 国密扩展自测：ZUC + SM9
 */
import { zucEncrypt, zucDecrypt } from '../src/utils/zuc.js'
import sm9 from '../src/utils/sm9.js'

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assert failed')
}

try {
  console.log('=== ZUC stream ===')
  const key = '000102030405060708090a0b0c0d0e0f'
  const plain = 'zuc-roundtrip-测试'
  const enc = zucEncrypt(plain, key)
  const dec = zucDecrypt(enc, key)
  assert(dec === plain, 'zuc decrypt')
  const enc2 = zucEncrypt(plain, key)
  assert(enc.slice(0, 32) !== enc2.slice(0, 32), 'zuc iv random')
  console.log('ZUC OK')

  console.log('=== SM9 sign/verify ===')
  const master = sm9.createMasterKeyPair(
    '0130e78459d78545cb54c587e02cf480ce0b66340f319f348a1d5b1f2dc5f401'
  )
  const id = 'Alice'
  const usk = sm9.deriveSignKey(id, master.masterSecret)
  const sig = sm9.sign('hello sm9', id, usk)
  assert(sm9.verify('hello sm9', id, sig, master.masterPublic), 'sm9 verify')
  console.log('SM9 sign OK')

  console.log('=== SM9 encrypt/decrypt ===')
  const eusk = sm9.deriveEncryptKey(id, master.masterSecret)
  const ct = sm9.encrypt('hello sm9 enc', id, master.masterEncryptPublic)
  const pt = sm9.decrypt(ct, id, eusk)
  assert(pt === 'hello sm9 enc', 'sm9 decrypt')
  console.log('SM9 enc OK')

  console.log('\nGM ALL TESTS PASSED')
} catch (e) {
  console.error('\nGM FAILED:', e)
  process.exitCode = 1
}
