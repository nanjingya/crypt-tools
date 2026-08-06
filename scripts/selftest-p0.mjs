/**
 * P0 正确性自测：AES-CBC IV、SM4、Ed25519、ECDSA(hash-then-sign)
 */
import CryptoJS from 'crypto-js'
import elliptic from 'elliptic'
import nacl from 'tweetnacl'
import AES from '../src/utils/cryptojs-aes.js'
import SM4 from '../src/utils/sm-crypto-sm4.js'

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assert failed')
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

function stringToArray(str) {
  return new TextEncoder().encode(str)
}

function hexToArray(hex) {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16)
  return out
}

try {
  console.log('=== P0.1 AES-CBC roundtrip + IV prefix ===')
  const aesKey = '00112233445566778899aabbccddeeff'
  const plain = 'hello-aes-cbc-测试'
  const enc1 = AES.encrypt(128, plain, aesKey, { mode: 'CBC', padding: 'PKCS7' })
  const enc2 = AES.encrypt(128, plain, aesKey, { mode: 'CBC', padding: 'PKCS7' })
  assert(enc1.length > 32, 'has iv+cipher')
  assert(enc1.slice(0, 32) !== enc2.slice(0, 32), 'iv must differ')
  assert(AES.decrypt(128, enc1, aesKey, { mode: 'CBC', padding: 'PKCS7' }) === plain, 'aes decrypt')
  const shortEnc = AES.encrypt(128, plain, 'aabb', { mode: 'CBC', padding: 'PKCS7' })
  assert(
    AES.decrypt(128, shortEnc, 'aabb0000000000000000000000000000', { mode: 'CBC', padding: 'PKCS7' }) === plain,
    'short key pad-0 roundtrip'
  )
  console.log('AES-CBC OK')

  console.log('=== P0.2 SM4-CBC roundtrip + CSPRNG IV ===')
  const sm4Key = '0123456789abcdeffedcba9876543210'
  const sm4Plain = 'sm4-roundtrip'
  const s1 = SM4.encrypt(sm4Plain, sm4Key, { mode: 'CBC', padding: 'PKCS7' })
  const s2 = SM4.encrypt(sm4Plain, sm4Key, { mode: 'CBC', padding: 'PKCS7' })
  assert(s1.slice(0, 32) !== s2.slice(0, 32), 'sm4 iv differ')
  assert(SM4.decrypt(s1, sm4Key, { mode: 'CBC', padding: 'PKCS7' }) === sm4Plain, 'sm4 decrypt')
  console.log('SM4 OK')

  console.log('=== P0.3 Ed25519 sign/verify ===')
  const kp = nacl.sign.keyPair()
  const msg = stringToArray('ed25519-test')
  const sig = nacl.sign.detached(msg, kp.secretKey)
  assert(nacl.sign.detached.verify(msg, sig, kp.publicKey), 'ed verify')
  console.log('Ed25519 OK', bytesToHex(sig).slice(0, 16))

  console.log('=== P0.4 ECDSA hash-then-sign ===')
  const EC = elliptic.ec
  const ec = new EC('secp256k1')
  const eckey = ec.genKeyPair()
  const text = 'ecdsa-hash-test'
  const msgHash = CryptoJS.SHA256(text).toString(CryptoJS.enc.Hex)
  const der = eckey.sign(msgHash).toDER()
  const pub = eckey.getPublic('hex')
  const verifyKey = ec.keyFromPublic(pub, 'hex')
  assert(verifyKey.verify(msgHash, der), 'ecdsa verify')
  console.log('ECDSA OK')

  console.log('\nP0 ALL TESTS PASSED')
} catch (e) {
  console.error('\nP0 FAILED:', e)
  process.exitCode = 1
}
