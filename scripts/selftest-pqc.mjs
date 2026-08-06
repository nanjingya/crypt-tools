import {
  mlKemKeygen,
  mlKemEncapsulate,
  mlKemDecapsulate,
  mlDsaKeygen,
  mlDsaSign,
  mlDsaVerify,
  hybridX25519MlKemDemo,
  hybridSm2MlKemDemo,
} from '../src/utils/pqc.js'

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assert failed')
}

try {
  console.log('=== PQC ML-KEM-768 ===')
  const kem = mlKemKeygen()
  const enc = mlKemEncapsulate(kem.publicKeyHex)
  const shared = mlKemDecapsulate(enc.cipherTextHex, kem.secretKeyHex)
  assert(shared === enc.sharedSecretHex, 'kem shared mismatch')
  console.log('ML-KEM OK', shared.slice(0, 16))

  console.log('=== PQC ML-DSA-65 ===')
  const dsa = mlDsaKeygen()
  const msg = 'pqc-sign-test'
  const sig = mlDsaSign(msg, dsa.secretKeyHex)
  assert(mlDsaVerify(msg, sig, dsa.publicKeyHex), 'dsa verify')
  assert(!mlDsaVerify('other', sig, dsa.publicKeyHex), 'dsa reject')
  console.log('ML-DSA OK', sig.slice(0, 16))

  console.log('=== Hybrid X25519 + ML-KEM ===')
  const hx = await hybridX25519MlKemDemo()
  assert(hx.match, 'x25519 hybrid')
  console.log('Hybrid X25519 OK', hx.sessionHex.slice(0, 16))

  console.log('=== Hybrid SM2 + ML-KEM ===')
  const hs = await hybridSm2MlKemDemo()
  assert(hs.match, 'sm2 hybrid')
  console.log('Hybrid SM2 OK', hs.sessionHex.slice(0, 16))

  console.log('\nPQC ALL TESTS PASSED')
} catch (e) {
  console.error('\nPQC FAILED:', e)
  process.exitCode = 1
}
