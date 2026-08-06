/**
 * 抗量子：ML-KEM-768 / ML-DSA-65（@noble/post-quantum）+ 经典混合派生
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { generateX25519Pair, deriveX25519Shared, generateSm2Pair, deriveSm2Shared } from './keyExchange.js'

const bytesToHex = (bytes) =>
  Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')

const hexToBytes = (hex) => {
  const h = String(hex).replace(/^0x/i, '').replace(/\s+/g, '')
  if (h.length % 2) throw new Error('无效 Hex')
  const out = new Uint8Array(h.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16)
  return out
}

const utf8 = (s) => new TextEncoder().encode(String(s))

/** SHA-256(concat) 作为简易会话派生（演示用） */
const combineSecrets = async (...hexParts) => {
  const parts = hexParts.map(hexToBytes)
  const total = parts.reduce((n, p) => n + p.length, 0)
  const buf = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    buf.set(p, off)
    off += p.length
  }
  const digest = await crypto.subtle.digest('SHA-256', buf)
  return bytesToHex(new Uint8Array(digest))
}

export function mlKemKeygen() {
  const keys = ml_kem768.keygen()
  return {
    publicKeyHex: bytesToHex(keys.publicKey),
    secretKeyHex: bytesToHex(keys.secretKey),
  }
}

export function mlKemEncapsulate(publicKeyHex) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(hexToBytes(publicKeyHex))
  return {
    cipherTextHex: bytesToHex(cipherText),
    sharedSecretHex: bytesToHex(sharedSecret),
  }
}

export function mlKemDecapsulate(cipherTextHex, secretKeyHex) {
  const shared = ml_kem768.decapsulate(hexToBytes(cipherTextHex), hexToBytes(secretKeyHex))
  return bytesToHex(shared)
}

export function mlDsaKeygen() {
  const keys = ml_dsa65.keygen()
  return {
    publicKeyHex: bytesToHex(keys.publicKey),
    secretKeyHex: bytesToHex(keys.secretKey),
  }
}

export function mlDsaSign(message, secretKeyHex) {
  const sig = ml_dsa65.sign(utf8(message), hexToBytes(secretKeyHex))
  return bytesToHex(sig)
}

export function mlDsaVerify(message, signatureHex, publicKeyHex) {
  return ml_dsa65.verify(hexToBytes(signatureHex), utf8(message), hexToBytes(publicKeyHex))
}

/**
 * 混合：X25519 ECDH + ML-KEM-768
 * Alice 持有 X25519 + ML-KEM 密钥对；Bob 用 Alice 公钥做 KEM encapsulate 并做 X25519
 */
export async function hybridX25519MlKemDemo() {
  const aliceX = generateX25519Pair()
  const bobX = generateX25519Pair()
  const aliceKem = mlKemKeygen()

  const xSharedAlice = deriveX25519Shared(aliceX.privateKeyHex, bobX.publicKeyHex)
  const xSharedBob = deriveX25519Shared(bobX.privateKeyHex, aliceX.publicKeyHex)

  const enc = mlKemEncapsulate(aliceKem.publicKeyHex)
  const kemAlice = mlKemDecapsulate(enc.cipherTextHex, aliceKem.secretKeyHex)

  const sessionAlice = await combineSecrets(xSharedAlice, kemAlice)
  const sessionBob = await combineSecrets(xSharedBob, enc.sharedSecretHex)

  return {
    match: sessionAlice === sessionBob && xSharedAlice === xSharedBob && kemAlice === enc.sharedSecretHex,
    sessionHex: sessionAlice,
    x25519SharedHex: xSharedAlice,
    mlKemSharedHex: kemAlice,
    cipherTextHex: enc.cipherTextHex,
  }
}

/**
 * 混合：SM2 ECDH + ML-KEM-768（国密迁移演示）
 */
export async function hybridSm2MlKemDemo() {
  const aliceSm2 = generateSm2Pair()
  const bobSm2 = generateSm2Pair()
  const aliceKem = mlKemKeygen()

  const sm2A = deriveSm2Shared(aliceSm2.privateKeyHex, bobSm2.publicKeyHex)
  const sm2B = deriveSm2Shared(bobSm2.privateKeyHex, aliceSm2.publicKeyHex)

  const enc = mlKemEncapsulate(aliceKem.publicKeyHex)
  const kemAlice = mlKemDecapsulate(enc.cipherTextHex, aliceKem.secretKeyHex)

  const sessionAlice = await combineSecrets(sm2A, kemAlice)
  const sessionBob = await combineSecrets(sm2B, enc.sharedSecretHex)

  return {
    match: sessionAlice === sessionBob && sm2A === sm2B && kemAlice === enc.sharedSecretHex,
    sessionHex: sessionAlice,
    sm2SharedHex: sm2A,
    mlKemSharedHex: kemAlice,
    cipherTextHex: enc.cipherTextHex,
  }
}

export default {
  mlKemKeygen,
  mlKemEncapsulate,
  mlKemDecapsulate,
  mlDsaKeygen,
  mlDsaSign,
  mlDsaVerify,
  hybridX25519MlKemDemo,
  hybridSm2MlKemDemo,
}
