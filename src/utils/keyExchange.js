/**
 * 密钥协商：ECDH P-256 / X25519 / SM2 ECDH
 */
import elliptic from 'elliptic'
import hash from 'hash.js'
import nacl from 'tweetnacl'
import smCrypto from 'sm-crypto'
const { sm2 } = smCrypto

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')

const hexToBytes = (hex) => {
  const h = String(hex).replace(/^0x/i, '').replace(/\s+/g, '')
  if (h.length % 2) throw new Error('无效 Hex')
  const out = new Uint8Array(h.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16)
  return out
}

/** SM2 曲线参数 (GM/T 0003) */
const createSm2Ec = () => {
  const sm2Curve = new elliptic.curves.PresetCurve({
    type: 'short',
    prime: null,
    p: 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF',
    a: 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC',
    b: '28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93',
    n: 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123',
    hash: hash.sha256,
    gRed: false,
    g: [
      '32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7',
      'BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0',
    ],
  })
  return new elliptic.ec(sm2Curve)
}

let sm2Ec = null
const getSm2Ec = () => {
  if (!sm2Ec) sm2Ec = createSm2Ec()
  return sm2Ec
}

// ─── P-256 ECDH (Web Crypto) ─────────────────────────────────────────────────

export async function generateP256Pair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  )
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey))
  return {
    publicKeyHex: bytesToHex(pubSpki),
    privateKeyHex: bytesToHex(privPkcs8),
    _publicKey: keyPair.publicKey,
    _privateKey: keyPair.privateKey,
  }
}

export async function deriveP256Shared(privateKeyHex, peerPublicKeyHex) {
  const priv = await crypto.subtle.importKey(
    'pkcs8',
    hexToBytes(privateKeyHex),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  )
  const pub = await crypto.subtle.importKey(
    'spki',
    hexToBytes(peerPublicKeyHex),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  )
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256)
  return bytesToHex(new Uint8Array(bits))
}

export async function generateP384Pair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-384' },
    true,
    ['deriveBits']
  )
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey))
  return {
    publicKeyHex: bytesToHex(pubSpki),
    privateKeyHex: bytesToHex(privPkcs8),
  }
}

export async function deriveP384Shared(privateKeyHex, peerPublicKeyHex) {
  const priv = await crypto.subtle.importKey(
    'pkcs8',
    hexToBytes(privateKeyHex),
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    ['deriveBits']
  )
  const pub = await crypto.subtle.importKey(
    'spki',
    hexToBytes(peerPublicKeyHex),
    { name: 'ECDH', namedCurve: 'P-384' },
    false,
    []
  )
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 384)
  return bytesToHex(new Uint8Array(bits))
}

// ─── X25519 (tweetnacl) ──────────────────────────────────────────────────────

export function generateX25519Pair() {
  const kp = nacl.box.keyPair()
  return {
    publicKeyHex: bytesToHex(kp.publicKey),
    privateKeyHex: bytesToHex(kp.secretKey),
  }
}

export function deriveX25519Shared(privateKeyHex, peerPublicKeyHex) {
  const secret = hexToBytes(privateKeyHex)
  const peer = hexToBytes(peerPublicKeyHex)
  if (secret.length !== 32 || peer.length !== 32) throw new Error('X25519 密钥须为 32 字节')
  const shared = nacl.scalarMult(secret, peer)
  return bytesToHex(shared)
}

// ─── SM2 ECDH ────────────────────────────────────────────────────────────────

export function generateSm2Pair() {
  const kp = sm2.generateKeyPairHex()
  return {
    publicKeyHex: kp.publicKey,
    privateKeyHex: kp.privateKey,
  }
}

export function deriveSm2Shared(privateKeyHex, peerPublicKeyHex) {
  const ec = getSm2Ec()
  let pubHex = String(peerPublicKeyHex).replace(/^0x/i, '')
  if (!pubHex.startsWith('04') && pubHex.length === 128) pubHex = '04' + pubHex
  const priv = ec.keyFromPrivate(String(privateKeyHex).replace(/^0x/i, ''), 'hex')
  const pub = ec.keyFromPublic(pubHex, 'hex')
  const shared = priv.derive(pub.getPublic())
  return shared.toString(16).padStart(64, '0')
}

export default {
  generateP256Pair,
  deriveP256Shared,
  generateP384Pair,
  deriveP384Shared,
  generateX25519Pair,
  deriveX25519Shared,
  generateSm2Pair,
  deriveSm2Shared,
}
