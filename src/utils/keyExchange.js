/**
 * 密钥协商：
 * - ECDH：P-256 / P-384 / P-521（Web Crypto）、secp256k1（@noble/curves）、SM2 ECDH
 * - X25519（tweetnacl）
 * - 有限域 DH：RFC 7919 ffdhe2048 / ffdhe3072 / ffdhe4096（BigInt 实现，见 dhGroups.js）
 *
 * 编码约定：ECDH 与 DH 的公/私钥均为 DER（SPKI / PKCS#8，可被 OpenSSL 直接读取）；
 * 共享密钥为 hex（ECDH 为 x 坐标，DH 为按模数字节长度左补零的大端整数）。
 */
import elliptic from 'elliptic'
import hash from 'hash.js'
import nacl from 'tweetnacl'
import smCrypto from 'sm-crypto'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import {
  derAlgId,
  derOctetString,
  derOid,
  derInteger,
  derSeq,
  derSpki,
  derPrivateKeyInfo,
  decodeBitStringBytes,
  parseDerNode,
} from './derCodec.js'
import { FFDHE_GROUPS } from './dhGroups.js'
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

// ─── Web Crypto ECDH（P-256 / P-384 / P-521）──────────────────────────────────

const ECDH_BITS = { 'P-256': 256, 'P-384': 384, 'P-521': 528 }

async function generateWebCryptoEcdhPair(namedCurve) {
  const keyPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve }, true, ['deriveBits'])
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey))
  return {
    publicKeyHex: bytesToHex(pubSpki),
    privateKeyHex: bytesToHex(privPkcs8),
    _publicKey: keyPair.publicKey,
    _privateKey: keyPair.privateKey,
  }
}

async function deriveWebCryptoEcdhShared(namedCurve, privateKeyHex, peerPublicKeyHex) {
  const priv = await crypto.subtle.importKey(
    'pkcs8',
    hexToBytes(privateKeyHex),
    { name: 'ECDH', namedCurve },
    false,
    ['deriveBits']
  )
  const pub = await crypto.subtle.importKey(
    'spki',
    hexToBytes(peerPublicKeyHex),
    { name: 'ECDH', namedCurve },
    false,
    []
  )
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, ECDH_BITS[namedCurve])
  return bytesToHex(new Uint8Array(bits))
}

export async function generateP256Pair() {
  return generateWebCryptoEcdhPair('P-256')
}

export async function deriveP256Shared(privateKeyHex, peerPublicKeyHex) {
  return deriveWebCryptoEcdhShared('P-256', privateKeyHex, peerPublicKeyHex)
}

export async function generateP384Pair() {
  return generateWebCryptoEcdhPair('P-384')
}

export async function deriveP384Shared(privateKeyHex, peerPublicKeyHex) {
  return deriveWebCryptoEcdhShared('P-384', privateKeyHex, peerPublicKeyHex)
}

export async function generateP521Pair() {
  return generateWebCryptoEcdhPair('P-521')
}

export async function deriveP521Shared(privateKeyHex, peerPublicKeyHex) {
  return deriveWebCryptoEcdhShared('P-521', privateKeyHex, peerPublicKeyHex)
}

// ─── secp256k1 ECDH（@noble/curves，DER 编码）─────────────────────────────────

const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1'
const OID_SECP256K1 = '1.3.132.0.10'
const ecAlgId = (curveOid) => derAlgId(OID_EC_PUBLIC_KEY, derOid(curveOid))

export function generateSecp256k1Pair() {
  const scalar = secp256k1.utils.randomSecretKey()
  const point = secp256k1.getPublicKey(scalar, false) // 04 || X || Y
  // RFC 5915 ECPrivateKey（不含可选参数与公钥字段）
  const ecPrivateKey = derSeq([derInteger(1), derOctetString(scalar)])
  return {
    publicKeyHex: bytesToHex(derSpki(ecAlgId(OID_SECP256K1), point)),
    privateKeyHex: bytesToHex(derPrivateKeyInfo(ecAlgId(OID_SECP256K1), ecPrivateKey)),
  }
}

/** 从 PKCS#8 DER（或 32 字节原始标量）中取出 EC 私钥标量 */
function parseEcScalar(hex, length) {
  const bytes = hexToBytes(hex)
  if (bytes.length === length) return bytes
  const root = parseDerNode(bytes)
  if (root.tag !== 0x30 || root.children.length < 3) throw new Error('无效的 PKCS#8 私钥')
  const ecPrivateKey = parseDerNode(root.children[2].value)
  const scalar = ecPrivateKey.children[1]?.value
  if (!scalar || scalar.length !== length) throw new Error('无效的 EC 私钥标量')
  return scalar
}

/** 从 SPKI DER（或 SEC1 原始点）中取出 EC 公钥点 */
function parseEcPoint(hex) {
  const bytes = hexToBytes(hex)
  if (bytes[0] !== 0x30) return bytes
  const root = parseDerNode(bytes)
  if (root.tag !== 0x30 || root.children.length < 2) throw new Error('无效的 SPKI 公钥')
  return decodeBitStringBytes(root.children[1])
}

export function deriveSecp256k1Shared(privateKeyHex, peerPublicKeyHex) {
  const scalar = parseEcScalar(privateKeyHex, 32)
  const point = parseEcPoint(peerPublicKeyHex)
  const shared = secp256k1.getSharedSecret(scalar, point, false) // 04 || X || Y
  return bytesToHex(shared.subarray(1, 33)) // 与 ECDH（Web Crypto）一致：取 x 坐标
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

// ─── 有限域 DH（RFC 7919 ffdhe，BigInt 实现）────────────────────────────────
// 注意：JS BigInt 运算不是恒定时间，本实现用于教学/互通测试，不建议用于生产私钥运算。

const OID_DH_PUBLIC_NUMBER = '1.2.840.113549.1.3.1' // PKCS#3 dhKeyAgreement

const bigFromBytes = (bytes) => {
  let n = 0n
  for (const b of bytes) n = (n << 8n) | BigInt(b)
  return n
}

const bigToBytes = (n, length) => {
  const out = new Uint8Array(length)
  let v = n
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  if (v !== 0n) throw new Error('数值超出编码长度')
  return out
}

const modPow = (base, exp, mod) => {
  let result = 1n
  let b = base % mod
  let e = exp
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod
    b = (b * b) % mod
    e >>= 1n
  }
  return result
}

function ffdheGroup(name) {
  const g = FFDHE_GROUPS[name]
  if (!g) throw new Error(`未知的 DH 群: ${name}`)
  const P = BigInt('0x' + g.p)
  return {
    name,
    P,
    G: g.g,
    Q: (P - 1n) / 2n,
    byteLen: g.bits / 8,
    privateBits: g.privateBits,
    algId: derAlgId(
      OID_DH_PUBLIC_NUMBER,
      derSeq([derInteger(bigToBytes(P, g.bits / 8)), derInteger(bigToBytes(g.g, 1))])
    ),
  }
}

export const isFfdheAlgo = (algo) => Object.prototype.hasOwnProperty.call(FFDHE_GROUPS, algo)

/** 生成 FFDHE 密钥对（SPKI / PKCS#8 DER，hex） */
export function generateFfdhePair(name) {
  const grp = ffdheGroup(name)
  const xBytes = new Uint8Array(grp.privateBits / 8)
  let x = 0n
  do {
    crypto.getRandomValues(xBytes)
    x = bigFromBytes(xBytes)
  } while (x < 2n)
  const y = modPow(grp.G, x, grp.P)
  return {
    publicKeyHex: bytesToHex(derSpki(grp.algId, derInteger(bigToBytes(y, grp.byteLen)))),
    privateKeyHex: bytesToHex(derPrivateKeyInfo(grp.algId, derInteger(xBytes))),
  }
}

function parseDhPrivateExponent(hex) {
  const root = parseDerNode(hexToBytes(hex))
  if (root.tag !== 0x30 || root.children.length < 3) throw new Error('无效的 DH PKCS#8 私钥')
  return bigFromBytes(parseDerNode(root.children[2].value).value)
}

function parseDhPublic(hex) {
  const root = parseDerNode(hexToBytes(hex))
  if (root.tag !== 0x30 || root.children.length < 2) throw new Error('无效的 DH SPKI 公钥')
  // SPKI = SEQ { AlgorithmIdentifier SEQ { OID, DHParameter SEQ { p, g, ... } }, BIT STRING }
  const paramsSeq = root.children[0].children[1]
  let p = null
  if (paramsSeq?.tag === 0x30 && paramsSeq.children?.length) p = bigFromBytes(paramsSeq.children[0].value)
  const y = bigFromBytes(parseDerNode(decodeBitStringBytes(root.children[1])).value)
  return { y, p }
}

/** RFC 7919 / SP 800-56A 公钥校验：2 ≤ y ≤ p-2 且 y^q ≡ 1 (mod p)（子群成员） */
function validateDhPublic(y, grp) {
  if (y < 2n || y > grp.P - 2n) throw new Error('对端 DH 公钥超出合法范围 [2, p-2]')
  if (modPow(y, grp.Q, grp.P) !== 1n) throw new Error('对端 DH 公钥不在 q 阶子群中')
}

/** 计算 FFDHE 共享密钥（按模数字节长度左补零的大端 hex） */
export function deriveFfdheShared(name, privateKeyHex, peerPublicKeyHex) {
  const grp = ffdheGroup(name)
  const x = parseDhPrivateExponent(privateKeyHex)
  if (x < 2n || x > grp.P - 2n) throw new Error('DH 私钥指数非法')
  const { y, p } = parseDhPublic(peerPublicKeyHex)
  if (p !== null && p !== grp.P) throw new Error('对端公钥的 DH 群参数与所选群不一致')
  validateDhPublic(y, grp)
  const s = modPow(y, x, grp.P)
  return bytesToHex(bigToBytes(s, grp.byteLen))
}

// ─── 统一调度 ────────────────────────────────────────────────────────────────

export const KEX_ALGORITHMS = {
  ecdh: ['P-256', 'P-384', 'P-521', 'secp256k1', 'X25519', 'SM2'],
  dh: ['ffdhe2048', 'ffdhe3072', 'ffdhe4096'],
}

export async function generateKeyPair(algo) {
  switch (algo) {
    case 'P-256':
      return generateP256Pair()
    case 'P-384':
      return generateP384Pair()
    case 'P-521':
      return generateP521Pair()
    case 'secp256k1':
      return generateSecp256k1Pair()
    case 'X25519':
      return generateX25519Pair()
    case 'SM2':
      return generateSm2Pair()
    default:
      if (isFfdheAlgo(algo)) return generateFfdhePair(algo)
      throw new Error(`未知的密钥协商算法: ${algo}`)
  }
}

export async function deriveSharedSecret(algo, privateKeyHex, peerPublicKeyHex) {
  switch (algo) {
    case 'P-256':
      return deriveP256Shared(privateKeyHex, peerPublicKeyHex)
    case 'P-384':
      return deriveP384Shared(privateKeyHex, peerPublicKeyHex)
    case 'P-521':
      return deriveP521Shared(privateKeyHex, peerPublicKeyHex)
    case 'secp256k1':
      return deriveSecp256k1Shared(privateKeyHex, peerPublicKeyHex)
    case 'X25519':
      return deriveX25519Shared(privateKeyHex, peerPublicKeyHex)
    case 'SM2':
      return deriveSm2Shared(privateKeyHex, peerPublicKeyHex)
    default:
      if (isFfdheAlgo(algo)) return deriveFfdheShared(algo, privateKeyHex, peerPublicKeyHex)
      throw new Error(`未知的密钥协商算法: ${algo}`)
  }
}

export default {
  generateP256Pair,
  deriveP256Shared,
  generateP384Pair,
  deriveP384Shared,
  generateP521Pair,
  deriveP521Shared,
  generateSecp256k1Pair,
  deriveSecp256k1Shared,
  generateX25519Pair,
  deriveX25519Shared,
  generateSm2Pair,
  deriveSm2Shared,
  generateFfdhePair,
  deriveFfdheShared,
  generateKeyPair,
  deriveSharedSecret,
}
