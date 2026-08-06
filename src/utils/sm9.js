/**
 * SM9 标识密码演示封装
 * 使用 esbuild 预打包的 ESM，避免 Vite 开发态直接加载 CJS 失败
 * 演示级：非商密检测认证
 */
import sm9Api from '../vendor/sm9-bundle.js'

const DEFAULT_MASTER =
  '0130e78459d78545cb54c587e02cf480ce0b66340f319f348a1d5b1f2dc5f401'

export function createMasterKeyPair(masterSecretHex = DEFAULT_MASTER) {
  return sm9Api.sm9CreateMasterKeyPair(masterSecretHex)
}

export function randomMasterSecretHex() {
  const b = crypto.getRandomValues(new Uint8Array(32))
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')
}

export function deriveSignKey(userId, masterSecretHex) {
  return sm9Api.sm9DeriveSignPrivateKey(userId, masterSecretHex)
}

export function deriveEncryptKey(userId, masterSecretHex) {
  return sm9Api.sm9DeriveEncryptPrivateKey(userId, masterSecretHex)
}

export function sign(message, userId, signPrivateKeyHex) {
  return sm9Api.sm9Sign(message, userId, signPrivateKeyHex)
}

export function verify(message, userId, signature, masterPublicHex) {
  return sm9Api.sm9Verify(message, userId, signature, masterPublicHex)
}

export function encrypt(plaintext, userId, masterEncryptPublicHex) {
  return sm9Api.sm9Encrypt(plaintext, {
    userId,
    masterEncryptPublicHex,
    output: 'hex',
  })
}

export function decrypt(ciphertextHex, userId, encryptPrivateKeyHex) {
  return sm9Api.sm9Decrypt(ciphertextHex, {
    userId,
    encryptPrivateKeyHex,
    input: 'hex',
    output: 'utf8',
  })
}

export default {
  createMasterKeyPair,
  randomMasterSecretHex,
  deriveSignKey,
  deriveEncryptKey,
  sign,
  verify,
  encrypt,
  decrypt,
}
