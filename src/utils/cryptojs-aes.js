// cryptojs-aes.js — AES (CryptoJS)，非 GCM 模式；CBC 等密文前附带 16 字节 IV（hex）

import CryptoJS from 'crypto-js'

const AES = {
  /**
   * 规范化密钥十六进制：不足则右侧补 '0'（工具页约定，便于试玩）
   * AES-128 → 32，AES-256 → 64
   */
  standardizeKey(keyLenBits, pass) {
    const expected = (Number(keyLenBits) / 8) * 2
    let hex = String(pass || '').trim().toLowerCase()
    if (!/^[0-9a-f]*$/.test(hex)) {
      throw new Error('密钥必须为十六进制字符串')
    }
    while (hex.length < expected) {
      hex += '0'
    }
    if (hex.length > expected) {
      hex = hex.slice(0, expected)
    }
    return hex
  },

  hexToWordArray(hex) {
    const keyBytes = []
    for (let i = 0; i < hex.length; i += 2) {
      keyBytes.push(parseInt(hex.substr(i, 2), 16))
    }
    return this.byteArrayToWordArray(keyBytes)
  },

  randomIvWordArray() {
    const bytes = crypto.getRandomValues(new Uint8Array(16))
    return this.byteArrayToWordArray(bytes)
  },

  /**
   * @returns {string} ECB: Base64 ciphertext；其它模式: ivHex(32) + Base64 ciphertext
   */
  encrypt(keyLen, plainText, pass, options = {}) {
    const hex = this.standardizeKey(keyLen, pass)
    const key = this.hexToWordArray(hex)
    const { padding, mode } = options
    const modeObj = this.getMode(mode)
    const paddingObj = this.getPadding(padding)
    const isEcb = String(mode).toUpperCase() === 'ECB'
    const iv = isEcb ? CryptoJS.lib.WordArray.create([0, 0, 0, 0], 0) : this.randomIvWordArray()

    const encrypted = CryptoJS.AES.encrypt(plainText, key, {
      iv,
      padding: paddingObj,
      mode: modeObj,
    })
    const cipherB64 = encrypted.toString()
    if (isEcb) return cipherB64
    return iv.toString(CryptoJS.enc.Hex) + cipherB64
  },

  decrypt(keyLen, encryptedData, pass, options = {}) {
    const hex = this.standardizeKey(keyLen, pass)
    const key = this.hexToWordArray(hex)
    const { padding, mode } = options
    const modeObj = this.getMode(mode)
    const paddingObj = this.getPadding(padding)
    const isEcb = String(mode).toUpperCase() === 'ECB'

    let iv
    let cipherB64 = encryptedData
    if (isEcb) {
      iv = CryptoJS.lib.WordArray.create([0, 0, 0, 0], 0)
    } else {
      if (!encryptedData || encryptedData.length < 33) {
        throw new Error('密文格式无效：缺少 IV')
      }
      const ivHex = encryptedData.slice(0, 32)
      cipherB64 = encryptedData.slice(32)
      iv = CryptoJS.enc.Hex.parse(ivHex)
    }

    const decrypted = CryptoJS.AES.decrypt(cipherB64, key, {
      iv,
      padding: paddingObj,
      mode: modeObj,
    })
    return decrypted.toString(CryptoJS.enc.Utf8)
  },

  byteArrayToWordArray(byteArray) {
    const words = []
    for (let i = 0; i < byteArray.length; i += 4) {
      words.push(
        (byteArray[i] << 24) |
          ((byteArray[i + 1] || 0) << 16) |
          ((byteArray[i + 2] || 0) << 8) |
          (byteArray[i + 3] || 0)
      )
    }
    return CryptoJS.lib.WordArray.create(words, byteArray.length)
  },

  getMode(mode) {
    switch (String(mode).toUpperCase()) {
      case 'ECB':
        return CryptoJS.mode.ECB
      case 'CBC':
        return CryptoJS.mode.CBC
      case 'CFB':
        return CryptoJS.mode.CFB
      case 'OFB':
        return CryptoJS.mode.OFB
      case 'CTR':
        return CryptoJS.mode.CTR
      default:
        throw new Error('Unsupported encryption mode')
    }
  },

  getPadding(padding) {
    switch (String(padding || 'PKCS7').toUpperCase()) {
      case 'PKCS7':
        return CryptoJS.pad.Pkcs7
      case 'ISO97971':
        return CryptoJS.pad.Iso97971
      case 'ANSIХ923':
      case 'ANSIX923':
        return CryptoJS.pad.AnsiX923
      case 'ISO10126':
        return CryptoJS.pad.Iso10126
      case 'ZEROPADDING':
        return CryptoJS.pad.ZeroPadding
      case 'NOPADDING':
        return CryptoJS.pad.NoPadding
      default:
        return CryptoJS.pad.Pkcs7
    }
  },
}

export default AES
