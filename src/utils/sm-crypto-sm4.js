import smCrypto from 'sm-crypto'
const { sm4 } = smCrypto

const SM4 = {
  generateRandomHexString(length) {
    const bytes = crypto.getRandomValues(new Uint8Array(Math.ceil(length / 2)))
    return Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .slice(0, length)
  },

  /**
   * 规范化 SM4 密钥：须为十六进制；不足 32 位右侧补 '0'，超出则截断
   */
  standardizeKey(hexString) {
    let hex = String(hexString || '').trim().toLowerCase()
    if (!/^[0-9a-f]*$/.test(hex)) {
      throw new Error('SM4 密钥必须为十六进制字符串')
    }
    while (hex.length < 32) {
      hex += '0'
    }
    if (hex.length > 32) {
      hex = hex.slice(0, 32)
    }
    return hex
  },

  encrypt(data, key, options = {}) {
    const { padding, mode } = options
    const modeObj = this.getMode(mode)
    const paddingObj = this.getPadding(padding)
    const iv = modeObj !== 'ecb' ? this.generateRandomHexString(32) : null
    const cfg = { mode: modeObj, padding: paddingObj, iv }
    const encrypted = sm4.encrypt(data, this.standardizeKey(key), cfg)
    return iv ? `${iv}${encrypted}` : encrypted
  },

  decrypt(encryptedData, key, options = {}) {
    const { padding, mode } = options
    const modeObj = this.getMode(mode)
    const paddingObj = this.getPadding(padding)
    let iv = null
    let actualCiphertext = encryptedData
    if (modeObj !== 'ecb') {
      if (!encryptedData || encryptedData.length < 33) {
        throw new Error('密文格式无效：缺少 IV')
      }
      iv = encryptedData.slice(0, 32)
      actualCiphertext = encryptedData.slice(32)
    }
    return sm4.decrypt(actualCiphertext, this.standardizeKey(key), {
      mode: modeObj,
      padding: paddingObj,
      iv,
    })
  },

  getMode(mode) {
    switch (String(mode).toUpperCase()) {
      case 'ECB':
        return 'ecb'
      case 'CBC':
        return 'cbc'
      default:
        throw new Error('Unsupported encryption mode')
    }
  },

  getPadding(padding) {
    switch (String(padding || 'PKCS7').toUpperCase()) {
      case 'PKCS7':
        return 'pkcs#7'
      default:
        return 'pkcs#7'
    }
  },
}

export default SM4
