<template>
  <div class="tool-container">
    <el-card class="settings-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('en_de.method') }}</span>
        </div>
      </template>
      <el-radio-group v-model="selectedMethod" size="large">
        <el-radio value="base64">Base64</el-radio>
        <el-radio value="url">URL</el-radio>
        <el-radio value="hex">Hex</el-radio>
        <el-radio value="utf8">UTF-8</el-radio>
        <el-radio value="unicode">Unicode</el-radio>
        <el-radio value="base32">{{ $t('en_de.base32') }}</el-radio>
        <el-radio value="base58">{{ $t('en_de.base58') }}</el-radio>
        <el-radio value="punycode">{{ $t('en_de.punycode') }}</el-radio>
      </el-radio-group>
    </el-card>

    <el-card class="input-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('en_de.input') }}</span>
        </div>
      </template>
      <el-input
        v-model="inputText"
        type="textarea"
        :rows="6"
        :placeholder="$t('en_de.placeholder.input')"
        class="mono-textarea"
      />
    </el-card>

    <div class="buttons-wrapper">
      <el-button type="primary" class="encode-btn" size="large" @click="encode">
        {{ $t('en_de.encode') }}
      </el-button>
      <el-button type="success" class="decode-btn" size="large" @click="decode">
        {{ $t('en_de.decode') }}
      </el-button>
    </div>

    <el-card class="output-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('en_de.output') }}</span>
        </div>
      </template>
      <CopyTextarea
        v-model="outputText"
        :rows="6"
        :placeholder="$t('en_de.placeholder.output')"
        readonly
      />
    </el-card>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import CopyTextarea from './component/copy_textarea.vue'
import { trackEvent } from '@/utils/use-analytics'

const inputText = ref('')
const outputText = ref('')
const selectedMethod = ref('base64')

// ---- Base32 ----
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const base32Encode = (str) => {
  const bytes = new TextEncoder().encode(str)
  let bits = 0, value = 0, output = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  while (output.length % 8 !== 0) output += '='
  return output
}
const base32Decode = (str) => {
  const clean = str.toUpperCase().replace(/=+$/, '')
  let bits = 0, value = 0
  const bytes = []
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char)
    if (idx === -1) continue
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return new TextDecoder().decode(new Uint8Array(bytes))
}

// ---- Base58 (Bitcoin alphabet) ----
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const base58Encode = (str) => {
  const bytes = Array.from(new TextEncoder().encode(str))
  const digits = [0]
  for (const byte of bytes) {
    let carry = byte
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8
      digits[j] = carry % 58
      carry = Math.floor(carry / 58)
    }
    while (carry > 0) {
      digits.push(carry % 58)
      carry = Math.floor(carry / 58)
    }
  }
  let result = ''
  for (let i = digits.length - 1; i >= 0; i--) result += BASE58_ALPHABET[digits[i]]
  for (const b of bytes) {
    if (b !== 0) break
    result = '1' + result
  }
  return result
}
const base58Decode = (str) => {
  const bytes = [0]
  for (const char of str) {
    const idx = BASE58_ALPHABET.indexOf(char)
    if (idx === -1) throw new Error('Invalid Base58 character: ' + char)
    let carry = idx
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58
      bytes[j] = carry & 0xff
      carry >>= 8
    }
    while (carry > 0) {
      bytes.push(carry & 0xff)
      carry >>= 8
    }
  }
  let leadingZeros = 0
  for (const c of str) {
    if (c === '1') leadingZeros++
    else break
  }
  const result = new Uint8Array([...new Array(leadingZeros).fill(0), ...bytes.reverse()])
  return new TextDecoder().decode(result)
}

// ---- Punycode (IDN domain names) ----
const punycodeEncode = (input) => {
  try {
    const labels = input.split('.').map(label => {
      if (/[^\x00-\x7F]/.test(label)) {
        try {
          return new URL('http://' + label + '.example.com').hostname.split('.')[0]
        } catch {
          return label
        }
      }
      return label
    })
    return labels.join('.')
  } catch (e) {
    return e.message
  }
}
const punycodeDecode = (input) => {
  try {
    try {
      const url = new URL('http://' + input)
      return url.hostname
    } catch {
      return input
    }
  } catch (e) {
    return e.message
  }
}

const encode = () => {
  switch (selectedMethod.value) {
    case 'base64': {
      const utf8Bytes = new TextEncoder().encode(inputText.value)
      const binaryString = Array.from(utf8Bytes).map(byte => String.fromCharCode(byte)).join('')
      outputText.value = btoa(binaryString)
      break
    }
    case 'url':
      outputText.value = encodeURIComponent(inputText.value)
      break
    case 'hex':
      outputText.value = '0x' + inputText.value.split('').map(char => char.charCodeAt(0).toString(16)).join('')
      break
    case 'utf8': {
      const encoder = new TextEncoder()
      const encoded = encoder.encode(inputText.value)
      outputText.value = '0x' + Array.from(encoded).map(byte => byte.toString(16).padStart(2, '0')).join('')
      break
    }
    case 'unicode':
      outputText.value = inputText.value.split('').map(char => '\\u' + ('0000' + char.charCodeAt(0).toString(16)).slice(-4)).join('')
      break
    case 'base32':
      outputText.value = base32Encode(inputText.value)
      break
    case 'base58':
      outputText.value = base58Encode(inputText.value)
      break
    case 'punycode':
      outputText.value = punycodeEncode(inputText.value)
      break
    default:
      outputText.value = 'Please select the coding method'
  }
  trackEvent('Buttons', 'ToggleClick', selectedMethod.value + ' encode')
}

const decode = () => {
  switch (selectedMethod.value) {
    case 'base64': {
      const binaryString = atob(inputText.value)
      const b64_bytes = new Uint8Array(binaryString.split('').map(char => char.charCodeAt(0)))
      outputText.value = new TextDecoder('utf-8').decode(b64_bytes)
      break
    }
    case 'url':
      outputText.value = decodeURIComponent(inputText.value)
      break
    case 'hex':
      outputText.value = inputText.value.match(/.{1,2}/g).map(byte => String.fromCharCode(parseInt(byte, 16))).join('')
      break
    case 'utf8': {
      const bytes = new Uint8Array(inputText.value.match(/.{1,2}/g).map(byte => parseInt(byte, 16)))
      outputText.value = new TextDecoder('utf-8').decode(bytes)
      break
    }
    case 'unicode':
      outputText.value = inputText.value.replace(/\\u([\d\w]{4})/gi, (match, grp) => String.fromCharCode(parseInt(grp, 16)))
      break
    case 'base32':
      outputText.value = base32Decode(inputText.value)
      break
    case 'base58':
      outputText.value = base58Decode(inputText.value)
      break
    case 'punycode':
      outputText.value = punycodeDecode(inputText.value)
      break
    default:
      outputText.value = 'Please select the decoding method'
  }
  trackEvent('Buttons', 'ToggleClick', selectedMethod.value + ' decode')
}
</script>
