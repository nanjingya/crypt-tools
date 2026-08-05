<template>
  <div class="tool-container">

    <el-tabs v-model="activeTab" type="border-card" class="jwt-tabs">
      <!-- Tab 1: 解析 -->
      <el-tab-pane :label="$t('jwt.tabs.parse')" name="parse">
        <el-card class="tab-card">
          <template #header>
            <div class="card-header"><span>{{ $t('jwt.parse.inputHeader') }}</span></div>
          </template>
          <el-input
            v-model="parseInput"
            type="textarea"
            :rows="5"
            :placeholder="$t('jwt.parse.tokenPlaceholder')"
            class="mono-textarea"
          />
          <div class="buttons-wrapper" style="margin-top: 16px;">
            <el-button type="primary" class="action-btn" @click="parseJWT">{{ $t('jwt.parse.parseBtn') }}</el-button>
          </div>
        </el-card>

        <div v-if="parseResult" class="result-section">
          <!-- Header & Payload summary -->
          <el-card class="result-card">
            <template #header>
              <div class="card-header"><span>{{ $t('jwt.parse.resultHeader') }}</span></div>
            </template>

            <el-descriptions :column="2" border class="parse-descriptions">
              <el-descriptions-item :label="$t('jwt.parse.algorithm')">
                <el-tag type="info">{{ parseResult.header.alg || '-' }}</el-tag>
              </el-descriptions-item>
              <el-descriptions-item :label="$t('jwt.parse.type')">
                <el-tag type="info">{{ parseResult.header.typ || '-' }}</el-tag>
              </el-descriptions-item>

              <el-descriptions-item :label="$t('jwt.parse.headerJson')" :span="2">
                <div class="json-block-wrapper">
                  <el-input
                    type="textarea"
                    :rows="4"
                    readonly
                    :model-value="parseResult.headerJson"
                    class="mono-textarea json-textarea"
                    resize="none"
                  />
                  <el-button size="small" type="success" @click="copyText(parseResult.headerJson)">{{ $t('common.button.copy') }}</el-button>
                </div>
              </el-descriptions-item>

              <el-descriptions-item :label="$t('jwt.parse.payloadJson')" :span="2">
                <div class="json-block-wrapper">
                  <el-input
                    type="textarea"
                    :rows="6"
                    readonly
                    :model-value="parseResult.payloadJson"
                    class="mono-textarea json-textarea"
                    resize="none"
                  />
                  <el-button size="small" type="success" @click="copyText(parseResult.payloadJson)">{{ $t('common.button.copy') }}</el-button>
                </div>
              </el-descriptions-item>

              <el-descriptions-item :label="$t('jwt.parse.signature')" :span="2">
                <span class="mono-text break-all">{{ parseResult.signature }}</span>
              </el-descriptions-item>
            </el-descriptions>
          </el-card>

          <!-- Standard claims -->
          <el-card class="result-card" v-if="parseResult.hasStandardClaims">
            <template #header>
              <div class="card-header"><span>{{ $t('jwt.parse.claimsHeader') }}</span></div>
            </template>
            <el-descriptions :column="2" border>
              <el-descriptions-item v-if="parseResult.payload.iss !== undefined" :label="$t('jwt.parse.issuer')">
                {{ parseResult.payload.iss }}
              </el-descriptions-item>
              <el-descriptions-item v-if="parseResult.payload.sub !== undefined" :label="$t('jwt.parse.subject')">
                {{ parseResult.payload.sub }}
              </el-descriptions-item>
              <el-descriptions-item v-if="parseResult.payload.aud !== undefined" :label="$t('jwt.parse.audience')">
                {{ Array.isArray(parseResult.payload.aud) ? parseResult.payload.aud.join(', ') : parseResult.payload.aud }}
              </el-descriptions-item>
              <el-descriptions-item v-if="parseResult.payload.jti !== undefined" :label="$t('jwt.parse.jti')">
                {{ parseResult.payload.jti }}
              </el-descriptions-item>
              <el-descriptions-item v-if="parseResult.payload.exp !== undefined" :label="$t('jwt.parse.expiration')" :span="2">
                <div class="claim-with-tag">
                  <span>{{ formatTimestamp(parseResult.payload.exp) }}</span>
                  <el-tag :type="isExpired(parseResult.payload.exp) ? 'danger' : 'success'" style="margin-left: 10px;">
                    {{ isExpired(parseResult.payload.exp) ? $t('jwt.parse.expired') : $t('jwt.parse.notExpired') }}
                  </el-tag>
                </div>
              </el-descriptions-item>
              <el-descriptions-item v-if="parseResult.payload.iat !== undefined" :label="$t('jwt.parse.issuedAt')">
                {{ formatTimestamp(parseResult.payload.iat) }}
              </el-descriptions-item>
              <el-descriptions-item v-if="parseResult.payload.nbf !== undefined" :label="$t('jwt.parse.notBefore')">
                {{ formatTimestamp(parseResult.payload.nbf) }}
              </el-descriptions-item>
            </el-descriptions>
          </el-card>

          <!-- Non-standard claims -->
          <el-card class="result-card" v-if="parseResult.customClaims.length > 0">
            <template #header>
              <div class="card-header"><span>{{ $t('jwt.parse.customClaims') }}</span></div>
            </template>
            <el-table :data="parseResult.customClaims" border stripe style="width: 100%">
              <el-table-column prop="key" :label="$t('jwt.parse.field')" width="200" />
              <el-table-column prop="value" :label="$t('jwt.parse.value')">
                <template #default="{ row }">
                  <span class="mono-text">{{ formatClaimValue(row.value) }}</span>
                </template>
              </el-table-column>
            </el-table>
          </el-card>
        </div>
      </el-tab-pane>

      <!-- Tab 2: 生成 -->
      <el-tab-pane :label="$t('jwt.tabs.generate')" name="generate">
        <el-card class="tab-card">
          <template #header>
            <div class="card-header"><span>{{ $t('jwt.generate.header') }}</span></div>
          </template>
          <el-form :model="generateForm" label-width="120px" class="generate-form">
            <el-form-item :label="$t('jwt.generate.algorithm')">
              <el-select v-model="generateForm.algorithm" style="width: 220px;">
                <el-option label="HS256" value="HS256" />
                <el-option label="HS384" value="HS384" />
                <el-option label="HS512" value="HS512" />
                <el-option label="RS256" value="RS256" />
                <el-option label="ES256" value="ES256" />
                <el-option label="EdDSA (Ed25519)" value="EdDSA" />
              </el-select>
            </el-form-item>

            <el-form-item :label="$t('jwt.generate.secret')">
              <el-input
                v-model="generateForm.secret"
                type="textarea"
                :rows="4"
                :placeholder="$t('jwt.generate.secretPlaceholder')"
                class="mono-textarea"
              />
            </el-form-item>

            <el-form-item :label="$t('jwt.generate.payload')">
              <el-input
                v-model="generateForm.payload"
                type="textarea"
                :rows="8"
                :placeholder="$t('jwt.generate.payloadPlaceholder')"
                class="mono-textarea"
              />
            </el-form-item>

            <el-form-item>
              <el-button type="primary" class="action-btn" @click="generateJWT">{{ $t('jwt.generate.generateBtn') }}</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <el-card class="result-card" v-if="generateResult">
          <template #header>
            <div class="card-header"><span>{{ $t('jwt.generate.resultHeader') }}</span></div>
          </template>
          <div class="json-block-wrapper">
            <el-input
              type="textarea"
              :rows="4"
              readonly
              :model-value="generateResult"
              class="mono-textarea json-textarea"
              resize="none"
            />
            <el-button size="small" type="success" @click="copyText(generateResult)">{{ $t('common.button.copy') }}</el-button>
          </div>
        </el-card>
      </el-tab-pane>

      <!-- Tab 3: 验证 -->
      <el-tab-pane :label="$t('jwt.tabs.verify')" name="verify">
        <el-card class="tab-card">
          <template #header>
            <div class="card-header"><span>{{ $t('jwt.verify.header') }}</span></div>
          </template>
          <el-form :model="verifyForm" label-width="120px" class="generate-form">
            <el-form-item :label="$t('jwt.verify.tokenLabel')">
              <el-input
                v-model="verifyForm.token"
                type="textarea"
                :rows="5"
                :placeholder="$t('jwt.parse.tokenPlaceholder')"
                class="mono-textarea"
              />
            </el-form-item>

            <el-form-item :label="$t('jwt.generate.secret')">
              <el-input
                v-model="verifyForm.secret"
                type="textarea"
                :rows="4"
                :placeholder="$t('jwt.generate.secretPlaceholder')"
                class="mono-textarea"
              />
            </el-form-item>

            <el-form-item>
              <el-button type="primary" class="action-btn" @click="verifyJWT">{{ $t('jwt.verify.verifyBtn') }}</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <div v-if="verifyResult !== null" class="result-section">
          <el-alert
            :title="verifyResult.valid ? $t('jwt.verify.successAlert') : ('验证失败：' + verifyResult.error)"
            :type="verifyResult.valid ? 'success' : 'error'"
            :closable="false"
            show-icon
            class="verify-alert"
          />

          <el-card class="result-card" v-if="verifyResult.valid && verifyResult.payload">
            <template #header>
              <div class="card-header"><span>{{ $t('jwt.verify.decodedPayload') }}</span></div>
            </template>
            <div class="json-block-wrapper">
              <el-input
                type="textarea"
                :rows="8"
                readonly
                :model-value="JSON.stringify(verifyResult.payload, null, 2)"
                class="mono-textarea json-textarea"
                resize="none"
              />
              <el-button size="small" type="success" @click="copyText(JSON.stringify(verifyResult.payload, null, 2))">{{ $t('common.button.copy') }}</el-button>
            </div>
          </el-card>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { useI18n } from 'vue-i18n'
import CryptoJS from 'crypto-js'
import nacl from 'tweetnacl'

const { t } = useI18n()

// ── Base64url helpers ────────────────────────────────────────────────────────

const base64urlEncode = (str) => {
  return btoa(unescape(encodeURIComponent(str)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

const base64urlDecode = (str) => {
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/')
  const padded = base64 + '='.repeat((4 - base64.length % 4) % 4)
  return decodeURIComponent(escape(atob(padded)))
}

const bytesToBase64url = (bytes) => {
  let binary = ''
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

const base64urlToBytes = (str) => {
  const base64 = str.replace(/-/g, '+').replace(/_/g, '/')
  const padded = base64 + '='.repeat((4 - base64.length % 4) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

const pemToBuf = (pem) => {
  const b64 = String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
  const bin = atob(b64)
  const buf = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i)
  return buf.buffer
}

const parseRawKeyBytes = (input) => {
  const s = String(input).trim()
  if (s.includes('BEGIN')) return new Uint8Array(pemToBuf(s))
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) {
    const out = new Uint8Array(s.length / 2)
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16)
    return out
  }
  // base64 / base64url
  try {
    return base64urlToBytes(s.replace(/\+/g, '-').replace(/\//g, '_'))
  } catch {
    throw new Error('无法解析密钥格式（支持 PEM / Hex / Base64url）')
  }
}

// ── HMAC signing ─────────────────────────────────────────────────────────────

const hmacSign = (algorithm, data, secret) => {
  let hash
  if (algorithm === 'HS256') {
    hash = CryptoJS.HmacSHA256(data, secret)
  } else if (algorithm === 'HS384') {
    hash = CryptoJS.HmacSHA384(data, secret)
  } else if (algorithm === 'HS512') {
    hash = CryptoJS.HmacSHA512(data, secret)
  } else {
    throw new Error('Unsupported HMAC algorithm: ' + algorithm)
  }
  return CryptoJS.enc.Base64.stringify(hash)
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

const hmacVerify = (algorithm, data, secret, signature) => {
  const expected = hmacSign(algorithm, data, secret)
  return expected === signature
}

// ── RS256 signing/verification (node-forge, loaded lazily) ───────────────────

const rs256Sign = async (data, pemPrivateKey) => {
  const forge = (await import('node-forge')).default
  const privateKey = forge.pki.privateKeyFromPem(pemPrivateKey)
  const md = forge.md.sha256.create()
  md.update(data, 'utf8')
  const sig = privateKey.sign(md)
  return forge.util.encode64(sig)
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

const rs256Verify = async (data, pemPublicKeyOrCert, signature) => {
  const forge = (await import('node-forge')).default
  const padded = signature.replace(/-/g, '+').replace(/_/g, '/') +
    '='.repeat((4 - signature.length % 4) % 4)
  const sigBytes = forge.util.decode64(padded)
  const md = forge.md.sha256.create()
  md.update(data, 'utf8')
  const digest = md.digest().bytes()

  let publicKey
  if (pemPublicKeyOrCert.includes('CERTIFICATE')) {
    const cert = forge.pki.certificateFromPem(pemPublicKeyOrCert)
    publicKey = cert.publicKey
  } else {
    publicKey = forge.pki.publicKeyFromPem(pemPublicKeyOrCert)
  }
  return publicKey.verify(digest, sigBytes)
}

// ── ES256 (ECDSA P-256, Web Crypto) ──────────────────────────────────────────

const es256Sign = async (data, pemPrivateKey) => {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToBuf(pemPrivateKey),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  )
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    new TextEncoder().encode(data)
  )
  return bytesToBase64url(sig)
}

const es256Verify = async (data, pemPublicKey, signature) => {
  const key = await crypto.subtle.importKey(
    'spki',
    pemToBuf(pemPublicKey),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  )
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    base64urlToBytes(signature),
    new TextEncoder().encode(data)
  )
}

// ── EdDSA Ed25519 (tweetnacl) ────────────────────────────────────────────────

const ed25519Sign = (data, secretInput) => {
  const raw = parseRawKeyBytes(secretInput)
  let secretKey
  if (raw.length === 64) secretKey = raw
  else if (raw.length === 32) secretKey = nacl.sign.keyPair.fromSeed(raw).secretKey
  else throw new Error('Ed25519 私钥须为 32 字节种子或 64 字节密钥')
  const msg = new TextEncoder().encode(data)
  return bytesToBase64url(nacl.sign.detached(msg, secretKey))
}

const ed25519Verify = (data, publicInput, signature) => {
  const raw = parseRawKeyBytes(publicInput)
  if (raw.length !== 32) throw new Error('Ed25519 公钥须为 32 字节')
  const msg = new TextEncoder().encode(data)
  return nacl.sign.detached.verify(msg, base64urlToBytes(signature), raw)
}

// ── Utility helpers ──────────────────────────────────────────────────────────

const STANDARD_CLAIMS = new Set(['iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti'])

const formatTimestamp = (ts) => {
  if (!ts) return '-'
  const d = new Date(ts * 1000)
  return d.toLocaleString('zh-CN', { hour12: false }) + ` (Unix: ${ts})`
}

const isExpired = (exp) => {
  return Date.now() / 1000 > exp
}

const formatClaimValue = (val) => {
  if (typeof val === 'object' && val !== null) {
    return JSON.stringify(val)
  }
  return String(val)
}

const copyText = async (text) => {
  if (!text) return
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(text)
    } else {
      const el = document.createElement('textarea')
      el.value = text
      document.body.appendChild(el)
      el.select()
      document.execCommand('copy')
      document.body.removeChild(el)
    }
    ElMessage.success(t('common.message.copySuccess'))
  } catch (err) {
    ElMessage.error(t('common.message.copyFailed') + err.message)
  }
}

// ── Tab state ────────────────────────────────────────────────────────────────

const activeTab = ref('parse')

// ── Tab 1: Parse ─────────────────────────────────────────────────────────────

const parseInput = ref('')
const parseResult = ref(null)

const parseJWT = () => {
  parseResult.value = null
  try {
    const token = parseInput.value.trim()
    if (!token) {
      ElMessage.error(t('jwt.error.tokenRequired'))
      return
    }
    const parts = token.split('.')
    if (parts.length !== 3) {
      ElMessage.error(t('jwt.error.invalidFormat'))
      return
    }

    const [headerB64, payloadB64, signature] = parts

    let header, payload
    try {
      header = JSON.parse(base64urlDecode(headerB64))
    } catch {
      ElMessage.error(t('jwt.error.headerParseFailed'))
      return
    }
    try {
      payload = JSON.parse(base64urlDecode(payloadB64))
    } catch {
      ElMessage.error(t('jwt.error.payloadParseFailed'))
      return
    }

    const customClaims = Object.keys(payload)
      .filter(k => !STANDARD_CLAIMS.has(k))
      .map(k => ({ key: k, value: payload[k] }))

    const hasStandardClaims = Object.keys(payload).some(k => STANDARD_CLAIMS.has(k))

    parseResult.value = {
      header,
      payload,
      signature,
      headerJson: JSON.stringify(header, null, 2),
      payloadJson: JSON.stringify(payload, null, 2),
      customClaims,
      hasStandardClaims,
    }
  } catch (err) {
    ElMessage.error(t('jwt.error.parseFailed') + err.message)
  }
}

// ── Tab 2: Generate ──────────────────────────────────────────────────────────

const generateForm = reactive({
  algorithm: 'HS256',
  secret: '',
  payload: JSON.stringify({
    sub: '1234567890',
    name: 'John Doe',
    iat: 1516239022,
    exp: 1893456000,
  }, null, 2),
})

const generateResult = ref('')

const generateJWT = async () => {
  generateResult.value = ''
  try {
    if (!generateForm.secret.trim()) {
      ElMessage.error(t('jwt.error.secretRequired'))
      return
    }

    let payloadObj
    try {
      payloadObj = JSON.parse(generateForm.payload)
    } catch {
      ElMessage.error(t('jwt.error.payloadInvalidJson'))
      return
    }

    const header = { alg: generateForm.algorithm, typ: 'JWT' }
    const headerEncoded = base64urlEncode(JSON.stringify(header))
    const payloadEncoded = base64urlEncode(JSON.stringify(payloadObj))
    const signingInput = `${headerEncoded}.${payloadEncoded}`

    let signature
    const secret = generateForm.secret.trim()

    if (generateForm.algorithm.startsWith('HS')) {
      signature = hmacSign(generateForm.algorithm, signingInput, secret)
    } else if (generateForm.algorithm === 'RS256') {
      signature = await rs256Sign(signingInput, secret)
    } else if (generateForm.algorithm === 'ES256') {
      signature = await es256Sign(signingInput, secret)
    } else if (generateForm.algorithm === 'EdDSA') {
      signature = ed25519Sign(signingInput, secret)
    } else {
      ElMessage.error(t('jwt.error.unsupportedAlgorithm') + generateForm.algorithm)
      return
    }

    generateResult.value = `${signingInput}.${signature}`
    ElMessage.success(t('jwt.message.generateSuccess'))
  } catch (err) {
    ElMessage.error(t('jwt.error.generateFailed') + err.message)
  }
}

// ── Tab 3: Verify ────────────────────────────────────────────────────────────

const verifyForm = reactive({
  token: '',
  secret: '',
})

const verifyResult = ref(null)

const verifyJWT = async () => {
  verifyResult.value = null
  try {
    const token = verifyForm.token.trim()
    const secret = verifyForm.secret.trim()

    if (!token) {
      ElMessage.error(t('jwt.error.tokenRequired'))
      return
    }
    if (!secret) {
      ElMessage.error(t('jwt.error.secretRequired'))
      return
    }

    const parts = token.split('.')
    if (parts.length !== 3) {
      verifyResult.value = { valid: false, error: t('jwt.error.invalidFormat') }
      return
    }

    const [headerB64, payloadB64, signature] = parts
    const signingInput = `${headerB64}.${payloadB64}`

    let header, payload
    try {
      header = JSON.parse(base64urlDecode(headerB64))
    } catch {
      verifyResult.value = { valid: false, error: t('jwt.error.headerParseFailed') }
      return
    }
    try {
      payload = JSON.parse(base64urlDecode(payloadB64))
    } catch {
      verifyResult.value = { valid: false, error: t('jwt.error.payloadParseFailed') }
      return
    }

    const alg = header.alg
    let valid = false

    if (alg && alg.startsWith('HS')) {
      valid = hmacVerify(alg, signingInput, secret, signature)
    } else if (alg === 'RS256') {
      try {
        valid = await rs256Verify(signingInput, secret, signature)
      } catch (e) {
        verifyResult.value = { valid: false, error: t('jwt.error.rs256VerifyFailed') + e.message }
        return
      }
    } else if (alg === 'ES256') {
      try {
        valid = await es256Verify(signingInput, secret, signature)
      } catch (e) {
        verifyResult.value = { valid: false, error: e.message }
        return
      }
    } else if (alg === 'EdDSA') {
      try {
        valid = ed25519Verify(signingInput, secret, signature)
      } catch (e) {
        verifyResult.value = { valid: false, error: e.message }
        return
      }
    } else {
      verifyResult.value = { valid: false, error: t('jwt.error.unsupportedAlgorithm') + alg }
      return
    }

    if (valid) {
      verifyResult.value = { valid: true, payload }
    } else {
      verifyResult.value = { valid: false, error: t('jwt.error.signatureMismatch') }
    }
  } catch (err) {
    ElMessage.error(t('jwt.error.verifyFailed') + err.message)
    verifyResult.value = { valid: false, error: err.message }
  }
}
</script>

<style scoped>
.jwt-tabs {
  border-radius: 8px;
}

.tab-card,
.result-card {
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.08);
  border-radius: 12px;
  background-color: #f7f8fa;
  margin-bottom: 20px;
}

.result-section {
  margin-top: 20px;
}

.action-btn {
  background-color: #007aff;
  color: #fff;
  font-weight: 600;
  font-size: 16px;
  padding: 10px 36px;
  border-radius: 10px;
  border: none;
  transition: background-color 0.3s ease;
}

.action-btn:hover {
  background-color: #005bb5;
}

.generate-form {
  padding: 8px 0;
}

.mono-textarea :deep(.el-textarea__inner),
.mono-text {
  font-family: 'Courier New', Courier, monospace;
  font-size: 13px;
}

.json-textarea :deep(.el-textarea__inner) {
  background-color: #f5f7fa;
}

.json-block-wrapper {
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
}

.break-all {
  word-break: break-all;
  white-space: pre-wrap;
}

.parse-descriptions {
  width: 100%;
}

.claim-with-tag {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.verify-alert {
  margin-bottom: 16px;
}

:deep(.el-descriptions__label) {
  font-weight: 600;
  white-space: nowrap;
}

:deep(.el-tabs__content) {
  padding: 20px;
}

@media (max-width: 768px) {
:deep(.el-descriptions) {
    font-size: 13px;
  }
}
</style>
