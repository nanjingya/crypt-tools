<template>
    <div class="container">
        <div class="title">{{ $t('hybrid.title') }}</div>

        <el-tabs v-model="activeTab" type="border-card" class="hybrid-tabs">

            <!-- ========== Tab 1: 加密 ========== -->
            <el-tab-pane :label="$t('hybrid.tabs.encrypt')" name="encrypt">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('hybrid.encConfigHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('hybrid.suiteLabel')">
                            <el-radio-group v-model="encState.suite">
                                <el-radio value="RSA+AES">RSA-2048 + AES-256-CBC</el-radio>
                                <el-radio value="SM2+SM4">SM2 + SM4-CBC</el-radio>
                            </el-radio-group>
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.publicKeyLabel')">
                            <el-input
                                v-model="encState.publicKey"
                                type="textarea"
                                :rows="6"
                                :placeholder="encState.suite === 'RSA+AES'
                                    ? '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----'
                                    : '04xxxxxxxx... (SM2公钥，04+x+y 十六进制格式，或 PEM 格式)'"
                                class="mono-textarea"
                            />
                            <div class="help-text">{{ $t('hybrid.publicKeyHelp') }}</div>
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.plaintextLabel')">
                            <el-input
                                v-model="encState.plaintext"
                                type="textarea"
                                :rows="6"
                                :placeholder="$t('hybrid.plaintextPlaceholder')"
                            />
                        </el-form-item>

                        <el-form-item>
                            <el-button
                                type="primary"
                                size="large"
                                :loading="encState.loading"
                                @click="doEncrypt"
                            >
                                {{ $t('hybrid.encryptBtn') }}
                            </el-button>
                            <el-button @click="clearEncrypt">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <!-- Encrypt result -->
                <el-card v-if="encResult.show" class="result-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('hybrid.encResultHeader') }}</span>
                            <el-tag type="success" style="margin-left: 10px;">{{ encResult.suite }}</el-tag>
                        </div>
                    </template>

                    <el-descriptions :column="1" border>
                        <el-descriptions-item :label="$t('hybrid.suiteLabel')">
                            <span class="mono-text">{{ encResult.suite }}</span>
                        </el-descriptions-item>
                        <el-descriptions-item>
                            <template #label>
                                {{ $t('hybrid.encryptedKeyLabel') }}
                                <el-tag size="small" type="warning" style="margin-left:6px;">{{ $t('hybrid.encryptedWithPubKey') }}</el-tag>
                            </template>
                            <div class="result-row">
                                <span class="mono-text break-all">{{ encResult.encryptedKey }}</span>
                                <el-button size="small" @click="copyText(encResult.encryptedKey, t('hybrid.encryptedKeyLabel'))">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('hybrid.ivLabel')">
                            <div class="result-row">
                                <span class="mono-text">{{ encResult.iv }}</span>
                                <el-button size="small" @click="copyText(encResult.iv, 'IV')">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('hybrid.ciphertextLabel')">
                            <div class="result-row" style="align-items: flex-start;">
                                <el-input
                                    v-model="encResult.ciphertext"
                                    type="textarea"
                                    :rows="4"
                                    readonly
                                    class="mono-textarea"
                                    resize="none"
                                />
                                <el-button size="small" @click="copyText(encResult.ciphertext, t('hybrid.ciphertextLabel'))">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                    </el-descriptions>

                    <div style="margin-top: 16px; display: flex; gap: 10px;">
                        <el-button type="success" @click="exportEnvelope">{{ $t('hybrid.exportBtn') }}</el-button>
                        <el-button @click="copyEnvelope">{{ $t('hybrid.copyEnvelopeBtn') }}</el-button>
                    </div>
                </el-card>

                <!-- Flow diagram -->
                <el-card class="flow-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('hybrid.flowHeader') }}</span></div>
                    </template>
                    <div class="flow-diagram">
                        <div class="flow-row">
                            <div class="flow-box data-box">{{ $t('hybrid.flow.plaintextData') }}</div>
                            <div class="flow-arrow">→</div>
                            <div class="flow-box sym-box">SM4 / AES<br>对称加密</div>
                            <div class="flow-arrow">→</div>
                            <div class="flow-box result-box">{{ $t('hybrid.flow.ciphertext') }}</div>
                        </div>
                        <div class="flow-connector">
                            <div class="flow-label">↑ 使用随机会话密钥</div>
                        </div>
                        <div class="flow-row">
                            <div class="flow-box key-box">随机会话密钥<br>(SM4 / AES Key)</div>
                            <div class="flow-arrow">→</div>
                            <div class="flow-box asym-box">SM2 / RSA<br>公钥加密</div>
                            <div class="flow-arrow">→</div>
                            <div class="flow-box result-box">加密的<br>会话密钥</div>
                        </div>
                    </div>
                    <div class="flow-note">
                        <el-icon style="vertical-align: middle; margin-right: 4px;"><InfoFilled /></el-icon>
                        {{ $t('hybrid.flow.note') }}
                    </div>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab 2: 解密 ========== -->
            <el-tab-pane :label="$t('hybrid.tabs.decrypt')" name="decrypt">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('hybrid.decConfigHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('hybrid.suiteLabel')">
                            <el-radio-group v-model="decState.suite">
                                <el-radio value="RSA+AES">RSA-2048 + AES-256-CBC</el-radio>
                                <el-radio value="SM2+SM4">SM2 + SM4-CBC</el-radio>
                            </el-radio-group>
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.importLabel')">
                            <div class="input-with-btn">
                                <el-upload
                                    :show-file-list="false"
                                    :before-upload="importEnvelopeFile"
                                    accept=".json"
                                >
                                    <el-button>{{ $t('hybrid.selectEnvelopeBtn') }}</el-button>
                                </el-upload>
                                <span v-if="decState.importedFile" class="file-label">
                                    {{ $t('hybrid.importedFile', { filename: decState.importedFile }) }}
                                </span>
                            </div>
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.encryptedKeyInputLabel')">
                            <el-input
                                v-model="decState.encryptedKey"
                                type="textarea"
                                :rows="3"
                                :placeholder="$t('hybrid.encryptedKeyPlaceholder')"
                                class="mono-textarea"
                            />
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.ivInputLabel')">
                            <el-input
                                v-model="decState.iv"
                                :placeholder="$t('hybrid.ivPlaceholder')"
                                class="mono-input"
                            />
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.ciphertextInputLabel')">
                            <el-input
                                v-model="decState.ciphertext"
                                type="textarea"
                                :rows="4"
                                :placeholder="$t('hybrid.ciphertextPlaceholder')"
                                class="mono-textarea"
                            />
                        </el-form-item>

                        <el-form-item :label="$t('hybrid.privateKeyLabel')">
                            <el-input
                                v-model="decState.privateKey"
                                type="textarea"
                                :rows="6"
                                :placeholder="decState.suite === 'RSA+AES'
                                    ? '-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----'
                                    : 'SM2 私钥（十六进制格式，64字符，或 PEM 格式）'"
                                class="mono-textarea"
                            />
                        </el-form-item>

                        <el-form-item>
                            <el-button
                                type="primary"
                                size="large"
                                :loading="decState.loading"
                                @click="doDecrypt"
                            >
                                {{ $t('hybrid.decryptBtn') }}
                            </el-button>
                            <el-button @click="clearDecrypt">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="decResult.show" class="result-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('hybrid.decResultHeader') }}</span></div>
                    </template>
                    <div class="result-row" style="align-items: flex-start;">
                        <el-input
                            v-model="decResult.plaintext"
                            type="textarea"
                            :rows="8"
                            readonly
                            class="mono-textarea"
                            resize="none"
                        />
                        <el-button @click="copyText(decResult.plaintext, t('hybrid.plaintextLabel'))">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-card>
            </el-tab-pane>

        </el-tabs>
    </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { InfoFilled } from '@element-plus/icons-vue'
import CryptoJS from 'crypto-js'
import JSEncrypt from 'jsencrypt'
import { sm2, sm4 } from 'sm-crypto'

const { t } = useI18n()

// ─── Shared helpers ────────────────────────────────────────────────────────────

const copyText = async (text, label = '内容') => {
    if (!text) return
    try {
        await navigator.clipboard.writeText(text)
        ElMessage.success(t('hybrid.message.copySuccess', { label }))
    } catch {
        ElMessage.error(t('hybrid.message.copyFailed'))
    }
}

// Convert WordArray to hex string
const waToHex = (wa) => CryptoJS.enc.Hex.stringify(wa)

// Generate random hex bytes via Web Crypto
const randomHex = (byteLen) =>
    Array.from(crypto.getRandomValues(new Uint8Array(byteLen)))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('')

// Strip PEM headers and decode to usable format for SM2
// sm-crypto expects 04+x+y hex (128 hex chars) for public key
// or raw 64-char hex for private key
const normalizeSm2PublicKey = (key) => {
    key = key.trim()
    // If it looks like a raw hex key starting with 04
    if (/^04[0-9a-fA-F]{128}$/.test(key)) return key
    // If it looks like a raw hex public key without 04 prefix (128 chars)
    if (/^[0-9a-fA-F]{128}$/.test(key)) return '04' + key
    // If it's a shorter hex (some libraries omit 04 and give 64-byte = 128 hex)
    if (/^[0-9a-fA-F]{64}$/.test(key)) {
        // Likely just x-coord; can't reconstruct without y
        throw new Error('SM2 公钥格式错误：需要完整的 04+x+y 格式（130个十六进制字符）')
    }
    // Attempt to strip PEM and base64-decode to get the raw key
    // For SM2 PEM, the SubjectPublicKeyInfo contains the key bytes
    if (key.includes('BEGIN')) {
        const b64 = key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
        const bin = atob(b64)
        const hex = Array.from(bin).map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')
        // Find 04 marker - SM2 uncompressed point
        const idx = hex.lastIndexOf('04')
        if (idx !== -1 && hex.length - idx >= 130) {
            return hex.slice(idx, idx + 130)
        }
        throw new Error('无法从 PEM 中提取 SM2 公钥，请使用 04+x+y 十六进制格式')
    }
    throw new Error('SM2 公钥格式不正确，请提供 04+x+y 十六进制格式（130个十六进制字符）')
}

const normalizeSm2PrivateKey = (key) => {
    key = key.trim()
    // Raw 64-char hex private key
    if (/^[0-9a-fA-F]{64}$/.test(key)) return key
    // PEM format - extract the private key bytes
    if (key.includes('BEGIN')) {
        const b64 = key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
        const bin = atob(b64)
        const hex = Array.from(bin).map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')
        // SM2 private key in PKCS8 is the last 32 bytes typically
        // Look for the octet string containing the key (04 20 <32-byte-key>)
        const match = hex.match(/0420([0-9a-fA-F]{64})/)
        if (match) return match[1]
        // Try last 64 chars if nothing else matches
        if (hex.length >= 64) return hex.slice(-64)
        throw new Error('无法从 PEM 中提取 SM2 私钥，请使用 64 字符十六进制格式')
    }
    throw new Error('SM2 私钥格式不正确，请提供 64 字符十六进制格式')
}

// ─── Tab state ─────────────────────────────────────────────────────────────────

const activeTab = ref('encrypt')

// ─── Encrypt state ─────────────────────────────────────────────────────────────

const encState = reactive({
    suite: 'RSA+AES',
    publicKey: '',
    plaintext: '',
    loading: false,
})

const encResult = reactive({
    show: false,
    suite: '',
    encryptedKey: '',
    iv: '',
    ciphertext: '',
})

const doEncrypt = async () => {
    if (!encState.publicKey.trim()) {
        ElMessage.error(t('hybrid.message.noPublicKey'))
        return
    }
    if (!encState.plaintext.trim()) {
        ElMessage.error(t('hybrid.message.noPlaintext'))
        return
    }
    encState.loading = true
    try {
        if (encState.suite === 'RSA+AES') {
            await encryptRsaAes()
        } else {
            await encryptSm2Sm4()
        }
        ElMessage.success(t('hybrid.message.encryptSuccess'))
    } catch (e) {
        ElMessage.error(t('hybrid.message.encryptFailed') + e.message)
    } finally {
        encState.loading = false
    }
}

const encryptRsaAes = async () => {
    // Generate random AES-256 key and IV
    const aesKey = CryptoJS.lib.WordArray.random(32)   // 256-bit
    const iv = CryptoJS.lib.WordArray.random(16)        // 128-bit

    // Encrypt plaintext with AES-256-CBC
    const encrypted = CryptoJS.AES.encrypt(
        encState.plaintext,
        aesKey,
        { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }
    )
    const ciphertextB64 = encrypted.toString()  // CryptoJS produces base64 by default

    // Encrypt AES key with RSA public key
    const jsEncrypt = new JSEncrypt()
    jsEncrypt.setPublicKey(encState.publicKey.trim())
    const aesKeyHex = waToHex(aesKey)
    const encryptedKey = jsEncrypt.encrypt(aesKeyHex)
    if (!encryptedKey) {
        throw new Error('RSA 公钥加密失败，请检查公钥格式是否正确')
    }

    encResult.show = true
    encResult.suite = 'RSA-2048 + AES-256-CBC'
    encResult.encryptedKey = encryptedKey
    encResult.iv = waToHex(iv)
    encResult.ciphertext = ciphertextB64
}

const encryptSm2Sm4 = async () => {
    // Parse SM2 public key
    const pubKeyHex = normalizeSm2PublicKey(encState.publicKey)

    // Generate random SM4 key (16 bytes = 32 hex chars) and IV
    const sm4KeyHex = randomHex(16)
    const ivHex = randomHex(16)

    // Encrypt data with SM4-CBC
    const ciphertext = sm4.encrypt(encState.plaintext, sm4KeyHex, {
        mode: 'cbc',
        iv: ivHex,
        outputEncoding: 'base64',
    })

    // Encrypt SM4 key with SM2 public key (C1C3C2 mode = 1)
    const encryptedKey = sm2.doEncrypt(sm4KeyHex, pubKeyHex, 1)
    if (!encryptedKey) {
        throw new Error('SM2 公钥加密失败，请检查公钥格式')
    }

    encResult.show = true
    encResult.suite = 'SM2 + SM4-CBC'
    encResult.encryptedKey = btoa(encryptedKey)  // store hex as base64 for transport
    encResult.iv = ivHex
    encResult.ciphertext = typeof ciphertext === 'string' ? ciphertext : btoa(ciphertext)
}

const clearEncrypt = () => {
    encState.publicKey = ''
    encState.plaintext = ''
    encResult.show = false
    encResult.suite = ''
    encResult.encryptedKey = ''
    encResult.iv = ''
    encResult.ciphertext = ''
}

const buildEnvelopeJson = () => {
    const algoMap = { 'RSA-2048 + AES-256-CBC': 'RSA-2048+AES-256-CBC', 'SM2 + SM4-CBC': 'SM2+SM4-CBC' }
    return JSON.stringify({
        algorithm: algoMap[encResult.suite] || encResult.suite,
        encryptedKey: encResult.encryptedKey,
        iv: encResult.iv,
        ciphertext: encResult.ciphertext,
    }, null, 2)
}

const exportEnvelope = () => {
    if (!encResult.show) return
    const json = buildEnvelopeJson()
    const blob = new Blob([json], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `envelope_${Date.now()}.json`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success(t('hybrid.message.exportSuccess'))
}

const copyEnvelope = () => {
    if (!encResult.show) return
    copyText(buildEnvelopeJson(), t('hybrid.copyEnvelopeBtn'))
}

// ─── Decrypt state ─────────────────────────────────────────────────────────────

const decState = reactive({
    suite: 'RSA+AES',
    encryptedKey: '',
    iv: '',
    ciphertext: '',
    privateKey: '',
    importedFile: '',
    loading: false,
})

const decResult = reactive({
    show: false,
    plaintext: '',
})

const importEnvelopeFile = (file) => {
    const reader = new FileReader()
    reader.onload = (e) => {
        try {
            const data = JSON.parse(e.target.result)
            if (data.encryptedKey) decState.encryptedKey = data.encryptedKey
            if (data.iv) decState.iv = data.iv
            if (data.ciphertext) decState.ciphertext = data.ciphertext
            if (data.algorithm) {
                if (data.algorithm.includes('RSA')) decState.suite = 'RSA+AES'
                else if (data.algorithm.includes('SM2')) decState.suite = 'SM2+SM4'
            }
            decState.importedFile = file.name
            ElMessage.success(t('hybrid.message.importSuccess', { filename: file.name }))
        } catch {
            ElMessage.error(t('hybrid.message.importFailed'))
        }
    }
    reader.readAsText(file)
    return false  // prevent auto-upload
}

const doDecrypt = async () => {
    if (!decState.encryptedKey.trim()) {
        ElMessage.error(t('hybrid.message.noEncryptedKey'))
        return
    }
    if (!decState.iv.trim()) {
        ElMessage.error(t('hybrid.message.noIv'))
        return
    }
    if (!decState.ciphertext.trim()) {
        ElMessage.error(t('hybrid.message.noCiphertext'))
        return
    }
    if (!decState.privateKey.trim()) {
        ElMessage.error(t('hybrid.message.noPrivateKey'))
        return
    }
    decState.loading = true
    decResult.show = false
    try {
        if (decState.suite === 'RSA+AES') {
            await decryptRsaAes()
        } else {
            await decryptSm2Sm4()
        }
        ElMessage.success(t('hybrid.message.decryptSuccess'))
    } catch (e) {
        ElMessage.error(t('hybrid.message.decryptFailed') + e.message)
    } finally {
        decState.loading = false
    }
}

const decryptRsaAes = async () => {
    // Decrypt AES key with RSA private key
    const jsDecrypt = new JSEncrypt()
    jsDecrypt.setPrivateKey(decState.privateKey.trim())
    const aesKeyHex = jsDecrypt.decrypt(decState.encryptedKey.trim())
    if (!aesKeyHex) {
        throw new Error('RSA 私钥解密会话密钥失败，请检查私钥是否与加密时使用的公钥匹配')
    }

    // Reconstruct AES key and IV as WordArrays
    const aesKeyWA = CryptoJS.enc.Hex.parse(aesKeyHex)
    const ivWA = CryptoJS.enc.Hex.parse(decState.iv.trim())

    // Decrypt ciphertext
    const decrypted = CryptoJS.AES.decrypt(
        decState.ciphertext.trim(),
        aesKeyWA,
        { iv: ivWA, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }
    )
    const plaintext = decrypted.toString(CryptoJS.enc.Utf8)
    if (!plaintext && decState.ciphertext.trim().length > 0) {
        throw new Error('AES 解密失败，请检查 IV 是否正确或密文是否完整')
    }
    decResult.plaintext = plaintext
    decResult.show = true
}

const decryptSm2Sm4 = async () => {
    const privKeyHex = normalizeSm2PrivateKey(decState.privateKey)

    // encryptedKey was stored as base64(hex), decode it back to hex
    let encKeyHex
    try {
        encKeyHex = atob(decState.encryptedKey.trim())
    } catch {
        encKeyHex = decState.encryptedKey.trim()
    }

    // Decrypt SM4 key with SM2 private key (C1C3C2 mode = 1)
    const sm4KeyHex = sm2.doDecrypt(encKeyHex, privKeyHex, 1)
    if (!sm4KeyHex) {
        throw new Error('SM2 私钥解密会话密钥失败，请检查私钥是否正确')
    }

    // Decrypt data with SM4-CBC
    const plaintext = sm4.decrypt(decState.ciphertext.trim(), sm4KeyHex, {
        mode: 'cbc',
        iv: decState.iv.trim(),
        inputEncoding: 'base64',
        outputEncoding: 'utf8',
    })
    if (plaintext === undefined || plaintext === null) {
        throw new Error('SM4 解密失败，请检查 IV 或密文是否正确')
    }
    decResult.plaintext = plaintext
    decResult.show = true
}

const clearDecrypt = () => {
    decState.encryptedKey = ''
    decState.iv = ''
    decState.ciphertext = ''
    decState.privateKey = ''
    decState.importedFile = ''
    decResult.show = false
    decResult.plaintext = ''
}
</script>

<style scoped>
.container {
    padding: 20px;
    max-width: 1200px;
    margin: 0 auto;
}

.title {
    font-size: 24px;
    font-weight: bold;
    margin-bottom: 20px;
    text-align: center;
}

.hybrid-tabs {
    border-radius: 8px;
}

.settings-card {
    margin-bottom: 20px;
}

.result-card {
    margin-top: 20px;
    margin-bottom: 20px;
}

.flow-card {
    margin-top: 20px;
}

.card-header {
    display: flex;
    align-items: center;
    font-weight: 600;
}

.help-text {
    font-size: 12px;
    color: #909399;
    margin-top: 4px;
    line-height: 1.5;
}

.input-with-btn {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
}

.file-label {
    font-size: 13px;
    color: #67c23a;
}

.result-row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
}

.mono-text {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    word-break: break-all;
    flex: 1;
    color: #303133;
}

.break-all {
    word-break: break-all;
}

.mono-textarea :deep(.el-textarea__inner),
.mono-input :deep(.el-input__inner) {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
}

/* ── Flow diagram ── */
.flow-diagram {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    padding: 16px 0;
}

.flow-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: center;
}

.flow-connector {
    text-align: center;
}

.flow-label {
    font-size: 12px;
    color: #909399;
    margin: 2px 0;
}

.flow-box {
    padding: 10px 16px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 500;
    text-align: center;
    line-height: 1.5;
    min-width: 100px;
}

.data-box {
    background-color: #ecf5ff;
    border: 1px solid #b3d8ff;
    color: #409eff;
}

.sym-box {
    background-color: #f0f9eb;
    border: 1px solid #b3e19d;
    color: #67c23a;
}

.asym-box {
    background-color: #fdf6ec;
    border: 1px solid #f5dab1;
    color: #e6a23c;
}

.key-box {
    background-color: #fef0f0;
    border: 1px solid #fbc4c4;
    color: #f56c6c;
}

.result-box {
    background-color: #f4f4f5;
    border: 1px solid #c8c9cc;
    color: #606266;
}

.flow-arrow {
    font-size: 20px;
    color: #909399;
    font-weight: bold;
}

.flow-note {
    margin-top: 12px;
    font-size: 12px;
    color: #909399;
    text-align: center;
    line-height: 1.6;
}

:deep(.el-descriptions__label) {
    font-weight: 600;
    white-space: nowrap;
}

:deep(.el-tabs__content) {
    padding: 20px;
}

@media (max-width: 768px) {
    .container {
        padding: 12px;
    }

    .title {
        font-size: 20px;
    }

    .flow-row {
        gap: 6px;
    }

    .flow-box {
        min-width: 80px;
        padding: 8px 10px;
        font-size: 12px;
    }
}
</style>
