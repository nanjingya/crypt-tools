<template>
    <div class="tool-container">

        <el-tabs type="border-card" class="totp-tabs">

            <!-- ========== Tab 1: 生成验证码 ========== -->
            <el-tab-pane :label="$t('totp.tabs.generate')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('totp.configHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('totp.secretLabel')">
                            <el-input
                                v-model="gen.secret"
                                type="text"
                                :placeholder="$t('totp.secretPlaceholder')"
                                @change="refreshCodes"
                            />
                        </el-form-item>
                        <el-row :gutter="16">
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.algorithmLabel')">
                                    <el-select v-model="gen.algorithm" style="width: 100%" @change="refreshCodes">
                                        <el-option :label="$t('totp.sha1Standard')" value="SHA-1" />
                                        <el-option label="SHA256" value="SHA-256" />
                                        <el-option label="SHA512" value="SHA-512" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.digitsLabel')">
                                    <el-select v-model="gen.digits" style="width: 100%" @change="refreshCodes">
                                        <el-option :label="$t('totp.digits6')" :value="6" />
                                        <el-option :label="$t('totp.digits8')" :value="8" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.periodLabel')">
                                    <el-select v-model="gen.period" style="width: 100%" @change="refreshCodes">
                                        <el-option :label="$t('totp.period30')" :value="30" />
                                        <el-option :label="$t('totp.period60')" :value="60" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                        </el-row>
                    </el-form>
                </el-card>

                <!-- TOTP display -->
                <el-card class="totp-display-card">
                    <div class="totp-display">
                        <!-- Countdown ring -->
                        <div class="countdown-wrapper">
                            <el-progress
                                type="circle"
                                :percentage="countdownPercent"
                                :stroke-width="8"
                                :color="countdownColor"
                                :width="100"
                            >
                                <template #default>
                                    <span class="countdown-text">{{ remainingSeconds }}s</span>
                                </template>
                            </el-progress>
                        </div>

                        <!-- Current code -->
                        <div class="code-section">
                            <div class="code-label">{{ $t('totp.currentCode') }}</div>
                            <div class="totp-code" :class="{ 'code-expiring': remainingSeconds <= 5 }">
                                {{ gen.currentCode || '------' }}
                            </div>
                            <el-button
                                type="primary"
                                :disabled="!gen.currentCode"
                                @click="copyText(gen.currentCode, $t('totp.currentCode'))"
                            >
                                {{ $t('totp.copyCodeBtn') }}
                            </el-button>
                        </div>
                    </div>

                    <!-- Adjacent codes -->
                    <el-divider />
                    <div class="adjacent-codes">
                        <div class="adjacent-item">
                            <span class="adjacent-label">{{ $t('totp.prevCode', { n: gen.period }) }}</span>
                            <span class="adjacent-code">{{ gen.prevCode || '------' }}</span>
                        </div>
                        <el-divider direction="vertical" />
                        <div class="adjacent-item">
                            <span class="adjacent-label">{{ $t('totp.nextCode', { n: gen.period }) }}</span>
                            <span class="adjacent-code">{{ gen.nextCode || '------' }}</span>
                        </div>
                    </div>

                    <div v-if="gen.error" style="margin-top: 12px;">
                        <el-alert type="error" :title="gen.error" :closable="false" show-icon />
                    </div>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab 2: 生成配置 ========== -->
            <el-tab-pane :label="$t('totp.tabs.generateConfig')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('totp.uriHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('totp.issuerLabel')">
                            <el-input
                                v-model="cfg.issuer"
                                type="text"
                                :placeholder="$t('totp.issuerPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('totp.accountLabel')">
                            <el-input
                                v-model="cfg.account"
                                type="text"
                                :placeholder="$t('totp.accountPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('totp.secretLabel')">
                            <div class="input-with-btn">
                                <el-input
                                    v-model="cfg.secret"
                                    type="text"
                                    :placeholder="$t('totp.secretAutoPlaceholder')"
                                />
                                <el-button type="default" @click="generateRandomSecret">{{ $t('totp.generateSecretBtn') }}</el-button>
                            </div>
                        </el-form-item>
                        <el-row :gutter="16">
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.algorithmLabel')">
                                    <el-select v-model="cfg.algorithm" style="width: 100%">
                                        <el-option :label="$t('totp.sha1Standard')" value="SHA1" />
                                        <el-option label="SHA256" value="SHA256" />
                                        <el-option label="SHA512" value="SHA512" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.digitsLabel')">
                                    <el-select v-model="cfg.digits" style="width: 100%">
                                        <el-option :label="$t('totp.digits6')" :value="6" />
                                        <el-option :label="$t('totp.digits8')" :value="8" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.periodLabel')">
                                    <el-select v-model="cfg.period" style="width: 100%">
                                        <el-option :label="$t('totp.period30')" :value="30" />
                                        <el-option :label="$t('totp.period60')" :value="60" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                        </el-row>
                        <el-form-item>
                            <el-button type="primary" @click="generateUri">{{ $t('totp.generateUriBtn') }}</el-button>
                            <el-button @click="clearCfg">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="cfg.uri" class="result-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('totp.uriLabel') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('totp.uriLabel')">
                            <el-input
                                v-model="cfg.uri"
                                type="textarea"
                                :rows="4"
                                readonly
                            />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" @click="copyText(cfg.uri, 'OTPAuth URI')">{{ $t('totp.copyUriBtn') }}</el-button>
                        </el-form-item>
                    </el-form>
                    <el-alert
                        type="info"
                        :closable="false"
                        show-icon
                        :title="$t('totp.scanAlert')"
                    />

                    <div v-if="cfg.qrDataUrl" class="qr-wrap">
                        <img :src="cfg.qrDataUrl" alt="TOTP QR" class="qr-img" />
                        <p class="qr-hint">{{ $t('totp.qrHint') }}</p>
                    </div>

                    <!-- Summary -->
                    <el-divider content-position="left">{{ $t('totp.summaryDivider') }}</el-divider>
                    <el-descriptions :column="2" border>
                        <el-descriptions-item :label="$t('totp.issuerLabel')">{{ cfg.issuer }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('totp.accountLabel')">{{ cfg.account }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('totp.summarySecret')">
                            <span class="mono-text">{{ cfg.secret }}</span>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('totp.summaryAlgorithm')">{{ cfg.algorithm }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('totp.summaryDigits')">{{ cfg.digits }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('totp.summaryPeriod')">{{ $t('totp.periodSec', { n: cfg.period }) }}</el-descriptions-item>
                    </el-descriptions>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab 3: HOTP ========== -->
            <el-tab-pane :label="$t('totp.tabs.hotp')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('totp.hotpHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('totp.secretLabel')">
                            <el-input
                                v-model="hotp.secret"
                                type="text"
                                :placeholder="$t('totp.secretPlaceholder')"
                            />
                        </el-form-item>
                        <el-row :gutter="16">
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.hotpCounterLabel')">
                                    <el-input-number
                                        v-model="hotp.counter"
                                        :min="0"
                                        :step="1"
                                        style="width: 100%"
                                    />
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.algorithmLabel')">
                                    <el-select v-model="hotp.algorithm" style="width: 100%">
                                        <el-option :label="$t('totp.sha1Standard')" value="SHA-1" />
                                        <el-option label="SHA256" value="SHA-256" />
                                        <el-option label="SHA512" value="SHA-512" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('totp.digitsLabel')">
                                    <el-select v-model="hotp.digits" style="width: 100%">
                                        <el-option :label="$t('totp.digits6')" :value="6" />
                                        <el-option :label="$t('totp.digits8')" :value="8" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                        </el-row>
                        <el-form-item>
                            <el-button type="primary" @click="generateHotp">{{ $t('totp.hotpGenerateBtn') }}</el-button>
                            <el-button type="success" @click="incrementAndGenerateHotp">{{ $t('totp.hotpIncrementBtn') }}</el-button>
                            <el-button @click="clearHotp">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="hotp.code || hotp.error" class="totp-display-card">
                    <div v-if="hotp.error" style="margin-bottom: 12px;">
                        <el-alert type="error" :title="hotp.error" :closable="false" show-icon />
                    </div>
                    <div v-if="hotp.code" class="totp-display">
                        <div class="code-section">
                            <div class="code-label">{{ $t('totp.hotpCodeLabel') }} (counter={{ hotp.lastCounter }})</div>
                            <div class="totp-code">{{ hotp.code }}</div>
                            <el-button
                                type="primary"
                                @click="copyText(hotp.code, $t('totp.hotpCodeLabel'))"
                            >
                                {{ $t('totp.copyCodeBtn') }}
                            </el-button>
                        </div>
                    </div>
                </el-card>
            </el-tab-pane>

        </el-tabs>
    </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import QRCode from 'qrcode'

const { t } = useI18n()

// ─── Base32 helpers ──────────────────────────────────────────────────────────
const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

const base32Decode = (input) => {
    const str = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '')
    const bytes = []
    let buffer = 0
    let bitsLeft = 0
    for (const char of str) {
        const val = BASE32_CHARS.indexOf(char)
        if (val === -1) continue
        buffer = (buffer << 5) | val
        bitsLeft += 5
        if (bitsLeft >= 8) {
            bytes.push((buffer >> (bitsLeft - 8)) & 0xFF)
            bitsLeft -= 8
        }
    }
    return new Uint8Array(bytes)
}

const generateBase32Secret = () => {
    const bytes = crypto.getRandomValues(new Uint8Array(20))
    let result = ''
    let buffer = 0
    let bitsLeft = 0
    for (const byte of bytes) {
        buffer = (buffer << 8) | byte
        bitsLeft += 8
        while (bitsLeft >= 5) {
            result += BASE32_CHARS[(buffer >> (bitsLeft - 5)) & 31]
            bitsLeft -= 5
        }
    }
    return result
}

// ─── TOTP / HOTP computation ─────────────────────────────────────────────────
const hmacCounterCode = async (secret, counter, digits = 6, algorithm = 'SHA-1') => {
    const secretBytes = base32Decode(secret)
    if (secretBytes.length === 0) throw new Error('base32_decode_failed')

    const counterBytes = new Uint8Array(8)
    let tmp = counter
    for (let i = 7; i >= 0; i--) {
        counterBytes[i] = tmp & 0xFF
        tmp = Math.floor(tmp / 256)
    }

    const key = await crypto.subtle.importKey(
        'raw',
        secretBytes,
        { name: 'HMAC', hash: algorithm },
        false,
        ['sign']
    )
    const hmac = await crypto.subtle.sign('HMAC', key, counterBytes)
    const hmacBytes = new Uint8Array(hmac)

    const dynOffset = hmacBytes[hmacBytes.length - 1] & 0x0F
    const code = (
        ((hmacBytes[dynOffset] & 0x7F) << 24) |
        ((hmacBytes[dynOffset + 1] & 0xFF) << 16) |
        ((hmacBytes[dynOffset + 2] & 0xFF) << 8) |
        (hmacBytes[dynOffset + 3] & 0xFF)
    ) % Math.pow(10, digits)

    return code.toString().padStart(digits, '0')
}

const computeTOTP = async (secret, timeStep = 30, digits = 6, algorithm = 'SHA-1', offset = 0) => {
    const counter = Math.floor(Date.now() / 1000 / timeStep) + offset
    return hmacCounterCode(secret, counter, digits, algorithm)
}

// ─── Generator state ─────────────────────────────────────────────────────────
const gen = reactive({
    secret: '',
    algorithm: 'SHA-1',
    digits: 6,
    period: 30,
    currentCode: '',
    prevCode: '',
    nextCode: '',
    error: '',
})

const remainingSeconds = ref(30)
const countdownPercent = computed(() =>
    Math.round((remainingSeconds.value / gen.period) * 100)
)
const countdownColor = computed(() => {
    if (remainingSeconds.value <= 5) return '#f56c6c'
    if (remainingSeconds.value <= 10) return '#e6a23c'
    return '#67c23a'
})

let timerHandle = null

const refreshCodes = async () => {
    gen.error = ''
    if (!gen.secret) {
        gen.currentCode = ''
        gen.prevCode = ''
        gen.nextCode = ''
        return
    }
    try {
        const [current, prev, next] = await Promise.all([
            computeTOTP(gen.secret, gen.period, gen.digits, gen.algorithm, 0),
            computeTOTP(gen.secret, gen.period, gen.digits, gen.algorithm, -1),
            computeTOTP(gen.secret, gen.period, gen.digits, gen.algorithm, 1),
        ])
        gen.currentCode = current
        gen.prevCode = prev
        gen.nextCode = next
    } catch (e) {
        gen.error = e.message === 'base32_decode_failed'
            ? t('totp.message.secretDecodeFailed')
            : t('totp.message.genFailed', { error: e.message })
        gen.currentCode = ''
        gen.prevCode = ''
        gen.nextCode = ''
    }
}

const startTimer = () => {
    const tick = async () => {
        const now = Math.floor(Date.now() / 1000)
        const elapsed = now % gen.period
        remainingSeconds.value = gen.period - elapsed

        // Refresh codes at the start of each new period
        if (elapsed === 0 || gen.currentCode === '') {
            await refreshCodes()
        }
    }

    tick()
    timerHandle = setInterval(tick, 1000)
}

onMounted(() => startTimer())
onUnmounted(() => {
    if (timerHandle) clearInterval(timerHandle)
})

// ─── Config / URI generation state ───────────────────────────────────────────
const cfg = reactive({
    issuer: '',
    account: '',
    secret: '',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    uri: '',
    qrDataUrl: '',
})

const generateRandomSecret = () => {
    cfg.secret = generateBase32Secret()
}

const generateUri = async () => {
    if (!cfg.issuer) {
        ElMessage.error(t('totp.message.issuerRequired'))
        return
    }
    if (!cfg.account) {
        ElMessage.error(t('totp.message.accountRequired'))
        return
    }
    if (!cfg.secret) {
        cfg.secret = generateBase32Secret()
    }

    const issuerEnc = encodeURIComponent(cfg.issuer)
    const accountEnc = encodeURIComponent(cfg.account)
    const label = `${issuerEnc}:${accountEnc}`

    cfg.uri = `otpauth://totp/${label}?secret=${cfg.secret}&issuer=${issuerEnc}&algorithm=${cfg.algorithm}&digits=${cfg.digits}&period=${cfg.period}`
    try {
        cfg.qrDataUrl = await QRCode.toDataURL(cfg.uri, {
            width: 220,
            margin: 2,
            color: { dark: '#1a1a2e', light: '#ffffff' },
        })
    } catch (e) {
        cfg.qrDataUrl = ''
        console.error(e)
    }
    ElMessage.success(t('totp.message.uriSuccess'))
}

const clearCfg = () => {
    cfg.issuer = ''
    cfg.account = ''
    cfg.secret = ''
    cfg.algorithm = 'SHA1'
    cfg.digits = 6
    cfg.period = 30
    cfg.uri = ''
    cfg.qrDataUrl = ''
}

// ─── HOTP state ──────────────────────────────────────────────────────────────
const hotp = reactive({
    secret: '',
    counter: 0,
    algorithm: 'SHA-1',
    digits: 6,
    code: '',
    lastCounter: 0,
    error: '',
})

const generateHotp = async () => {
    hotp.error = ''
    if (!hotp.secret) {
        ElMessage.error(t('totp.message.hotpSecretRequired'))
        return
    }
    try {
        const counter = Math.max(0, Math.floor(Number(hotp.counter) || 0))
        hotp.counter = counter
        hotp.code = await hmacCounterCode(hotp.secret, counter, hotp.digits, hotp.algorithm)
        hotp.lastCounter = counter
        ElMessage.success(t('totp.message.hotpSuccess'))
    } catch (e) {
        hotp.code = ''
        hotp.error = e.message === 'base32_decode_failed'
            ? t('totp.message.secretDecodeFailed')
            : t('totp.message.genFailed', { error: e.message })
    }
}

const incrementAndGenerateHotp = async () => {
    hotp.counter = Math.max(0, Math.floor(Number(hotp.counter) || 0)) + 1
    await generateHotp()
}

const clearHotp = () => {
    hotp.secret = ''
    hotp.counter = 0
    hotp.algorithm = 'SHA-1'
    hotp.digits = 6
    hotp.code = ''
    hotp.lastCounter = 0
    hotp.error = ''
}

// ─── Shared helpers ───────────────────────────────────────────────────────────
const copyText = async (text, label) => {
    if (!text) return
    try {
        await navigator.clipboard.writeText(text)
        ElMessage.success(t('common.message.copied', { label }))
    } catch {
        ElMessage.error(t('common.message.copyFailed'))
    }
}
</script>

<style scoped>
.totp-tabs {
    border-radius: 8px;
}

.result-card {
    margin-bottom: 20px;
}

/* TOTP display card */
.totp-display-card {
    margin-top: 0;
}

.qr-wrap {
    display: flex;
    flex-direction: column;
    align-items: center;
    margin: 20px 0 8px;
}

.qr-img {
    width: 220px;
    height: 220px;
    border-radius: 12px;
    border: 1px solid #e8ecf1;
    background: #fff;
}

.qr-hint {
    margin-top: 10px;
    font-size: 13px;
    color: #6b7280;
}

.totp-display {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 48px;
    padding: 24px 0 16px;
    flex-wrap: wrap;
}

.countdown-wrapper {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
}

.countdown-text {
    font-size: 18px;
    font-weight: bold;
    color: #303133;
}

.code-section {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
}

.code-label {
    font-size: 14px;
    color: #909399;
}

.totp-code {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 48px;
    font-weight: bold;
    letter-spacing: 8px;
    color: #409eff;
    transition: color 0.3s;
    user-select: all;
}

.totp-code.code-expiring {
    color: #f56c6c;
}

/* Adjacent codes */
.adjacent-codes {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 32px;
    padding: 4px 0;
}

.adjacent-item {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
}

.adjacent-label {
    font-size: 12px;
    color: #909399;
}

.adjacent-code {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 22px;
    font-weight: 600;
    letter-spacing: 4px;
    color: #c0c4cc;
}

/* Config tab */
.input-with-btn {
    display: flex;
    gap: 8px;
    width: 100%;
}

.input-with-btn .el-input {
    flex: 1;
}

.mono-text {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    word-break: break-all;
    color: #303133;
}
</style>
