<template>
    <div class="tool-container">

        <el-tabs type="border-card" class="kdf-tabs">

            <!-- ========== Tab 1: PBKDF2 ========== -->
            <el-tab-pane :label="$t('kdf.tabs.pbkdf2')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.pbkdf2.header') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('kdf.pbkdf2.passwordLabel')">
                            <el-input
                                v-model="pbkdf2.password"
                                type="text"
                                :placeholder="$t('kdf.pbkdf2.passwordPlaceholder')"
                                show-password
                            />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pbkdf2.saltLabel')">
                            <div class="input-with-btn">
                                <el-input
                                    v-model="pbkdf2.salt"
                                    type="text"
                                    :placeholder="$t('kdf.pbkdf2.saltPlaceholder')"
                                />
                                <el-button type="default" @click="generatePbkdf2Salt">{{ $t('kdf.pbkdf2.generateSaltBtn') }}</el-button>
                            </div>
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pbkdf2.iterationsLabel')">
                            <el-input-number
                                v-model="pbkdf2.iterations"
                                :min="1000"
                                :max="5000000"
                                :step="10000"
                                style="width: 100%"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pbkdf2.keyLengthLabel')">
                            <el-select v-model="pbkdf2.keyBits" style="width: 100%">
                                <el-option label="128 位 (16 字节)" :value="128" />
                                <el-option label="256 位 (32 字节)" :value="256" />
                                <el-option label="512 位 (64 字节)" :value="512" />
                            </el-select>
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pbkdf2.hasherLabel')">
                            <el-select v-model="pbkdf2.hasher" style="width: 100%">
                                <el-option label="SHA-1" value="SHA1" />
                                <el-option label="SHA-256" value="SHA256" />
                                <el-option label="SHA-384" value="SHA384" />
                                <el-option label="SHA-512" value="SHA512" />
                            </el-select>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" :loading="pbkdf2.loading" @click="derivePbkdf2">{{ $t('kdf.pbkdf2.deriveBtn') }}</el-button>
                            <el-button @click="clearPbkdf2">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="pbkdf2.resultHex" class="result-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.pbkdf2.resultHeader') }}</span></div>
                    </template>
                    <el-descriptions :column="1" border>
                        <el-descriptions-item :label="$t('kdf.label.hex')">
                            <div class="result-row">
                                <span class="mono-text">{{ pbkdf2.resultHex }}</span>
                                <el-button size="small" @click="copyText(pbkdf2.resultHex, $t('kdf.label.hex'))">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('kdf.label.base64')">
                            <div class="result-row">
                                <span class="mono-text">{{ pbkdf2.resultBase64 }}</span>
                                <el-button size="small" @click="copyText(pbkdf2.resultBase64, $t('kdf.label.base64'))">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('kdf.label.byteCount')">
                            <span>{{ pbkdf2.keyBits / 8 }} 字节 ({{ pbkdf2.keyBits }} 位)</span>
                        </el-descriptions-item>
                    </el-descriptions>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab 2: HKDF ========== -->
            <el-tab-pane :label="$t('kdf.tabs.hkdf')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.hkdf.header') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item>
                            <template #label>
                                <span>{{ $t('kdf.hkdf.ikmLabel') }}</span>
                                <el-radio-group v-model="hkdf.ikmType" size="small" style="margin-left: 12px;">
                                    <el-radio-button value="text">{{ $t('kdf.label.textOption') }}</el-radio-button>
                                    <el-radio-button value="hex">{{ $t('kdf.label.hexOption') }}</el-radio-button>
                                </el-radio-group>
                            </template>
                            <el-input
                                v-model="hkdf.ikm"
                                type="textarea"
                                :rows="3"
                                :placeholder="hkdf.ikmType === 'hex' ? $t('kdf.hkdf.ikmHexPlaceholder') : $t('kdf.hkdf.ikmTextPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item>
                            <template #label>
                                <span>{{ $t('kdf.hkdf.saltLabel') }}</span>
                                <el-radio-group v-model="hkdf.saltType" size="small" style="margin-left: 12px;">
                                    <el-radio-button value="text">{{ $t('kdf.label.textOption') }}</el-radio-button>
                                    <el-radio-button value="hex">{{ $t('kdf.label.hexOption') }}</el-radio-button>
                                </el-radio-group>
                            </template>
                            <el-input
                                v-model="hkdf.salt"
                                type="text"
                                :placeholder="hkdf.saltType === 'hex' ? $t('kdf.hkdf.saltHexPlaceholder') : $t('kdf.hkdf.saltTextPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.hkdf.infoLabel')">
                            <el-input
                                v-model="hkdf.info"
                                type="text"
                                :placeholder="$t('kdf.hkdf.infoPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.hkdf.outputLenLabel')">
                            <el-select v-model="hkdf.outputLen" style="width: 100%">
                                <el-option label="16 字节 (128 位)" :value="16" />
                                <el-option label="32 字节 (256 位)" :value="32" />
                                <el-option label="48 字节 (384 位)" :value="48" />
                                <el-option label="64 字节 (512 位)" :value="64" />
                            </el-select>
                        </el-form-item>
                        <el-form-item :label="$t('kdf.hkdf.hasherLabel')">
                            <el-select v-model="hkdf.hash" style="width: 100%">
                                <el-option label="SHA-256" value="SHA-256" />
                                <el-option label="SHA-384" value="SHA-384" />
                                <el-option label="SHA-512" value="SHA-512" />
                            </el-select>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" :loading="hkdf.loading" @click="deriveHkdf">{{ $t('kdf.hkdf.deriveBtn') }}</el-button>
                            <el-button @click="clearHkdf">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="hkdf.resultHex" class="result-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.hkdf.resultHeader') }}</span></div>
                    </template>
                    <el-descriptions :column="1" border>
                        <el-descriptions-item :label="$t('kdf.label.hex')">
                            <div class="result-row">
                                <span class="mono-text">{{ hkdf.resultHex }}</span>
                                <el-button size="small" @click="copyText(hkdf.resultHex, $t('kdf.label.hex'))">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('kdf.label.base64')">
                            <div class="result-row">
                                <span class="mono-text">{{ hkdf.resultBase64 }}</span>
                                <el-button size="small" @click="copyText(hkdf.resultBase64, $t('kdf.label.base64'))">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                    </el-descriptions>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab: scrypt ========== -->
            <el-tab-pane :label="$t('kdf.tabs.scrypt')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.scrypt.header') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('kdf.pbkdf2.passwordLabel')">
                            <el-input v-model="scrypt.password" show-password :placeholder="$t('kdf.pbkdf2.passwordPlaceholder')" />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pbkdf2.saltLabel')">
                            <div class="input-with-btn">
                                <el-input v-model="scrypt.salt" :placeholder="$t('kdf.scrypt.saltPlaceholder')" />
                                <el-button @click="genScryptSalt">{{ $t('kdf.pbkdf2.generateSaltBtn') }}</el-button>
                            </div>
                        </el-form-item>
                        <el-row :gutter="12">
                            <el-col :span="8">
                                <el-form-item label="N (CPU/内存代价)">
                                    <el-select v-model="scrypt.N" style="width:100%">
                                        <el-option label="16384" :value="16384" />
                                        <el-option label="32768" :value="32768" />
                                        <el-option label="65536" :value="65536" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item label="r">
                                    <el-input-number v-model="scrypt.r" :min="1" :max="16" style="width:100%" />
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item label="p">
                                    <el-input-number v-model="scrypt.p" :min="1" :max="16" style="width:100%" />
                                </el-form-item>
                            </el-col>
                        </el-row>
                        <el-form-item :label="$t('kdf.pbkdf2.keyLengthLabel')">
                            <el-select v-model="scrypt.dkLen" style="width:100%">
                                <el-option label="16 字节" :value="16" />
                                <el-option label="32 字节" :value="32" />
                                <el-option label="64 字节" :value="64" />
                            </el-select>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" :loading="scrypt.loading" @click="deriveScrypt">{{ $t('kdf.scrypt.deriveBtn') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card v-if="scrypt.resultHex" class="result-card">
                    <template #header><div class="card-header"><span>{{ $t('kdf.pbkdf2.resultHeader') }}</span></div></template>
                    <el-descriptions :column="1" border>
                        <el-descriptions-item :label="$t('kdf.label.hex')">
                            <div class="result-row">
                                <span class="mono-text">{{ scrypt.resultHex }}</span>
                                <el-button size="small" @click="copyText(scrypt.resultHex, 'Hex')">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                    </el-descriptions>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab: Argon2id ========== -->
            <el-tab-pane :label="$t('kdf.tabs.argon2')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.argon2.header') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('kdf.pbkdf2.passwordLabel')">
                            <el-input v-model="argon2.password" show-password :placeholder="$t('kdf.pbkdf2.passwordPlaceholder')" />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pbkdf2.saltLabel')">
                            <div class="input-with-btn">
                                <el-input v-model="argon2.salt" :placeholder="$t('kdf.scrypt.saltPlaceholder')" />
                                <el-button @click="genArgon2Salt">{{ $t('kdf.pbkdf2.generateSaltBtn') }}</el-button>
                            </div>
                        </el-form-item>
                        <el-row :gutter="12">
                            <el-col :span="8">
                                <el-form-item :label="$t('kdf.argon2.memory')">
                                    <el-select v-model="argon2.memorySize" style="width:100%">
                                        <el-option label="16 MB" :value="16384" />
                                        <el-option label="32 MB" :value="32768" />
                                        <el-option label="64 MB" :value="65536" />
                                    </el-select>
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('kdf.argon2.iterations')">
                                    <el-input-number v-model="argon2.iterations" :min="1" :max="10" style="width:100%" />
                                </el-form-item>
                            </el-col>
                            <el-col :span="8">
                                <el-form-item :label="$t('kdf.argon2.parallelism')">
                                    <el-input-number v-model="argon2.parallelism" :min="1" :max="8" style="width:100%" />
                                </el-form-item>
                            </el-col>
                        </el-row>
                        <el-form-item :label="$t('kdf.pbkdf2.keyLengthLabel')">
                            <el-select v-model="argon2.hashLength" style="width:100%">
                                <el-option label="16 字节" :value="16" />
                                <el-option label="32 字节" :value="32" />
                                <el-option label="64 字节" :value="64" />
                            </el-select>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" :loading="argon2.loading" @click="deriveArgon2">{{ $t('kdf.argon2.deriveBtn') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card v-if="argon2.resultHex" class="result-card">
                    <template #header><div class="card-header"><span>{{ $t('kdf.pbkdf2.resultHeader') }}</span></div></template>
                    <el-descriptions :column="1" border>
                        <el-descriptions-item :label="$t('kdf.label.hex')">
                            <div class="result-row">
                                <span class="mono-text">{{ argon2.resultHex }}</span>
                                <el-button size="small" @click="copyText(argon2.resultHex, 'Hex')">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                        <el-descriptions-item label="PHC">
                            <div class="result-row">
                                <span class="mono-text">{{ argon2.phc }}</span>
                                <el-button size="small" @click="copyText(argon2.phc, 'PHC')">{{ $t('common.button.copy') }}</el-button>
                            </div>
                        </el-descriptions-item>
                    </el-descriptions>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab 3: 密码哈希存储 ========== -->
            <el-tab-pane :label="$t('kdf.tabs.passwordHash')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.pwdHash.generateHeader') }}</span></div>
                    </template>
                    <el-alert
                        type="info"
                        :closable="false"
                        show-icon
                        style="margin-bottom: 16px;"
                        :description="$t('kdf.pwdHash.alertDesc')"
                    />
                    <el-form label-position="top">
                        <el-form-item :label="$t('kdf.pwdHash.passwordLabel')">
                            <el-input
                                v-model="pwdHash.password"
                                type="text"
                                show-password
                                :placeholder="$t('kdf.pwdHash.passwordPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pwdHash.algorithmLabel')">
                            <el-select v-model="pwdHash.algorithm" style="width: 100%">
                                <el-option label="PBKDF2-SHA256（推荐）" value="PBKDF2-SHA256" />
                                <el-option label="PBKDF2-SHA512" value="PBKDF2-SHA512" />
                            </el-select>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" :loading="pwdHash.loading" @click="generatePasswordHash">{{ $t('kdf.pwdHash.generateBtn') }}</el-button>
                            <el-button @click="clearPwdHash">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>

                    <div v-if="pwdHash.result">
                        <el-divider content-position="left">{{ $t('kdf.pwdHash.phcDivider') }}</el-divider>
                        <div class="result-row" style="align-items: flex-start; flex-wrap: wrap; gap: 8px;">
                            <el-input
                                v-model="pwdHash.result"
                                type="textarea"
                                :rows="3"
                                readonly
                            />
                            <el-button @click="copyText(pwdHash.result, $t('kdf.pwdHash.phcDivider'))">{{ $t('common.button.copy') }}</el-button>
                        </div>
                    </div>
                </el-card>

                <el-card class="settings-card" style="margin-top: 20px;">
                    <template #header>
                        <div class="card-header"><span>{{ $t('kdf.pwdHash.verifyHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('kdf.pwdHash.verifyPasswordLabel')">
                            <el-input
                                v-model="pwdHash.verifyPassword"
                                type="text"
                                show-password
                                :placeholder="$t('kdf.pwdHash.verifyPasswordPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('kdf.pwdHash.verifyHashLabel')">
                            <el-input
                                v-model="pwdHash.verifyHash"
                                type="textarea"
                                :rows="3"
                                :placeholder="$t('kdf.pwdHash.verifyHashPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" :loading="pwdHash.verifyLoading" @click="verifyPasswordHash">{{ $t('kdf.pwdHash.verifyBtn') }}</el-button>
                        </el-form-item>
                    </el-form>
                    <el-alert
                        v-if="pwdHash.verifyResult !== null"
                        :type="pwdHash.verifyResult ? 'success' : 'error'"
                        :title="pwdHash.verifyResult ? $t('kdf.pwdHash.matchSuccess') : $t('kdf.pwdHash.matchFailed')"
                        show-icon
                        :closable="false"
                    />
                </el-card>
            </el-tab-pane>

        </el-tabs>
    </div>
</template>

<script setup>
import { reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { useI18n } from 'vue-i18n'
import CryptoJS from 'crypto-js'
import { scrypt as hwScrypt, argon2id } from 'hash-wasm'

const { t } = useI18n()

// ─── PBKDF2 state ───────────────────────────────────────────────────────────
const pbkdf2 = reactive({
    password: '',
    salt: '',
    iterations: 100000,
    keyBits: 256,
    hasher: 'SHA256',
    loading: false,
    resultHex: '',
    resultBase64: '',
})

const generatePbkdf2Salt = () => {
    pbkdf2.salt = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex)
}

const derivePbkdf2 = () => {
    if (!pbkdf2.password) {
        ElMessage.error(t('kdf.error.passwordRequired'))
        return
    }
    if (!pbkdf2.salt) {
        ElMessage.error(t('kdf.error.saltRequired'))
        return
    }
    pbkdf2.loading = true
    try {
        // CryptoJS.PBKDF2 keySize is in 32-bit words
        const hasherMap = {
            SHA1: CryptoJS.algo.SHA1,
            SHA256: CryptoJS.algo.SHA256,
            SHA384: CryptoJS.algo.SHA384,
            SHA512: CryptoJS.algo.SHA512,
        }
        const result = CryptoJS.PBKDF2(pbkdf2.password, pbkdf2.salt, {
            keySize: pbkdf2.keyBits / 32,
            iterations: pbkdf2.iterations,
            hasher: hasherMap[pbkdf2.hasher],
        })
        pbkdf2.resultHex = result.toString(CryptoJS.enc.Hex)
        pbkdf2.resultBase64 = result.toString(CryptoJS.enc.Base64)
        ElMessage.success(t('kdf.message.deriveSuccess'))
    } catch (e) {
        ElMessage.error(t('kdf.error.deriveFailed') + e.message)
    } finally {
        pbkdf2.loading = false
    }
}

const clearPbkdf2 = () => {
    pbkdf2.password = ''
    pbkdf2.salt = ''
    pbkdf2.iterations = 100000
    pbkdf2.keyBits = 256
    pbkdf2.hasher = 'SHA256'
    pbkdf2.resultHex = ''
    pbkdf2.resultBase64 = ''
}

// ─── HKDF state ─────────────────────────────────────────────────────────────
const hkdf = reactive({
    ikm: '',
    ikmType: 'text',
    salt: '',
    saltType: 'text',
    info: '',
    outputLen: 32,
    hash: 'SHA-256',
    loading: false,
    resultHex: '',
    resultBase64: '',
})

const hexToBytes = (hex) => {
    const clean = hex.replace(/\s+/g, '')
    if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) {
        throw new Error('无效的 Hex 字符串')
    }
    return new Uint8Array(clean.match(/.{1,2}/g).map(b => parseInt(b, 16)))
}

const hashLengthMap = { 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 }

const deriveHkdf = async () => {
    if (!hkdf.ikm) {
        ElMessage.error(t('kdf.error.ikmRequired'))
        return
    }
    hkdf.loading = true
    try {
        const enc = new TextEncoder()
        const ikmBytes = hkdf.ikmType === 'hex' ? hexToBytes(hkdf.ikm) : enc.encode(hkdf.ikm)

        let saltBytes
        if (hkdf.salt) {
            saltBytes = hkdf.saltType === 'hex' ? hexToBytes(hkdf.salt) : enc.encode(hkdf.salt)
        } else {
            saltBytes = new Uint8Array(hashLengthMap[hkdf.hash])
        }

        const infoBytes = hkdf.info ? enc.encode(hkdf.info) : new Uint8Array(0)

        const ikmKey = await crypto.subtle.importKey(
            'raw',
            ikmBytes,
            { name: 'HKDF' },
            false,
            ['deriveBits']
        )

        const bits = await crypto.subtle.deriveBits(
            { name: 'HKDF', hash: hkdf.hash, salt: saltBytes, info: infoBytes },
            ikmKey,
            hkdf.outputLen * 8
        )

        const resultBytes = new Uint8Array(bits)
        hkdf.resultHex = Array.from(resultBytes).map(b => b.toString(16).padStart(2, '0')).join('')
        hkdf.resultBase64 = btoa(String.fromCharCode(...resultBytes))
        ElMessage.success(t('kdf.message.hkdfDeriveSuccess'))
    } catch (e) {
        ElMessage.error(t('kdf.error.hkdfDeriveFailed') + e.message)
    } finally {
        hkdf.loading = false
    }
}

const clearHkdf = () => {
    hkdf.ikm = ''
    hkdf.ikmType = 'text'
    hkdf.salt = ''
    hkdf.saltType = 'text'
    hkdf.info = ''
    hkdf.outputLen = 32
    hkdf.hash = 'SHA-256'
    hkdf.resultHex = ''
    hkdf.resultBase64 = ''
}

// ─── scrypt / Argon2id ───────────────────────────────────────────────────────
const scrypt = reactive({
    password: '',
    salt: '',
    N: 16384,
    r: 8,
    p: 1,
    dkLen: 32,
    loading: false,
    resultHex: '',
})

const genScryptSalt = () => {
    scrypt.salt = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex)
}

const deriveScrypt = async () => {
    if (!scrypt.password) {
        ElMessage.error(t('kdf.error.passwordRequired'))
        return
    }
    if (!scrypt.salt) genScryptSalt()
    scrypt.loading = true
    try {
        const saltBytes = hexToBytes(scrypt.salt)
        scrypt.resultHex = await hwScrypt({
            password: scrypt.password,
            salt: saltBytes,
            costFactor: scrypt.N,
            blockSize: scrypt.r,
            parallelism: scrypt.p,
            hashLength: scrypt.dkLen,
            outputType: 'hex',
        })
        ElMessage.success(t('kdf.message.deriveSuccess'))
    } catch (e) {
        ElMessage.error(e.message || String(e))
    } finally {
        scrypt.loading = false
    }
}

const argon2 = reactive({
    password: '',
    salt: '',
    memorySize: 16384,
    iterations: 3,
    parallelism: 1,
    hashLength: 32,
    loading: false,
    resultHex: '',
    phc: '',
})

const genArgon2Salt = () => {
    argon2.salt = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex)
}

const deriveArgon2 = async () => {
    if (!argon2.password) {
        ElMessage.error(t('kdf.error.passwordRequired'))
        return
    }
    if (!argon2.salt) genArgon2Salt()
    argon2.loading = true
    try {
        const saltBytes = hexToBytes(argon2.salt)
        argon2.resultHex = await argon2id({
            password: argon2.password,
            salt: saltBytes,
            parallelism: argon2.parallelism,
            iterations: argon2.iterations,
            memorySize: argon2.memorySize,
            hashLength: argon2.hashLength,
            outputType: 'hex',
        })
        // PHC 简版
        const saltB64 = btoa(String.fromCharCode(...saltBytes)).replace(/=+$/, '')
        const hashBytes = hexToBytes(argon2.resultHex)
        const hashB64 = btoa(String.fromCharCode(...hashBytes)).replace(/=+$/, '')
        argon2.phc = `$argon2id$v=19$m=${argon2.memorySize},t=${argon2.iterations},p=${argon2.parallelism}$${saltB64}$${hashB64}`
        ElMessage.success(t('kdf.message.deriveSuccess'))
    } catch (e) {
        ElMessage.error(e.message || String(e))
    } finally {
        argon2.loading = false
    }
}

// ─── Password Hash state ─────────────────────────────────────────────────────
const pwdHash = reactive({
    password: '',
    algorithm: 'PBKDF2-SHA256',
    loading: false,
    result: '',
    verifyPassword: '',
    verifyHash: '',
    verifyLoading: false,
    verifyResult: null,
})

const phcHasherMap = {
    'PBKDF2-SHA256': { hasher: CryptoJS.algo.SHA256, label: 'pbkdf2-sha256' },
    'PBKDF2-SHA512': { hasher: CryptoJS.algo.SHA512, label: 'pbkdf2-sha512' },
}

const generatePasswordHash = () => {
    if (!pwdHash.password) {
        ElMessage.error(t('kdf.error.passwordRequired'))
        return
    }
    pwdHash.loading = true
    try {
        const saltHex = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex)
        const iterations = 100000
        const { hasher, label } = phcHasherMap[pwdHash.algorithm]

        const derived = CryptoJS.PBKDF2(pwdHash.password, saltHex, {
            keySize: 256 / 32,
            iterations,
            hasher,
        })
        const hashBase64 = derived.toString(CryptoJS.enc.Base64)
        const saltBase64 = btoa(saltHex.match(/.{1,2}/g).map(b => String.fromCharCode(parseInt(b, 16))).join(''))
        pwdHash.result = `$${label}$i=${iterations}$${saltBase64}$${hashBase64}`
        ElMessage.success(t('kdf.message.hashGenerateSuccess'))
    } catch (e) {
        ElMessage.error(t('kdf.error.hashGenerateFailed') + e.message)
    } finally {
        pwdHash.loading = false
    }
}

const verifyPasswordHash = () => {
    if (!pwdHash.verifyPassword) {
        ElMessage.error(t('kdf.error.verifyPasswordRequired'))
        return
    }
    if (!pwdHash.verifyHash) {
        ElMessage.error(t('kdf.error.verifyHashRequired'))
        return
    }
    pwdHash.verifyLoading = true
    pwdHash.verifyResult = null
    try {
        // Parse PHC string: $label$i=iterations$saltBase64$hashBase64
        const parts = pwdHash.verifyHash.split('$').filter(Boolean)
        if (parts.length !== 4) throw new Error('PHC 格式不正确，应为 $算法$i=迭代次数$盐$哈希')

        const [label, paramStr, saltBase64, expectedHashBase64] = parts
        const iterMatch = paramStr.match(/i=(\d+)/)
        if (!iterMatch) throw new Error('无法解析迭代次数')
        const iterations = parseInt(iterMatch[1], 10)

        // Decode salt from base64 back to hex
        const saltBin = atob(saltBase64)
        const saltHex = Array.from(saltBin).map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')

        const algoKey = label === 'pbkdf2-sha256' ? 'PBKDF2-SHA256' : 'PBKDF2-SHA512'
        if (!phcHasherMap[algoKey]) throw new Error('不支持的算法: ' + label)
        const { hasher } = phcHasherMap[algoKey]

        const derived = CryptoJS.PBKDF2(pwdHash.verifyPassword, saltHex, {
            keySize: 256 / 32,
            iterations,
            hasher,
        })
        const computedBase64 = derived.toString(CryptoJS.enc.Base64)
        pwdHash.verifyResult = computedBase64 === expectedHashBase64
    } catch (e) {
        ElMessage.error(t('kdf.error.verifyFailed') + e.message)
        pwdHash.verifyResult = false
    } finally {
        pwdHash.verifyLoading = false
    }
}

const clearPwdHash = () => {
    pwdHash.password = ''
    pwdHash.algorithm = 'PBKDF2-SHA256'
    pwdHash.result = ''
    pwdHash.verifyPassword = ''
    pwdHash.verifyHash = ''
    pwdHash.verifyResult = null
}

// ─── Shared helpers ──────────────────────────────────────────────────────────
const copyText = async (text, label) => {
    if (!text) return
    try {
        await navigator.clipboard.writeText(text)
        ElMessage.success(t('common.message.copySuccessWithLabel', { label }))
    } catch {
        ElMessage.error(t('common.message.copyManual'))
    }
}
</script>

<style scoped>
.kdf-tabs {
    border-radius: 8px;
}

.result-card {
    margin-top: 20px;
}

.input-with-btn {
    display: flex;
    gap: 8px;
    width: 100%;
}

.input-with-btn .el-input {
    flex: 1;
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
</style>
