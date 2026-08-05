<template>
    <div class="tool-container">
        <el-tabs type="border-card">

            <!-- Tab 1: PEM <-> DER -->
            <el-tab-pane :label="$t('format.tabs.pemDer')">
                <!-- PEM -> DER -->
                <el-card class="section-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('format.pemToDer.header') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('format.pemToDer.inputLabel')">
                            <el-input
                                v-model="pemToDer.input"
                                type="textarea"
                                :rows="6"
                                :placeholder="$t('format.pemToDer.placeholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('format.pemToDer.uploadLabel')">
                            <el-button @click="triggerFileInput('pemToDerFile')">
                                <el-icon><Upload /></el-icon>&nbsp;选择文件 (.pem / .crt / .cer)
                            </el-button>
                            <span v-if="pemToDer.fileName" class="filename-label">{{ pemToDer.fileName }}</span>
                            <input
                                ref="pemToDerFile"
                                type="file"
                                accept=".pem,.crt,.cer"
                                style="display:none"
                                @change="onPemToDerFileChange"
                            />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" @click="convertPemToDer">{{ $t('common.button.convert') }}</el-button>
                        </el-form-item>
                        <el-form-item v-if="pemToDer.output" :label="$t('format.pemToDer.outputLabel')">
                            <el-input
                                v-model="pemToDer.output"
                                type="textarea"
                                :rows="4"
                                readonly
                                class="output-textarea"
                            />
                            <div class="btn-row">
                                <el-button size="small" type="success" @click="copyText(pemToDer.output)">
                                    <el-icon><DocumentCopy /></el-icon>&nbsp;{{ $t('common.button.copy') }}
                                </el-button>
                                <el-button size="small" type="primary" @click="downloadDer">
                                    <el-icon><Download /></el-icon>&nbsp;{{ $t('format.pemToDer.downloadBtn') }}
                                </el-button>
                            </div>
                        </el-form-item>
                    </el-form>
                </el-card>

                <!-- DER -> PEM -->
                <el-card class="section-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('format.derToPem.header') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('format.derToPem.uploadLabel')">
                            <el-button @click="triggerFileInput('derToPemFile')">
                                <el-icon><Upload /></el-icon>&nbsp;选择文件 (.der / .cer)
                            </el-button>
                            <span v-if="derToPem.fileName" class="filename-label">{{ derToPem.fileName }}</span>
                            <input
                                ref="derToPemFile"
                                type="file"
                                accept=".der,.cer"
                                style="display:none"
                                @change="onDerToPemFileChange"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('format.derToPem.hexLabel')">
                            <el-input
                                v-model="derToPem.hexInput"
                                type="textarea"
                                :rows="4"
                                :placeholder="$t('format.derToPem.hexPlaceholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('format.derToPem.pemTypeLabel')">
                            <el-select v-model="derToPem.pemType" style="width:260px">
                                <el-option label="CERTIFICATE" value="CERTIFICATE" />
                                <el-option label="PRIVATE KEY (PKCS#8)" value="PRIVATE KEY" />
                                <el-option label="PUBLIC KEY" value="PUBLIC KEY" />
                                <el-option label="RSA PRIVATE KEY (PKCS#1)" value="RSA PRIVATE KEY" />
                                <el-option label="RSA PUBLIC KEY" value="RSA PUBLIC KEY" />
                            </el-select>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" @click="convertDerToPem">{{ $t('common.button.convert') }}</el-button>
                        </el-form-item>
                        <el-form-item v-if="derToPem.output" :label="$t('format.derToPem.outputLabel')">
                            <CopyTextarea v-model="derToPem.output" :rows="8" placeholder="" readonly />
                        </el-form-item>
                    </el-form>
                </el-card>
            </el-tab-pane>

            <!-- Tab 2: 密钥格式转换 -->
            <el-tab-pane :label="$t('format.tabs.keyFormat')">
                <el-card class="section-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('format.keyConvert.header') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('format.keyConvert.inputLabel')">
                            <el-input
                                v-model="keyConvert.input"
                                type="textarea"
                                :rows="8"
                                :placeholder="$t('format.keyConvert.placeholder')"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('format.keyConvert.uploadLabel')">
                            <el-button @click="triggerFileInput('keyConvertFile')">
                                <el-icon><Upload /></el-icon>&nbsp;选择文件
                            </el-button>
                            <span v-if="keyConvert.fileName" class="filename-label">{{ keyConvert.fileName }}</span>
                            <input
                                ref="keyConvertFile"
                                type="file"
                                accept=".pem,.key"
                                style="display:none"
                                @change="onKeyConvertFileChange"
                            />
                        </el-form-item>
                        <el-form-item :label="$t('format.keyConvert.directionLabel')">
                            <el-radio-group v-model="keyConvert.direction">
                                <el-radio value="pkcs1to8">PKCS#1 → PKCS#8</el-radio>
                                <el-radio value="pkcs8to1">PKCS#8 → PKCS#1</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" @click="convertKeyFormat">{{ $t('common.button.convert') }}</el-button>
                            <el-button @click="clearKeyConvert">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                        <el-form-item v-if="keyConvert.output" :label="$t('format.keyConvert.outputLabel')">
                            <CopyTextarea v-model="keyConvert.output" :rows="8" placeholder="" readonly />
                        </el-form-item>
                    </el-form>
                    <el-alert
                        :title="$t('format.keyConvert.alertTitle')"
                        type="info"
                        :closable="false"
                        show-icon
                        class="format-note"
                    >
                        <template #default>
                            <p>
                                <b>PKCS#1</b>（<code>-----BEGIN RSA PRIVATE KEY-----</code>）：传统 OpenSSL 格式，仅支持 RSA 密钥，头部直接包含 RSA 参数。
                            </p>
                            <p>
                                <b>PKCS#8</b>（<code>-----BEGIN PRIVATE KEY-----</code>）：通用私钥格式，支持多种算法（RSA、EC 等），Java/现代工具更常用此格式。
                            </p>
                        </template>
                    </el-alert>
                </el-card>
            </el-tab-pane>

            <!-- Tab 3: PKCS#12 -->
            <el-tab-pane :label="$t('format.tabs.pkcs12')">
                <el-tabs type="card">
                    <!-- 创建 P12 -->
                    <el-tab-pane :label="$t('format.pkcs12.createTab')">
                        <el-card class="section-card">
                            <template #header>
                                <div class="card-header">
                                    <span>{{ $t('format.pkcs12.createHeader') }}</span>
                                </div>
                            </template>
                            <el-form label-position="top">
                                <el-form-item :label="$t('format.pkcs12.certLabel')">
                                    <el-input
                                        v-model="p12Create.certPem"
                                        type="textarea"
                                        :rows="6"
                                        :placeholder="$t('format.pkcs12.certPlaceholder')"
                                    />
                                    <div class="btn-row-top">
                                        <el-button size="small" @click="triggerFileInput('p12CreateCertFile')">
                                            <el-icon><Upload /></el-icon>&nbsp;{{ $t('format.pkcs12.uploadCertBtn') }}
                                        </el-button>
                                        <span v-if="p12Create.certFileName" class="filename-label">{{ p12Create.certFileName }}</span>
                                        <input
                                            ref="p12CreateCertFile"
                                            type="file"
                                            accept=".pem,.crt,.cer"
                                            style="display:none"
                                            @change="(e) => onTextFileChange(e, 'p12Create', 'certPem', 'certFileName')"
                                        />
                                    </div>
                                </el-form-item>
                                <el-form-item :label="$t('format.pkcs12.keyLabel')">
                                    <el-input
                                        v-model="p12Create.keyPem"
                                        type="textarea"
                                        :rows="6"
                                        :placeholder="$t('format.pkcs12.keyPlaceholder')"
                                    />
                                    <div class="btn-row-top">
                                        <el-button size="small" @click="triggerFileInput('p12CreateKeyFile')">
                                            <el-icon><Upload /></el-icon>&nbsp;{{ $t('format.pkcs12.uploadKeyBtn') }}
                                        </el-button>
                                        <span v-if="p12Create.keyFileName" class="filename-label">{{ p12Create.keyFileName }}</span>
                                        <input
                                            ref="p12CreateKeyFile"
                                            type="file"
                                            accept=".pem,.key"
                                            style="display:none"
                                            @change="(e) => onTextFileChange(e, 'p12Create', 'keyPem', 'keyFileName')"
                                        />
                                    </div>
                                </el-form-item>
                                <el-form-item :label="$t('format.pkcs12.passwordLabel')">
                                    <el-input
                                        v-model="p12Create.password"
                                        type="password"
                                        show-password
                                        :placeholder="$t('format.pkcs12.passwordPlaceholder')"
                                        style="max-width:400px"
                                    />
                                </el-form-item>
                                <el-form-item :label="$t('format.pkcs12.friendlyNameLabel')">
                                    <el-input
                                        v-model="p12Create.friendlyName"
                                        placeholder="如：My Certificate"
                                        style="max-width:400px"
                                    />
                                </el-form-item>
                                <el-form-item>
                                    <el-button type="primary" @click="createP12">{{ $t('format.pkcs12.createBtn') }}</el-button>
                                    <el-button
                                        type="success"
                                        :disabled="!p12Create.result"
                                        @click="downloadP12"
                                    >
                                        <el-icon><Download /></el-icon>&nbsp;{{ $t('format.pkcs12.downloadBtn') }}
                                    </el-button>
                                    <el-button @click="clearP12Create">{{ $t('common.button.clear') }}</el-button>
                                </el-form-item>
                                <el-alert
                                    v-if="p12Create.result"
                                    :title="$t('format.pkcs12.createSuccess')"
                                    type="success"
                                    show-icon
                                    :closable="false"
                                />
                            </el-form>
                        </el-card>
                    </el-tab-pane>

                    <!-- 解析 P12 -->
                    <el-tab-pane :label="$t('format.pkcs12.parseTab')">
                        <el-card class="section-card">
                            <template #header>
                                <div class="card-header">
                                    <span>{{ $t('format.pkcs12.parseHeader') }}</span>
                                </div>
                            </template>
                            <el-form label-position="top">
                                <el-form-item :label="$t('format.pkcs12.uploadFileLabel')">
                                    <el-button @click="triggerFileInput('p12ParseFile')">
                                        <el-icon><Upload /></el-icon>&nbsp;选择文件 (.p12 / .pfx)
                                    </el-button>
                                    <span v-if="p12Parse.fileName" class="filename-label">{{ p12Parse.fileName }}</span>
                                    <input
                                        ref="p12ParseFile"
                                        type="file"
                                        accept=".p12,.pfx"
                                        style="display:none"
                                        @change="onP12ParseFileChange"
                                    />
                                </el-form-item>
                                <el-form-item :label="$t('format.pkcs12.parsePasswordLabel')">
                                    <el-input
                                        v-model="p12Parse.password"
                                        type="password"
                                        show-password
                                        :placeholder="$t('format.pkcs12.parsePasswordPlaceholder')"
                                        style="max-width:400px"
                                    />
                                </el-form-item>
                                <el-form-item>
                                    <el-button type="primary" @click="parseP12">{{ $t('common.button.parse') }}</el-button>
                                    <el-button @click="clearP12Parse">{{ $t('common.button.clear') }}</el-button>
                                </el-form-item>
                            </el-form>

                            <!-- 解析结果 -->
                            <div v-if="p12Parse.parsed">
                                <el-divider>{{ $t('format.pkcs12.parseResultDivider') }}</el-divider>

                                <!-- 证书信息 -->
                                <template v-if="p12Parse.certInfo">
                                    <el-descriptions :title="$t('format.pkcs12.certInfoTitle')" :column="2" border class="result-desc">
                                        <el-descriptions-item :label="$t('format.pkcs12.subject')">{{ p12Parse.certInfo.subject }}</el-descriptions-item>
                                        <el-descriptions-item :label="$t('format.pkcs12.issuer')">{{ p12Parse.certInfo.issuer }}</el-descriptions-item>
                                        <el-descriptions-item :label="$t('format.pkcs12.notBefore')">{{ p12Parse.certInfo.notBefore }}</el-descriptions-item>
                                        <el-descriptions-item :label="$t('format.pkcs12.notAfter')">{{ p12Parse.certInfo.notAfter }}</el-descriptions-item>
                                        <el-descriptions-item :label="$t('format.pkcs12.serialNumber')" :span="2">{{ p12Parse.certInfo.serialNumber }}</el-descriptions-item>
                                    </el-descriptions>
                                </template>

                                <el-form label-position="top">
                                    <el-form-item v-if="p12Parse.certPem" :label="$t('format.pkcs12.certPemLabel')">
                                        <CopyTextarea v-model="p12Parse.certPem" :rows="8" placeholder="" readonly />
                                    </el-form-item>
                                    <el-form-item v-if="p12Parse.keyPem" :label="$t('format.pkcs12.keyPemLabel')">
                                        <CopyTextarea v-model="p12Parse.keyPem" :rows="8" placeholder="" readonly />
                                    </el-form-item>
                                    <el-alert
                                        v-if="!p12Parse.certPem && !p12Parse.keyPem"
                                        :title="$t('format.pkcs12.noCertOrKey')"
                                        type="warning"
                                        show-icon
                                        :closable="false"
                                    />
                                </el-form>
                            </div>
                        </el-card>
                    </el-tab-pane>
                </el-tabs>
            </el-tab-pane>

            <!-- Tab 4: CMS / PKCS#7 -->
            <el-tab-pane :label="$t('format.tabs.cms')">
                <el-alert
                    type="info"
                    :closable="false"
                    show-icon
                    :title="$t('format.cms.alertTitle')"
                    style="margin-bottom: 16px;"
                />
                <el-tabs type="border-card">
                    <el-tab-pane :label="$t('format.cms.signTab')">
                        <el-card class="section-card">
                            <template #header>
                                <div class="card-header"><span>{{ $t('format.cms.signHeader') }}</span></div>
                            </template>
                            <el-form label-position="top">
                                <el-form-item :label="$t('format.cms.contentLabel')">
                                    <el-input
                                        v-model="cms.sign.content"
                                        type="textarea"
                                        :rows="4"
                                        :placeholder="$t('format.cms.contentPlaceholder')"
                                    />
                                </el-form-item>
                                <el-form-item :label="$t('format.cms.certLabel')">
                                    <el-input
                                        v-model="cms.sign.certPem"
                                        type="textarea"
                                        :rows="5"
                                        :placeholder="$t('format.cms.certPlaceholder')"
                                        class="mono-textarea"
                                    />
                                </el-form-item>
                                <el-form-item :label="$t('format.cms.keyLabel')">
                                    <el-input
                                        v-model="cms.sign.keyPem"
                                        type="textarea"
                                        :rows="5"
                                        :placeholder="$t('format.cms.keyPlaceholder')"
                                        class="mono-textarea"
                                    />
                                </el-form-item>
                                <el-form-item>
                                    <el-button type="primary" @click="doCmsSign">{{ $t('format.cms.signBtn') }}</el-button>
                                    <el-button @click="clearCmsSign">{{ $t('common.button.clear') }}</el-button>
                                </el-form-item>
                                <el-form-item v-if="cms.sign.output" :label="$t('format.cms.outputLabel')">
                                    <CopyTextarea v-model="cms.sign.output" :rows="10" placeholder="" readonly />
                                </el-form-item>
                            </el-form>
                        </el-card>
                    </el-tab-pane>
                    <el-tab-pane :label="$t('format.cms.verifyTab')">
                        <el-card class="section-card">
                            <template #header>
                                <div class="card-header"><span>{{ $t('format.cms.verifyHeader') }}</span></div>
                            </template>
                            <el-form label-position="top">
                                <el-form-item :label="$t('format.cms.p7Label')">
                                    <el-input
                                        v-model="cms.verify.input"
                                        type="textarea"
                                        :rows="8"
                                        :placeholder="$t('format.cms.p7Placeholder')"
                                        class="mono-textarea"
                                    />
                                </el-form-item>
                                <el-form-item>
                                    <el-button type="primary" @click="doCmsVerify">{{ $t('format.cms.verifyBtn') }}</el-button>
                                    <el-button @click="clearCmsVerify">{{ $t('common.button.clear') }}</el-button>
                                </el-form-item>
                            </el-form>
                            <div v-if="cms.verify.done">
                                <el-alert
                                    :type="cms.verify.valid ? 'success' : 'error'"
                                    :title="cms.verify.valid ? $t('format.cms.verifyOk') : $t('format.cms.verifyFail')"
                                    show-icon
                                    :closable="false"
                                    style="margin-bottom: 12px;"
                                />
                                <el-descriptions :column="1" border>
                                    <el-descriptions-item :label="$t('format.cms.signerLabel')">
                                        {{ cms.verify.signer || '-' }}
                                    </el-descriptions-item>
                                    <el-descriptions-item :label="$t('format.cms.contentOutLabel')">
                                        <pre class="cms-content">{{ cms.verify.content }}</pre>
                                    </el-descriptions-item>
                                </el-descriptions>
                            </div>
                        </el-card>
                    </el-tab-pane>
                </el-tabs>
            </el-tab-pane>

        </el-tabs>
    </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { ElMessage } from 'element-plus'
import { useI18n } from 'vue-i18n'
import { Upload, Download, DocumentCopy } from '@element-plus/icons-vue'
import forge from 'node-forge'
import CopyTextarea from './component/copy_textarea.vue'
import { cmsSignDetached, cmsVerify } from '@/utils/cmsSign.js'

const { t } = useI18n()

// ─── Utility ──────────────────────────────────────────────────────────────────

const triggerFileInput = (refName) => {
    const el = fileRefs[refName]?.value
    if (el) el.click()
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
    } catch (e) {
        ElMessage.error(t('common.message.copyFailed') + e.message)
    }
}

const downloadFile = (bytes, filename, mimeType) => {
    const blob = new Blob([bytes], { type: mimeType })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
}

// Read a file as text
const readFileAsText = (file) => {
    return new Promise((resolve, reject) => {
        const reader = new FileReader()
        reader.onload = (e) => resolve(e.target.result)
        reader.onerror = () => reject(new Error('文件读取失败'))
        reader.readAsText(file)
    })
}

// Read a file as ArrayBuffer
const readFileAsArrayBuffer = (file) => {
    return new Promise((resolve, reject) => {
        const reader = new FileReader()
        reader.onload = (e) => resolve(e.target.result)
        reader.onerror = () => reject(new Error('文件读取失败'))
        reader.readAsArrayBuffer(file)
    })
}

// Convert ArrayBuffer to forge binary string
const arrayBufferToBinaryString = (buffer) => {
    const bytes = new Uint8Array(buffer)
    let binary = ''
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i])
    }
    return binary
}

// Convert forge binary string to Uint8Array
const binaryStringToUint8Array = (binaryStr) => {
    const arr = new Uint8Array(binaryStr.length)
    for (let i = 0; i < binaryStr.length; i++) {
        arr[i] = binaryStr.charCodeAt(i)
    }
    return arr
}

// Format binary string as colon-separated hex
const binaryToHex = (binaryStr) => {
    return Array.from(binaryStr)
        .map(c => c.charCodeAt(0).toString(16).padStart(2, '0'))
        .join(':')
        .toUpperCase()
}

// Parse hex input (with or without colons/spaces) or base64 to forge binary string
const parseHexOrBase64ToBinary = (input) => {
    const trimmed = input.trim()
    // Check if it looks like hex (only hex chars, colons, spaces)
    if (/^[0-9a-fA-F :]+$/.test(trimmed)) {
        const hexClean = trimmed.replace(/[^0-9a-fA-F]/g, '')
        if (hexClean.length % 2 !== 0) {
            throw new Error('Hex 字符串长度无效（应为偶数个字符）')
        }
        let binary = ''
        for (let i = 0; i < hexClean.length; i += 2) {
            binary += String.fromCharCode(parseInt(hexClean.substring(i, 2 + i), 16))
        }
        return binary
    }
    // Treat as base64
    try {
        return forge.util.decode64(trimmed.replace(/\s/g, ''))
    } catch {
        throw new Error('无法解析输入：请输入有效的 Hex 或 Base64 字符串')
    }
}

// Extract certificate info for display
const extractCertInfo = (cert) => {
    const dnToString = (dn) => {
        if (!dn || !dn.attributes) return ''
        return dn.attributes
            .map(a => `${a.shortName || a.type}=${a.value}`)
            .join(', ')
    }
    return {
        subject: dnToString(cert.subject),
        issuer: dnToString(cert.issuer),
        notBefore: cert.validity?.notBefore?.toLocaleString() ?? '',
        notAfter: cert.validity?.notAfter?.toLocaleString() ?? '',
        serialNumber: cert.serialNumber ?? '',
    }
}

// ─── Template refs ─────────────────────────────────────────────────────────────

const pemToDerFile = ref(null)
const derToPemFile = ref(null)
const keyConvertFile = ref(null)
const p12CreateCertFile = ref(null)
const p12CreateKeyFile = ref(null)
const p12ParseFile = ref(null)

const fileRefs = {
    pemToDerFile,
    derToPemFile,
    keyConvertFile,
    p12CreateCertFile,
    p12CreateKeyFile,
    p12ParseFile,
}

// ─── Tab 1: PEM → DER ──────────────────────────────────────────────────────────

const pemToDer = reactive({
    input: '',
    fileName: '',
    output: '',
    _derBytes: null, // keep raw bytes for download
})

const onPemToDerFileChange = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
        pemToDer.input = await readFileAsText(file)
        pemToDer.fileName = file.name
    } catch (e) {
        ElMessage.error(t('common.message.readFileFailed') + e.message)
    }
    event.target.value = ''
}

const convertPemToDer = () => {
    try {
        const input = pemToDer.input.trim()
        if (!input) {
            ElMessage.warning(t('format.pemToDer.emptyWarning'))
            return
        }
        const decoded = forge.pem.decode(input)
        if (!decoded || decoded.length === 0) {
            ElMessage.error(t('format.pemToDer.parseError'))
            return
        }
        const derBinaryStr = decoded[0].body
        pemToDer._derBytes = binaryStringToUint8Array(derBinaryStr)
        pemToDer.output = binaryToHex(derBinaryStr)
        ElMessage.success(t('common.message.convertSuccess'))
    } catch (e) {
        ElMessage.error(t('common.message.convertFailed') + e.message)
    }
}

const downloadDer = () => {
    if (!pemToDer._derBytes) {
        ElMessage.warning(t('common.message.convertFirst'))
        return
    }
    downloadFile(pemToDer._derBytes, 'output.der', 'application/octet-stream')
}

// ─── Tab 1: DER → PEM ──────────────────────────────────────────────────────────

const derToPem = reactive({
    hexInput: '',
    fileName: '',
    pemType: 'CERTIFICATE',
    output: '',
    _binaryStr: '', // loaded from file
})

const onDerToPemFileChange = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
        const buffer = await readFileAsArrayBuffer(file)
        derToPem._binaryStr = arrayBufferToBinaryString(buffer)
        derToPem.fileName = file.name
        derToPem.hexInput = '' // clear manual input when file is loaded
        ElMessage.success(`已加载文件: ${file.name}`)
    } catch (e) {
        ElMessage.error(t('common.message.readFileFailed') + e.message)
    }
    event.target.value = ''
}

const convertDerToPem = () => {
    try {
        let binaryStr = ''
        if (derToPem._binaryStr) {
            binaryStr = derToPem._binaryStr
        } else if (derToPem.hexInput.trim()) {
            binaryStr = parseHexOrBase64ToBinary(derToPem.hexInput)
        } else {
            ElMessage.warning(t('format.derToPem.emptyWarning'))
            return
        }
        const pemObj = { type: derToPem.pemType, body: binaryStr }
        derToPem.output = forge.pem.encode(pemObj)
        ElMessage.success(t('common.message.convertSuccess'))
    } catch (e) {
        ElMessage.error(t('common.message.convertFailed') + e.message)
    }
}

// ─── Tab 2: 密钥格式转换 ────────────────────────────────────────────────────────

const keyConvert = reactive({
    input: '',
    fileName: '',
    direction: 'pkcs1to8',
    output: '',
})

const onKeyConvertFileChange = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
        keyConvert.input = await readFileAsText(file)
        keyConvert.fileName = file.name
    } catch (e) {
        ElMessage.error(t('common.message.readFileFailed') + e.message)
    }
    event.target.value = ''
}

const convertKeyFormat = () => {
    try {
        const input = keyConvert.input.trim()
        if (!input) {
            ElMessage.warning(t('format.keyConvert.emptyWarning'))
            return
        }
        if (keyConvert.direction === 'pkcs1to8') {
            // PKCS#1 -> PKCS#8
            const privateKey = forge.pki.privateKeyFromPem(input)
            const asn1 = forge.pki.privateKeyToAsn1(privateKey)
            const pkcs8Asn1 = forge.pki.wrapRsaPrivateKey(asn1)
            keyConvert.output = forge.pki.privateKeyInfoToPem(pkcs8Asn1)
        } else {
            // PKCS#8 -> PKCS#1
            const privateKey = forge.pki.privateKeyFromPem(input)
            keyConvert.output = forge.pki.privateKeyToPem(privateKey)
        }
        ElMessage.success(t('common.message.convertSuccess'))
    } catch (e) {
        ElMessage.error(t('common.message.convertFailed') + e.message)
    }
}

const clearKeyConvert = () => {
    keyConvert.input = ''
    keyConvert.fileName = ''
    keyConvert.output = ''
}

// ─── Tab 3: PKCS#12 Create ─────────────────────────────────────────────────────

const p12Create = reactive({
    certPem: '',
    certFileName: '',
    keyPem: '',
    keyFileName: '',
    password: '',
    friendlyName: '',
    result: null, // Uint8Array
})

// Generic handler for text file uploads into a reactive target object
const onTextFileChange = async (event, targetObj, textField, nameField) => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
        const targets = { p12Create }
        targets[targetObj][textField] = await readFileAsText(file)
        targets[targetObj][nameField] = file.name
    } catch (e) {
        ElMessage.error(t('common.message.readFileFailed') + e.message)
    }
    event.target.value = ''
}

const createP12 = () => {
    try {
        if (!p12Create.certPem.trim()) {
            ElMessage.warning(t('format.pkcs12.certRequired'))
            return
        }
        if (!p12Create.keyPem.trim()) {
            ElMessage.warning(t('format.pkcs12.keyRequired'))
            return
        }
        const cert = forge.pki.certificateFromPem(p12Create.certPem.trim())
        const privateKey = forge.pki.privateKeyFromPem(p12Create.keyPem.trim())
        const password = p12Create.password || null
        const options = {
            algorithm: '3des',
        }
        if (p12Create.friendlyName) {
            options.friendlyName = p12Create.friendlyName
        }
        const p12Asn1 = forge.pkcs12.toPkcs12Asn1(privateKey, [cert], password, options)
        const p12Der = forge.asn1.toDer(p12Asn1)
        const p12Bytes = p12Der.getBytes()
        p12Create.result = binaryStringToUint8Array(p12Bytes)
        ElMessage.success(t('format.pkcs12.createSuccessMsg'))
    } catch (e) {
        ElMessage.error(t('common.message.createFailed') + e.message)
    }
}

const downloadP12 = () => {
    if (!p12Create.result) {
        ElMessage.warning(t('format.pkcs12.createFirst'))
        return
    }
    const name = p12Create.friendlyName
        ? p12Create.friendlyName.replace(/[^a-zA-Z0-9_-]/g, '_') + '.p12'
        : 'output.p12'
    downloadFile(p12Create.result, name, 'application/x-pkcs12')
}

const clearP12Create = () => {
    p12Create.certPem = ''
    p12Create.certFileName = ''
    p12Create.keyPem = ''
    p12Create.keyFileName = ''
    p12Create.password = ''
    p12Create.friendlyName = ''
    p12Create.result = null
}

// ─── Tab 3: PKCS#12 Parse ──────────────────────────────────────────────────────

const p12Parse = reactive({
    fileName: '',
    password: '',
    _binaryStr: '',
    parsed: false,
    certPem: '',
    keyPem: '',
    certInfo: null,
})

const onP12ParseFileChange = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
        const buffer = await readFileAsArrayBuffer(file)
        p12Parse._binaryStr = arrayBufferToBinaryString(buffer)
        p12Parse.fileName = file.name
        // Reset parse results
        p12Parse.parsed = false
        p12Parse.certPem = ''
        p12Parse.keyPem = ''
        p12Parse.certInfo = null
        ElMessage.success(`已加载文件: ${file.name}`)
    } catch (e) {
        ElMessage.error(t('common.message.readFileFailed') + e.message)
    }
    event.target.value = ''
}

const parseP12 = () => {
    try {
        if (!p12Parse._binaryStr) {
            ElMessage.warning(t('format.pkcs12.uploadFirst'))
            return
        }
        const password = p12Parse.password || null

        const p12Asn1 = forge.asn1.fromDer(p12Parse._binaryStr)
        const p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, password)

        let certPem = ''
        let keyPem = ''
        let certInfo = null

        // Iterate safe contents to find certs and keys
        for (const safeContent of p12.safeContents) {
            for (const safeBag of safeContent.safeBags) {
                if (safeBag.type === forge.pki.oids.certBag && safeBag.cert) {
                    certPem = forge.pki.certificateToPem(safeBag.cert)
                    certInfo = extractCertInfo(safeBag.cert)
                } else if (
                    (safeBag.type === forge.pki.oids.pkcs8ShroudedKeyBag ||
                     safeBag.type === forge.pki.oids.keyBag) &&
                    safeBag.key
                ) {
                    keyPem = forge.pki.privateKeyToPem(safeBag.key)
                }
            }
        }

        p12Parse.certPem = certPem
        p12Parse.keyPem = keyPem
        p12Parse.certInfo = certInfo
        p12Parse.parsed = true
        ElMessage.success(t('common.message.parseSuccess'))
    } catch (e) {
        ElMessage.error(t('common.message.parseFailed') + e.message)
    }
}

const clearP12Parse = () => {
    p12Parse.fileName = ''
    p12Parse.password = ''
    p12Parse._binaryStr = ''
    p12Parse.parsed = false
    p12Parse.certPem = ''
    p12Parse.keyPem = ''
    p12Parse.certInfo = null
}

// ─── Tab 4: CMS / PKCS#7 ───────────────────────────────────────────────────────

const cms = reactive({
    sign: {
        content: '',
        certPem: '',
        keyPem: '',
        output: '',
    },
    verify: {
        input: '',
        done: false,
        valid: false,
        content: '',
        signer: '',
    },
})

const doCmsSign = () => {
    try {
        if (!cms.sign.content) {
            ElMessage.warning(t('format.cms.contentRequired'))
            return
        }
        if (!cms.sign.certPem.trim() || !cms.sign.keyPem.trim()) {
            ElMessage.warning(t('format.cms.certKeyRequired'))
            return
        }
        cms.sign.output = cmsSignDetached(cms.sign.content, cms.sign.certPem.trim(), cms.sign.keyPem.trim())
        ElMessage.success(t('format.cms.signSuccess'))
    } catch (e) {
        ElMessage.error(t('format.cms.signFailed', { error: e.message || String(e) }))
    }
}

const clearCmsSign = () => {
    cms.sign.content = ''
    cms.sign.certPem = ''
    cms.sign.keyPem = ''
    cms.sign.output = ''
}

const doCmsVerify = () => {
    try {
        if (!cms.verify.input.trim()) {
            ElMessage.warning(t('format.cms.p7Required'))
            return
        }
        const result = cmsVerify(cms.verify.input.trim())
        cms.verify.done = true
        cms.verify.valid = !!result.valid
        cms.verify.content = result.content || ''
        cms.verify.signer = result.signerCertSubject || ''
        if (result.valid) {
            ElMessage.success(t('format.cms.verifyOk'))
        } else {
            ElMessage.error(t('format.cms.verifyFail'))
        }
    } catch (e) {
        cms.verify.done = false
        ElMessage.error(t('format.cms.verifyFailed', { error: e.message || String(e) }))
    }
}

const clearCmsVerify = () => {
    cms.verify.input = ''
    cms.verify.done = false
    cms.verify.valid = false
    cms.verify.content = ''
    cms.verify.signer = ''
}
</script>

<style scoped>
.section-card {
    margin-bottom: 20px;
    margin-top: 16px;
}


.filename-label {
    margin-left: 10px;
    color: #606266;
    font-size: 13px;
}

.output-textarea {
    width: 100%;
    font-family: 'Courier New', Courier, monospace;
    font-size: 13px;
}

.btn-row {
    display: flex;
    gap: 8px;
    margin-top: 8px;
}

.btn-row-top {
    margin-top: 8px;
    display: flex;
    align-items: center;
}

.format-note {
    margin-top: 16px;
}

.format-note p {
    margin: 4px 0;
    font-size: 13px;
    line-height: 1.6;
}

.result-desc {
    margin-bottom: 16px;
}

.mono-textarea :deep(textarea) {
    font-family: 'Courier New', Courier, monospace;
    font-size: 13px;
}

.cms-content {
    margin: 0;
    white-space: pre-wrap;
    word-break: break-all;
    font-family: 'Courier New', Courier, monospace;
    font-size: 13px;
}
</style>
