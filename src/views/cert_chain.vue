<!--
 * @Author: wangzhengnan
 * @Date: 2026-03-24 00:00:00
 * @LastEditTime: 2026-03-24 00:00:00
 * @LastEditors: wangzhengnan
 * @FilePath: \crypt-tools\src\views\cert_chain.vue
 * @Description: 证书链验证工具（基于 node-forge）
-->
<template>
    <div class="container">
        <div class="title">{{ $t('certChain.title') }}</div>

        <!-- 输入区域 -->
        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>{{ $t('certChain.inputHeader') }}</span>
                </div>
            </template>
            <el-form label-position="top">
                <el-form-item :label="$t('certChain.pemLabel')">
                    <el-input
                        v-model="pemInput"
                        type="textarea"
                        :rows="10"
                        :placeholder="$t('certChain.pemPlaceholder')"
                        class="mono-textarea"
                    />
                </el-form-item>
                <el-form-item :label="$t('certChain.uploadLabel')">
                    <el-button @click="triggerFileInput" :icon="Upload">{{ $t('certChain.selectFileBtn') }}</el-button>
                    <span v-if="uploadedFileName" class="upload-filename">{{ uploadedFileName }}</span>
                    <input
                        ref="fileInputRef"
                        type="file"
                        accept=".pem,.crt,.cer"
                        style="display: none"
                        @change="onFileChange"
                    />
                </el-form-item>
                <el-form-item>
                    <el-button type="primary" @click="validateChain" :loading="processing">{{ $t('certChain.verifyBtn') }}</el-button>
                    <el-button @click="clearAll">{{ $t('common.button.clear') }}</el-button>
                </el-form-item>
            </el-form>
        </el-card>

        <!-- 结果区域 -->
        <div v-if="chainResult.length > 0" class="result-section">
            <!-- 摘要栏 -->
            <div class="summary-bar">
                <el-tag type="info" class="summary-tag">{{ $t('certChain.certCount', { n: chainResult.length }) }}</el-tag>
                <el-tag :type="isChainValid ? 'success' : 'danger'" class="summary-tag">
                    {{ isChainValid ? $t('certChain.chainValid') : $t('certChain.chainInvalid') }}
                </el-tag>
                <el-tag v-if="chainErrors.length > 0" type="warning" class="summary-tag">
                    {{ $t('certChain.errorCount', { n: chainErrors.length }) }}
                </el-tag>
            </div>

            <!-- 证书卡片列表 -->
            <div v-for="(item, idx) in chainResult" :key="idx" class="cert-chain-item">
                <el-card class="cert-card" :class="getCertCardClass(item)">
                    <template #header>
                        <div class="cert-card-header">
                            <div class="cert-position">
                                <el-icon v-if="item.position === 'rootCA'" class="position-icon root"><StarFilled /></el-icon>
                                <el-icon v-else-if="item.position === 'intermediateCA'" class="position-icon intermediate"><Connection /></el-icon>
                                <el-icon v-else class="position-icon leaf"><Document /></el-icon>
                                <span class="position-label" :class="item.position === 'rootCA' ? 'root' : item.position === 'intermediateCA' ? 'intermediate' : 'leaf'">
                                    {{ item.position === 'rootCA' ? $t('certChain.rootCA') : item.position === 'intermediateCA' ? $t('certChain.intermediateCA') : $t('certChain.leafCert') }}
                                </span>
                            </div>
                            <span class="cert-cn">{{ item.subjectCN }}</span>
                        </div>
                    </template>

                    <el-descriptions :column="2" border size="small">
                        <el-descriptions-item :label="$t('certChain.subject')">
                            <span class="mono-text">{{ item.subjectCN }}</span>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.issuer')">
                            <span class="mono-text">{{ item.issuerCN }}</span>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.serialNumber')" :span="2">
                            <span class="mono-text serial">{{ item.serialNumber }}</span>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.notBefore')">
                            {{ item.notBefore }}
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.notAfter')">
                            {{ item.notAfter }}
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.validityStatus')">
                            <el-tag :type="item.isExpired ? 'danger' : 'success'" size="small">
                                {{ item.isExpired ? $t('certChain.expired') : $t('certChain.valid') }}
                            </el-tag>
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.isCA')">
                            <el-tag :type="item.isCa ? 'warning' : 'info'" size="small">
                                {{ item.isCa ? $t('certChain.yes') : $t('certChain.no') }}
                            </el-tag>
                        </el-descriptions-item>
                        <el-descriptions-item v-if="item.keyUsage" :label="$t('certChain.keyUsage')" :span="2">
                            {{ item.keyUsage }}
                        </el-descriptions-item>
                        <el-descriptions-item :label="$t('certChain.signatureVerification')" :span="2">
                            <el-tag v-if="item.sigStatus === 'valid'" type="success" size="small">{{ $t('certChain.sigValid') }}</el-tag>
                            <el-tag v-else-if="item.sigStatus === 'unverifiable'" type="warning" size="small">{{ $t('certChain.sigUnverifiable') }}</el-tag>
                            <el-tag v-else type="danger" size="small">{{ $t('certChain.sigInvalid') }}</el-tag>
                        </el-descriptions-item>
                    </el-descriptions>
                </el-card>

                <!-- 链接箭头（非最后一张） -->
                <div v-if="idx < chainResult.length - 1" class="chain-arrow">
                    <el-icon><ArrowDown /></el-icon>
                    <span class="chain-arrow-label">{{ $t('certChain.issuedBy') }}</span>
                </div>
            </div>

            <!-- 错误信息 -->
            <div v-if="chainErrors.length > 0" class="error-section">
                <el-alert
                    v-for="(err, i) in chainErrors"
                    :key="i"
                    :title="err"
                    type="warning"
                    show-icon
                    :closable="false"
                    class="chain-error-alert"
                />
            </div>
        </div>

        <!-- 解析出错但无有效证书 -->
        <el-alert
            v-if="parseError"
            :title="parseError"
            type="error"
            show-icon
            :closable="false"
            style="margin-top: 16px;"
        />
    </div>
</template>

<script setup>
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Upload, StarFilled, Connection, Document, ArrowDown } from '@element-plus/icons-vue'

const { t } = useI18n()

// ─── Refs ───────────────────────────────────────────────────────────────────
const pemInput = ref('')
const fileInputRef = ref(null)
const uploadedFileName = ref('')
const processing = ref(false)
const chainResult = ref([])
const isChainValid = ref(false)
const chainErrors = ref([])
const parseError = ref('')

// ─── File helpers ────────────────────────────────────────────────────────────
const triggerFileInput = () => fileInputRef.value?.click()

const onFileChange = (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    uploadedFileName.value = file.name
    const reader = new FileReader()
    reader.onload = (ev) => {
        pemInput.value += (pemInput.value ? '\n' : '') + (ev.target.result || '').trim()
    }
    reader.readAsText(file)
    e.target.value = ''
}

// ─── Forge helpers ──────────────────────────────────────────────────────────
const loadForge = async () => {
    const mod = await import('node-forge')
    return mod.default || mod
}

const parsePEMBundle = (forge, pem) => {
    const certs = []
    const regex = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g
    const matches = pem.match(regex) || []
    for (const certPem of matches) {
        try {
            const cert = forge.pki.certificateFromPem(certPem)
            certs.push({ pem: certPem, cert, error: null })
        } catch (e) {
            certs.push({ pem: certPem, cert: null, error: e.message })
        }
    }
    return certs
}

const getCN = (name) => {
    try {
        const cn = name.getField('CN')
        if (cn) return cn.value
        return name.attributes.map(a => `${a.shortName || a.name}=${a.value}`).join(', ')
    } catch {
        return '(unknown)'
    }
}

const isSelfSigned = (c) => {
    try {
        return c.cert.subject.hash === c.cert.issuer.hash
    } catch {
        return false
    }
}

const sortChain = (certs) => {
    const valid = certs.filter(c => c.cert)
    if (valid.length === 0) return certs

    const bySubjectHash = {}
    for (const c of valid) {
        bySubjectHash[c.cert.subject.hash] = c
    }

    const roots = valid.filter(c => isSelfSigned(c))
    if (roots.length === 0) return certs

    const sorted = []
    let current = roots[0]
    const visited = new Set()
    while (current && !visited.has(current.cert.subject.hash)) {
        sorted.push(current)
        visited.add(current.cert.subject.hash)
        current = valid.find(c =>
            !visited.has(c.cert.subject.hash) &&
            c.cert.issuer.hash === current.cert.subject.hash
        )
    }

    // Append anything not reachable from root
    for (const c of certs) {
        if (!sorted.includes(c)) sorted.push(c)
    }
    return sorted
}

const verifySig = (child, parent) => {
    try {
        return parent.cert.verify(child.cert)
    } catch {
        return false
    }
}

const checkIsCA = (cert) => {
    try {
        const ext = cert.getExtension('basicConstraints')
        return !!(ext && ext.cA === true)
    } catch {
        return false
    }
}

const getKeyUsage = (cert) => {
    try {
        const ext = cert.getExtension('keyUsage')
        if (!ext) return ''
        const usages = []
        if (ext.digitalSignature) usages.push(t('certChain.kuDigitalSignature'))
        if (ext.nonRepudiation) usages.push(t('certChain.kuNonRepudiation'))
        if (ext.keyCertSign) usages.push(t('certChain.kuKeyCertSign'))
        if (ext.cRLSign) usages.push(t('certChain.kuCRLSign'))
        if (ext.keyEncipherment) usages.push(t('certChain.kuKeyEncipherment'))
        if (ext.dataEncipherment) usages.push(t('certChain.kuDataEncipherment'))
        if (ext.keyAgreement) usages.push(t('certChain.kuKeyAgreement'))
        return usages.join(', ')
    } catch {
        return ''
    }
}

const formatDate = (date) => {
    if (!date) return ''
    try {
        return date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
    } catch {
        return String(date)
    }
}

const getSerialHex = (cert) => {
    try {
        return cert.serialNumber
    } catch {
        return ''
    }
}

// ─── Main validation ─────────────────────────────────────────────────────────
const validateChain = async () => {
    parseError.value = ''
    chainResult.value = []
    chainErrors.value = []
    isChainValid.value = false

    if (!pemInput.value.trim()) {
        ElMessage.warning(t('certChain.message.inputRequired'))
        return
    }

    processing.value = true
    try {
        const forge = await loadForge()
        const parsed = parsePEMBundle(forge, pemInput.value)

        if (parsed.length === 0) {
            parseError.value = t('certChain.message.noCertFound')
            return
        }

        const sorted = sortChain(parsed)
        const errors = []
        const results = []
        let allSigsValid = true
        let anyExpired = false
        const now = new Date()

        for (let i = 0; i < sorted.length; i++) {
            const item = sorted[i]

            if (!item.cert) {
                errors.push(t('certChain.certParseFailed', { n: i + 1, error: item.error }))
                results.push({
                    subjectCN: t('certChain.certLabel', { n: i + 1 }),
                    issuerCN: '',
                    serialNumber: '',
                    notBefore: '',
                    notAfter: '',
                    isExpired: false,
                    isCa: false,
                    keyUsage: '',
                    sigStatus: 'invalid',
                    position: i === 0 ? 'rootCA' : 'leafCert',
                })
                allSigsValid = false
                continue
            }

            const cert = item.cert
            const isExpired = now < cert.validity.notBefore || now > cert.validity.notAfter
            if (isExpired) {
                anyExpired = true
                errors.push(t('certChain.certExpiredOrInvalid', { cn: getCN(cert.subject) }))
            }

            const isCa = checkIsCA(cert)

            // Determine chain position
            let position = 'leafCert'
            if (isSelfSigned(item) || i === 0) {
                position = 'rootCA'
            } else if (isCa) {
                position = 'intermediateCA'
            }

            // Verify signature
            let sigStatus = 'unverifiable'
            if (isSelfSigned(item)) {
                // Root: verify self-signature
                try {
                    const selfVerified = verifySig(item, item)
                    sigStatus = selfVerified ? 'valid' : 'invalid'
                    if (!selfVerified) {
                        allSigsValid = false
                        errors.push(t('certChain.rootSigFailed', { cn: getCN(cert.subject) }))
                    }
                } catch {
                    sigStatus = 'unverifiable'
                }
            } else if (i > 0 && sorted[i - 1].cert) {
                const parentValid = verifySig(item, sorted[i - 1])
                sigStatus = parentValid ? 'valid' : 'invalid'
                if (!parentValid) {
                    allSigsValid = false
                    errors.push(t('certChain.certSigMismatch', { cn: getCN(cert.subject) }))
                }
            }

            // Check issuer continuity (not for root)
            if (i > 0 && sorted[i - 1].cert) {
                const parentSubjectHash = sorted[i - 1].cert.subject.hash
                const thisIssuerHash = cert.issuer.hash
                if (parentSubjectHash !== thisIssuerHash) {
                    errors.push(t('certChain.chainBroken', { cn: getCN(cert.subject) }))
                }
            }

            results.push({
                subjectCN: getCN(cert.subject),
                issuerCN: getCN(cert.issuer),
                serialNumber: getSerialHex(cert),
                notBefore: formatDate(cert.validity.notBefore),
                notAfter: formatDate(cert.validity.notAfter),
                isExpired,
                isCa,
                keyUsage: getKeyUsage(cert),
                sigStatus,
                position,
            })
        }

        isChainValid.value = allSigsValid && !anyExpired && errors.length === 0
        chainResult.value = results
        chainErrors.value = errors

        if (isChainValid.value) {
            ElMessage.success(t('certChain.message.verifySuccess'))
        } else {
            ElMessage.warning(t('certChain.message.verifyWarning'))
        }
    } catch (e) {
        parseError.value = t('certChain.verifyError', { error: e.message })
        ElMessage.error(t('certChain.message.verifyFailed', { error: e.message }))
    } finally {
        processing.value = false
    }
}

const clearAll = () => {
    pemInput.value = ''
    uploadedFileName.value = ''
    chainResult.value = []
    chainErrors.value = []
    isChainValid.value = false
    parseError.value = ''
}

// ─── Card styling helper ─────────────────────────────────────────────────────
const getCertCardClass = (item) => {
    if (item.sigStatus === 'invalid' || item.isExpired) return 'cert-card--error'
    if (item.sigStatus === 'unverifiable') return 'cert-card--warning'
    return 'cert-card--ok'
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

.settings-card {
    margin-bottom: 20px;
}

.card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.upload-filename {
    margin-left: 12px;
    font-size: 13px;
    color: #606266;
}

.mono-textarea :deep(textarea) {
    font-family: 'Courier New', Courier, monospace;
    font-size: 12px;
}

/* ── Summary bar ── */
.result-section {
    margin-top: 20px;
}

.summary-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 20px;
    flex-wrap: wrap;
}

.summary-tag {
    font-size: 13px;
}

/* ── Certificate chain ── */
.cert-chain-item {
    display: flex;
    flex-direction: column;
    align-items: stretch;
}

.cert-card {
    margin-bottom: 0;
    border-left: 4px solid #dcdfe6;
}

.cert-card--ok {
    border-left-color: #67c23a;
}

.cert-card--warning {
    border-left-color: #e6a23c;
}

.cert-card--error {
    border-left-color: #f56c6c;
}

.cert-card-header {
    display: flex;
    align-items: center;
    gap: 12px;
}

.cert-position {
    display: flex;
    align-items: center;
    gap: 6px;
}

.position-icon {
    font-size: 18px;
}

.position-icon.root {
    color: #f56c6c;
}

.position-icon.intermediate {
    color: #e6a23c;
}

.position-icon.leaf {
    color: #67c23a;
}

.position-label {
    font-weight: 600;
    font-size: 13px;
    padding: 2px 8px;
    border-radius: 4px;
}

.position-label.root {
    background: #fef0f0;
    color: #f56c6c;
}

.position-label.intermediate {
    background: #fdf6ec;
    color: #e6a23c;
}

.position-label.leaf {
    background: #f0f9eb;
    color: #67c23a;
}

.cert-cn {
    font-size: 14px;
    font-weight: 500;
    color: #303133;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.mono-text {
    font-family: 'Courier New', Courier, monospace;
    font-size: 12px;
    word-break: break-all;
}

.serial {
    color: #606266;
}

/* ── Chain arrow ── */
.chain-arrow {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 8px 0;
    color: #909399;
}

.chain-arrow .el-icon {
    font-size: 20px;
}

.chain-arrow-label {
    font-size: 11px;
    margin-top: 2px;
}

/* ── Error section ── */
.error-section {
    margin-top: 16px;
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.chain-error-alert {
    margin-bottom: 0;
}
</style>
