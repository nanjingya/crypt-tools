<!--
 * @Author: wangzhengnan
 * @Date: 2026-03-24 00:00:00
 * @LastEditTime: 2026-03-24 00:00:00
 * @LastEditors: wangzhengnan
 * @FilePath: \crypt-tools\src\views\cert_chain.vue
 * @Description: 证书链验证工具（原生 X.509 解析，支持 SM2 / RSA / ECDSA / 抗量子及混合证书）
-->
<template>
    <div class="tool-container">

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
import { ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { pemBlocks, derToPem } from '@/utils/derCodec.js'
import { parseCertificateDer, verifySelf, verifyIssuedBy, UnsupportedSignatureError } from '@/utils/x509Native.js'
import { verifyPqcCertPem } from '@/utils/pqcCert.js'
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

// ─── Certificate parsing helpers（原生解析） ──────────────────────────────────
const OID_ALT_SIGNATURE_VALUE = '2.5.29.74'

const parsePEMBundle = (pem) => {
    const certs = []
    for (const block of pemBlocks(pem)) {
        if (!/^(X509 )?CERTIFICATE$/.test(block.label)) continue
        try {
            const cert = parseCertificateDer(block.der)
            certs.push({ pem: derToPem(block.der, 'CERTIFICATE'), cert, error: null })
        } catch (e) {
            certs.push({ pem: derToPem(block.der, 'CERTIFICATE'), cert: null, error: e.message })
        }
    }
    return certs
}

const getCN = (name) => {
    if (!name) return '(unknown)'
    return name.cn || name.str || '(unknown)'
}

const isSelfSigned = (c) => {
    try {
        return c.cert.selfIssued === true
    } catch {
        return false
    }
}

const sortChain = (certs) => {
    const valid = certs.filter(c => c.cert)
    if (valid.length === 0) return certs

    const roots = valid.filter(c => isSelfSigned(c))
    if (roots.length === 0) return certs

    const sorted = []
    let current = roots[0]
    const visited = new Set()
    while (current && !visited.has(current.cert.subject.str)) {
        sorted.push(current)
        visited.add(current.cert.subject.str)
        current = valid.find(c =>
            !visited.has(c.cert.subject.str) &&
            c.cert.issuer.str === current.cert.subject.str
        )
    }

    // Append anything not reachable from root
    for (const c of certs) {
        if (!sorted.includes(c)) sorted.push(c)
    }
    return sorted
}

/** 子证书由父证书公钥验签；返回 { valid: boolean } 或抛出 UnsupportedSignatureError */
const verifySig = async (child, parent) => {
    const r = await verifyIssuedBy(child.cert, parent.cert)
    return r.valid
}

/** 自签名（根）证书：用自身公钥验签 */
const verifySelfSig = async (item) => {
    const r = await verifySelf(item.cert)
    return r.valid
}

/** Catalyst 混合证书的备用签名（2.5.29.74）校验；非混合证书返回 null */
const verifyAltSig = async (item) => {
    if (!item.cert.extensions.some(e => e.oid === OID_ALT_SIGNATURE_VALUE)) return null
    try {
        const h = await verifyPqcCertPem(item.pem)
        return h.pqc ? h.pqc.valid : null
    } catch {
        return null
    }
}

const checkIsCA = (cert) => !!cert.isCA

const KEY_USAGE_LABELS = [
    ['digitalSignature', 'certChain.kuDigitalSignature'],
    ['nonRepudiation', 'certChain.kuNonRepudiation'],
    ['keyCertSign', 'certChain.kuKeyCertSign'],
    ['cRLSign', 'certChain.kuCRLSign'],
    ['keyEncipherment', 'certChain.kuKeyEncipherment'],
    ['dataEncipherment', 'certChain.kuDataEncipherment'],
    ['keyAgreement', 'certChain.kuKeyAgreement'],
]

const getKeyUsage = (cert) => {
    try {
        const ku = cert.keyUsage
        if (!ku) return ''
        return KEY_USAGE_LABELS.filter(([k]) => ku[k]).map(([, key]) => t(key)).join(', ')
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

const getSerialHex = (cert) => cert?.serialHex || ''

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
        const parsed = parsePEMBundle(pemInput.value)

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
            const isExpired = (cert.notBefore && now < cert.notBefore) || (cert.notAfter && now > cert.notAfter)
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
            try {
                if (isSelfSigned(item)) {
                    // Root: verify self-signature
                    const selfVerified = await verifySelfSig(item)
                    sigStatus = selfVerified ? 'valid' : 'invalid'
                    if (!selfVerified) {
                        allSigsValid = false
                        errors.push(t('certChain.rootSigFailed', { cn: getCN(cert.subject) }))
                    }
                } else if (i > 0 && sorted[i - 1].cert) {
                    const parentValid = await verifySig(item, sorted[i - 1])
                    sigStatus = parentValid ? 'valid' : 'invalid'
                    if (!parentValid) {
                        allSigsValid = false
                        errors.push(t('certChain.certSigMismatch', { cn: getCN(cert.subject) }))
                    }
                }
            } catch (e) {
                // 不支持的签名算法：标记为不可验证，而不是误判为失败
                sigStatus = 'unverifiable'
                if (!(e instanceof UnsupportedSignatureError)) {
                    sigStatus = 'invalid'
                    allSigsValid = false
                    errors.push(e.message)
                }
            }

            // Catalyst 混合证书：额外校验备用（抗量子）签名
            const altValid = await verifyAltSig(item)
            if (altValid === false) {
                sigStatus = 'invalid'
                allSigsValid = false
                errors.push(t('certChain.certSigMismatch', { cn: getCN(cert.subject) }))
            }

            // Check issuer continuity (not for root)
            if (i > 0 && sorted[i - 1].cert) {
                const parentSubject = sorted[i - 1].cert.subject.str
                const thisIssuer = cert.issuer.str
                if (parentSubject !== thisIssuer) {
                    errors.push(t('certChain.chainBroken', { cn: getCN(cert.subject) }))
                }
            }

            results.push({
                subjectCN: getCN(cert.subject),
                issuerCN: getCN(cert.issuer),
                serialNumber: getSerialHex(cert),
                notBefore: formatDate(cert.notBefore),
                notAfter: formatDate(cert.notAfter),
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

onMounted(() => {
    const saved = sessionStorage.getItem('cert-chain-input')
    if (saved) {
        pemInput.value = saved
        sessionStorage.removeItem('cert-chain-input')
        validateChain()
    }
})
</script>

<style scoped>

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
