<!--
 * @Author: wangzhengnan
 * @Date: 2026-03-24 00:00:00
 * @LastEditTime: 2026-03-24 00:00:00
 * @LastEditors: wangzhengnan
 * @FilePath: \crypt-tools\src\views\cert_compare.vue
 * @Description: 证书对比工具（基于 @lapo/asn1js）
-->
<template>
    <div class="container">
        <div class="title">{{ $t('certCompare.title') }}</div>

        <!-- 输入区域：两列 -->
        <el-row :gutter="16" class="input-row">
            <!-- 证书 A -->
            <el-col :xs="24" :sm="12">
                <el-card class="cert-input-card">
                    <template #header>
                        <div class="card-header">
                            <span class="cert-label cert-label-a">{{ $t('certCompare.certA') }}</span>
                            <el-tag v-if="certA" type="success" size="small">{{ $t('certCompare.parsed') }}</el-tag>
                        </div>
                    </template>
                    <el-input
                        v-model="inputA"
                        type="textarea"
                        :rows="8"
                        :placeholder="$t('certCompare.placeholderA')"
                        class="mono-textarea"
                    />
                    <div class="input-actions">
                        <el-button size="small" @click="triggerFileA" :icon="Upload">{{ $t('certCompare.uploadFile') }}</el-button>
                        <span v-if="fileNameA" class="upload-filename">{{ fileNameA }}</span>
                        <input ref="fileInputA" type="file" accept=".pem,.crt,.cer" style="display:none" @change="onFileChangeA" />
                        <el-button size="small" type="primary" @click="parseCertA" style="margin-left: auto;">{{ $t('certCompare.parseBtn') }}</el-button>
                    </div>
                    <div v-if="errorA" class="parse-error">{{ errorA }}</div>
                </el-card>
            </el-col>

            <!-- 证书 B -->
            <el-col :xs="24" :sm="12">
                <el-card class="cert-input-card">
                    <template #header>
                        <div class="card-header">
                            <span class="cert-label cert-label-b">{{ $t('certCompare.certB') }}</span>
                            <el-tag v-if="certB" type="success" size="small">{{ $t('certCompare.parsed') }}</el-tag>
                        </div>
                    </template>
                    <el-input
                        v-model="inputB"
                        type="textarea"
                        :rows="8"
                        :placeholder="$t('certCompare.placeholderB')"
                        class="mono-textarea"
                    />
                    <div class="input-actions">
                        <el-button size="small" @click="triggerFileB" :icon="Upload">{{ $t('certCompare.uploadFile') }}</el-button>
                        <span v-if="fileNameB" class="upload-filename">{{ fileNameB }}</span>
                        <input ref="fileInputB" type="file" accept=".pem,.crt,.cer" style="display:none" @change="onFileChangeB" />
                        <el-button size="small" type="primary" @click="parseCertB" style="margin-left: auto;">{{ $t('certCompare.parseBtn') }}</el-button>
                    </div>
                    <div v-if="errorB" class="parse-error">{{ errorB }}</div>
                </el-card>
            </el-col>
        </el-row>

        <!-- 对比按钮 -->
        <div class="compare-btn-wrapper">
            <el-button
                type="primary"
                size="large"
                :disabled="!certA || !certB"
                @click="compareNow"
            >
                {{ $t('certCompare.compareBtn') }}
            </el-button>
            <el-button size="large" @click="clearAll">{{ $t('common.button.clear') }}</el-button>
        </div>

        <!-- 对比结果 -->
        <div v-if="compareRows.length > 0" class="result-section">
            <!-- 汇总 -->
            <div class="summary-bar">
                <el-tag type="info" class="summary-tag">{{ $t('certCompare.fieldCount', { n: compareRows.length }) }}</el-tag>
                <el-tag type="success" class="summary-tag">{{ $t('certCompare.same', { n: sameCount }) }}</el-tag>
                <el-tag type="danger" class="summary-tag">{{ $t('certCompare.different', { n: diffCount }) }}</el-tag>
            </div>

            <!-- 关键字段差异警告 -->
            <el-alert
                v-if="criticalDiff.length > 0"
                type="warning"
                show-icon
                :closable="false"
                style="margin-bottom: 16px;"
            >
                <template #title>
                    {{ $t('certCompare.criticalDiff', { fields: criticalDiff.join('、') }) }}
                </template>
            </el-alert>

            <!-- 对比表 -->
            <el-table
                :data="compareRows"
                border
                stripe
                :row-class-name="rowClassName"
                class="compare-table"
            >
                <el-table-column :label="$t('certCompare.table.field')" prop="field" width="180" fixed />
                <el-table-column :label="$t('certCompare.table.certA')" min-width="220">
                    <template #default="{ row }">
                        <span :class="['cell-value', row.isDifferent ? 'cell-a' : '']">{{ row.valueA }}</span>
                    </template>
                </el-table-column>
                <el-table-column :label="$t('certCompare.table.certB')" min-width="220">
                    <template #default="{ row }">
                        <span :class="['cell-value', row.isDifferent ? 'cell-b' : '']">{{ row.valueB }}</span>
                    </template>
                </el-table-column>
                <el-table-column :label="$t('certCompare.table.status')" width="90" align="center">
                    <template #default="{ row }">
                        <el-tag :type="row.isDifferent ? 'danger' : 'success'" size="small">
                            {{ row.isDifferent ? $t('certCompare.diffTag') : $t('certCompare.sameTag') }}
                        </el-tag>
                    </template>
                </el-table-column>
            </el-table>
        </div>
    </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Upload } from '@element-plus/icons-vue'

const { t } = useI18n()

// ─── Refs ────────────────────────────────────────────────────────────────────
const inputA = ref('')
const inputB = ref('')
const fileInputA = ref(null)
const fileInputB = ref(null)
const fileNameA = ref('')
const fileNameB = ref('')
const errorA = ref('')
const errorB = ref('')
const certA = ref(null)
const certB = ref(null)
const compareRows = ref([])

// ─── Computed ─────────────────────────────────────────────────────────────────
const diffCount = computed(() => compareRows.value.filter(r => r.isDifferent).length)
const sameCount = computed(() => compareRows.value.filter(r => !r.isDifferent).length)
const criticalDiff = computed(() =>
    compareRows.value
        .filter(r => r.isDifferent && [t('certCompare.fields.subject'), t('certCompare.fields.keyType')].includes(r.field))
        .map(r => r.field)
)

// ─── ASN1 library ────────────────────────────────────────────────────────────
let ASN1Lib = null
let Base64Lib = null

const loadASN1Lib = async () => {
    if (ASN1Lib && Base64Lib) return { ASN1: ASN1Lib, Base64: Base64Lib }
    try {
        const asn1Module = await import('@lapo/asn1js/asn1.js')
        const base64Module = await import('@lapo/asn1js/base64.js')
        if (asn1Module.ASN1 && base64Module.Base64) {
            ASN1Lib = asn1Module.ASN1
            Base64Lib = base64Module.Base64
            return { ASN1: ASN1Lib, Base64: Base64Lib }
        }
    } catch (_) { /* ignore */ }
    if (typeof window !== 'undefined' && window.ASN1 && window.Base64) {
        ASN1Lib = window.ASN1
        Base64Lib = window.Base64
        return { ASN1: ASN1Lib, Base64: Base64Lib }
    }
    return null
}

// ─── OIDs ────────────────────────────────────────────────────────────────────
const OID_SM2_ECC = '1.2.156.10197.1.301'
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'
const OID_SM2_WITH_SM3 = '1.2.156.10197.1.501'
const OID_RSA_WITH_SHA1 = '1.2.840.113549.1.1.5'
const OID_RSA_WITH_SHA256 = '1.2.840.113549.1.1.11'
const OID_RSA_WITH_SHA384 = '1.2.840.113549.1.1.12'
const OID_RSA_WITH_SHA512 = '1.2.840.113549.1.1.13'
const OID_KEY_USAGE = '2.5.29.15'
const OID_EXTENDED_KEY_USAGE = '2.5.29.37'
const OID_BASIC_CONSTRAINTS = '2.5.29.19'
const OID_SUBJECT_ALT_NAME = '2.5.29.17'
const OID_SUBJECT_KEY_IDENTIFIER = '2.5.29.14'
const OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35'

const OID_MAP = {
    [OID_SM2_ECC]: 'SM2',
    [OID_RSA_ENCRYPTION]: 'RSA',
    [OID_SM2_WITH_SM3]: 'SM2withSM3',
    [OID_RSA_WITH_SHA1]: 'RSAwithSHA1',
    [OID_RSA_WITH_SHA256]: 'RSAwithSHA256',
    [OID_RSA_WITH_SHA384]: 'RSAwithSHA384',
    [OID_RSA_WITH_SHA512]: 'RSAwithSHA512',
}

const getEKUName = (oid) => {
    const names = {
        '1.3.6.1.5.5.7.3.1': t('certCompare.eku.serverAuth'),
        '1.3.6.1.5.5.7.3.2': t('certCompare.eku.clientAuth'),
        '1.3.6.1.5.5.7.3.3': t('certCompare.eku.codeSigning'),
        '1.3.6.1.5.5.7.3.4': t('certCompare.eku.emailProtection'),
        '1.3.6.1.5.5.7.3.8': t('certCompare.eku.timestamping'),
        '1.3.6.1.5.5.7.3.9': t('certCompare.eku.ocspSigning'),
    }
    return names[oid] || oid
}

const oidName = (oid) => OID_MAP[oid] || oid

// ─── Parsing helpers ─────────────────────────────────────────────────────────
const parseDN = (dn) => {
    if (!dn || !dn.sub) return ''
    const parts = []
    for (const rdn of dn.sub) {
        if (!rdn.sub) continue
        for (const attr of rdn.sub) {
            if (!attr.sub || attr.sub.length < 2) continue
            const attrType = attr.sub[0].content()
            const attrValue = attr.sub[1].content()
            let typeName = attrType
            if (attrType.startsWith('2.5.4.3')) typeName = 'CN'
            else if (attrType.startsWith('2.5.4.6')) typeName = 'C'
            else if (attrType.startsWith('2.5.4.7')) typeName = 'L'
            else if (attrType.startsWith('2.5.4.8')) typeName = 'ST'
            else if (attrType.startsWith('2.5.4.10')) typeName = 'O'
            else if (attrType.startsWith('2.5.4.11')) typeName = 'OU'
            else if (attrType.startsWith('2.5.4.5')) typeName = 'SERIALNUMBER'
            else if (attrType.startsWith('1.2.840.113549.1.9.1')) typeName = 'E'
            else if (attrType.startsWith('0.9.2342.19200300.100.1.1')) typeName = 'UID'
            parts.push(`${typeName}=${attrValue}`)
        }
    }
    return parts.join(', ')
}

const parseTime = (timeObj) => {
    if (!timeObj) return ''
    try { return timeObj.content() } catch { return '' }
}

const parseValidity = (validity) => {
    if (!validity || !validity.sub || validity.sub.length < 2) return { notBefore: '', notAfter: '' }
    return {
        notBefore: parseTime(validity.sub[0]),
        notAfter: parseTime(validity.sub[1]),
    }
}

const validityDays = (notBefore, notAfter) => {
    try {
        // UTCTime format: YYMMDDHHMMSSZ or GeneralizedTime: YYYYMMDDHHMMSSZ
        const parseASN1Date = (s) => {
            if (!s) return null
            // content() typically returns something like "231201120000Z"
            // Try to parse it
            const clean = s.replace(/Z$/, '').trim()
            if (clean.length === 12) {
                // UTCTime: YYMMDDHHMMSS
                const yy = parseInt(clean.slice(0, 2))
                const year = yy >= 50 ? 1900 + yy : 2000 + yy
                return new Date(
                    year,
                    parseInt(clean.slice(2, 4)) - 1,
                    parseInt(clean.slice(4, 6)),
                    parseInt(clean.slice(6, 8)),
                    parseInt(clean.slice(8, 10)),
                    parseInt(clean.slice(10, 12))
                )
            } else if (clean.length === 14) {
                return new Date(
                    parseInt(clean.slice(0, 4)),
                    parseInt(clean.slice(4, 6)) - 1,
                    parseInt(clean.slice(6, 8)),
                    parseInt(clean.slice(8, 10)),
                    parseInt(clean.slice(10, 12)),
                    parseInt(clean.slice(12, 14))
                )
            }
            return new Date(s)
        }
        const d1 = parseASN1Date(notBefore)
        const d2 = parseASN1Date(notAfter)
        if (!d1 || !d2 || isNaN(d1) || isNaN(d2)) return ''
        return String(Math.round((d2 - d1) / 86400000))
    } catch {
        return ''
    }
}

const parseVersion = (tbs, index) => {
    let version = 'v1'
    let idx = index
    if (tbs[idx] && tbs[idx].tag.tagNumber === 0 && tbs[idx].tag.tagClass === 2) {
        version = 'v' + (parseInt(tbs[idx].sub[0].content()) + 1)
        idx++
    }
    return { version, nextIndex: idx }
}

const parsePublicKeyInfo = (pubKeyInfo) => {
    if (!pubKeyInfo || !pubKeyInfo.sub || pubKeyInfo.sub.length < 2) return { keyType: '', keyLength: '' }
    const alg = pubKeyInfo.sub[0]
    let algOid = ''
    if (alg.sub && alg.sub.length > 0) algOid = alg.sub[0].content()
    const keyType = oidName(algOid)
    let keyLength = ''
    if (algOid === OID_SM2_ECC) keyLength = t('certCompare.bits', { n: 256 })
    // RSA key length: try to decode the BIT STRING
    if (algOid === OID_RSA_ENCRYPTION) {
        try {
            const bitStr = pubKeyInfo.sub[1]
            const stream = bitStr.stream
            const start = bitStr.posContent() + 1 // skip unused-bits byte
            const end = bitStr.posEnd()
            const bytes = []
            for (let i = start; i < end; i++) bytes.push(stream.get(i))
            // Decode RSAPublicKey SEQUENCE
            if (bytes[0] === 0x30) {
                // Parse manually: SEQUENCE { INTEGER modulus, INTEGER exponent }
                let pos = 1
                // skip length
                if (bytes[pos] & 0x80) pos += (bytes[pos] & 0x7f) + 1
                else pos++
                // INTEGER tag
                if (bytes[pos] === 0x02) {
                    pos++
                    let modLen
                    if (bytes[pos] & 0x80) {
                        const lenBytes = bytes[pos] & 0x7f
                        modLen = 0
                        for (let i = 0; i < lenBytes; i++) modLen = (modLen << 8) | bytes[pos + 1 + i]
                        pos += lenBytes + 1
                    } else {
                        modLen = bytes[pos++]
                    }
                    // Remove leading 0x00 padding byte
                    const actualBits = bytes[pos] === 0x00 ? (modLen - 1) * 8 : modLen * 8
                    keyLength = t('certCompare.bits', { n: actualBits })
                }
            }
        } catch { /* ignore */ }
    }
    return { keyType, keyLength }
}

// Parse a single extension by OID from the extensions SEQUENCE
const findExtension = (extensions, oid) => {
    if (!extensions || !extensions.sub) return null
    for (const ext of extensions.sub) {
        if (!ext.sub || ext.sub.length < 1) continue
        if (ext.sub[0].content() === oid) return ext
        if (ext.sub.length >= 2 && ext.sub[1].content() === oid) return ext
    }
    return null
}

const parseBasicConstraints = (extNode) => {
    if (!extNode) return ''
    try {
        // Find the OCTET STRING containing the value
        for (const sub of extNode.sub) {
            if (sub.tag.tagNumber === 0x04 && sub.sub && sub.sub.length > 0) {
                const seq = sub.sub[0]
                if (seq.sub && seq.sub.length > 0) {
                    const isCA = seq.sub[0].content()
                    return isCA === 'true' || isCA === true ? t('certCompare.caYes') : t('certCompare.caNo')
                }
                return t('certCompare.caNo')
            }
        }
    } catch { /* ignore */ }
    return ''
}

const parseKeyUsageExt = (extNode) => {
    if (!extNode) return ''
    try {
        // Find OCTET STRING containing BIT STRING
        for (const sub of extNode.sub) {
            if (sub.tag.tagNumber === 0x04 && sub.sub && sub.sub.length > 0) {
                const bitStr = sub.sub[0]
                if (bitStr.tag.tagNumber !== 0x03) continue
                const stream = bitStr.stream
                const start = bitStr.posContent()
                const unusedBits = stream.get(start)
                const b0 = stream.get(start + 1)
                const b1 = bitStr.posEnd() > start + 2 ? stream.get(start + 2) : 0
                const names = []
                const check = (byte, bit, name) => { if (byte & (1 << (7 - bit))) names.push(name) }
                check(b0, 0, t('certCompare.ku.digitalSignature')); check(b0, 1, t('certCompare.ku.nonRepudiation')); check(b0, 2, t('certCompare.ku.keyEncipherment'))
                check(b0, 3, t('certCompare.ku.dataEncipherment')); check(b0, 4, t('certCompare.ku.keyAgreement')); check(b0, 5, t('certCompare.ku.keyCertSign'))
                check(b0, 6, t('certCompare.ku.cRLSign')); check(b0, 7, t('certCompare.ku.encipherOnly')); check(b1, 0, t('certCompare.ku.decipherOnly'))
                return names.join(', ')
            }
        }
    } catch { /* ignore */ }
    return ''
}

const parseEKUExt = (extNode) => {
    if (!extNode) return ''
    try {
        for (const sub of extNode.sub) {
            if (sub.tag.tagNumber === 0x04 && sub.sub && sub.sub.length > 0) {
                const seq = sub.sub[0]
                if (!seq.sub) continue
                return seq.sub.map(oidNode => {
                    const oid = oidNode.content()
                    return getEKUName(oid)
                }).join(', ')
            }
        }
    } catch { /* ignore */ }
    return ''
}

const parseSKI = (extNode) => {
    if (!extNode) return ''
    try {
        for (const sub of extNode.sub) {
            if (sub.tag.tagNumber === 0x04 && sub.sub && sub.sub.length > 0) {
                return sub.sub[0].toHexString ? sub.sub[0].toHexString() : sub.sub[0].content()
            }
        }
    } catch { /* ignore */ }
    return ''
}

const parseAKI = (extNode) => {
    if (!extNode) return ''
    try {
        for (const sub of extNode.sub) {
            if (sub.tag.tagNumber === 0x04 && sub.sub && sub.sub.length > 0) {
                const seq = sub.sub[0]
                if (seq.sub && seq.sub.length > 0) {
                    const kid = seq.sub[0]
                    return kid.toHexString ? kid.toHexString() : kid.content()
                }
            }
        }
    } catch { /* ignore */ }
    return ''
}

const parseSAN = (extNode) => {
    if (!extNode) return ''
    try {
        for (const sub of extNode.sub) {
            if (sub.tag.tagNumber === 0x04 && sub.sub && sub.sub.length > 0) {
                const seq = sub.sub[0]
                if (!seq.sub) continue
                return seq.sub.map(name => {
                    try { return name.content() } catch { return '?' }
                }).join(', ')
            }
        }
    } catch { /* ignore */ }
    return ''
}

// ─── Full certificate parse ──────────────────────────────────────────────────
const parseCertInfo = async (pemText) => {
    const libs = await loadASN1Lib()
    if (!libs) throw new Error('Failed to load ASN1 library')
    const { ASN1, Base64 } = libs

    let b64 = pemText.trim()
    // Strip PEM headers if present
    b64 = b64
        .replace(/-----BEGIN CERTIFICATE-----/g, '')
        .replace(/-----END CERTIFICATE-----/g, '')
        .replace(/\s+/g, '')

    const derBytes = Base64.unarmor(b64)
    const asn1 = ASN1.decode(derBytes)

    if (!asn1.sub || asn1.sub.length < 3) throw new Error('Certificate structure parse failed')

    const tbs = asn1.sub[0]
    if (!tbs.sub || tbs.sub.length < 6) throw new Error('TBS structure incomplete')

    let idx = 0
    const tbsSubs = tbs.sub

    // Version (optional [0] EXPLICIT)
    const { version, nextIndex: idx1 } = parseVersion(tbsSubs, idx)
    idx = idx1

    // Serial number
    const serialNumber = tbsSubs[idx] ? tbsSubs[idx].content() : ''
    idx++

    // Signature algorithm
    let sigAlg = ''
    if (tbsSubs[idx] && tbsSubs[idx].sub && tbsSubs[idx].sub.length > 0) {
        sigAlg = oidName(tbsSubs[idx].sub[0].content())
    }
    idx++

    // Issuer
    const issuer = parseDN(tbsSubs[idx])
    idx++

    // Validity
    const { notBefore, notAfter } = parseValidity(tbsSubs[idx])
    idx++

    // Subject
    const subject = parseDN(tbsSubs[idx])
    idx++

    // SubjectPublicKeyInfo
    const { keyType, keyLength } = parsePublicKeyInfo(tbsSubs[idx])
    idx++

    // Skip optional fields (issuerUniqueID [1], subjectUniqueID [2]) before extensions [3]
    let extensions = null
    for (let i = idx; i < tbsSubs.length; i++) {
        const node = tbsSubs[i]
        if (node.tag && node.tag.tagClass === 2 && node.tag.tagNumber === 3 && node.sub) {
            extensions = node.sub[0] // SEQUENCE of Extension
            break
        }
    }

    const basicConstraints = extensions ? parseBasicConstraints(findExtension(extensions, OID_BASIC_CONSTRAINTS)) : ''
    const keyUsage = extensions ? parseKeyUsageExt(findExtension(extensions, OID_KEY_USAGE)) : ''
    const eku = extensions ? parseEKUExt(findExtension(extensions, OID_EXTENDED_KEY_USAGE)) : ''
    const ski = extensions ? parseSKI(findExtension(extensions, OID_SUBJECT_KEY_IDENTIFIER)) : ''
    const aki = extensions ? parseAKI(findExtension(extensions, OID_AUTHORITY_KEY_IDENTIFIER)) : ''
    const san = extensions ? parseSAN(findExtension(extensions, OID_SUBJECT_ALT_NAME)) : ''

    const days = validityDays(notBefore, notAfter)

    return {
        version,
        serialNumber,
        signatureAlgorithm: sigAlg,
        issuer,
        subject,
        notBefore,
        notAfter,
        validityDays: days ? t('certCompare.days', { n: days }) : '',
        keyType,
        keyLength,
        basicConstraints,
        keyUsage,
        extendedKeyUsage: eku,
        ski,
        aki,
        san,
    }
}

// ─── File handling ────────────────────────────────────────────────────────────
const triggerFileA = () => fileInputA.value?.click()
const triggerFileB = () => fileInputB.value?.click()

const readFileText = (file) => new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = (e) => resolve(e.target.result || '')
    reader.onerror = reject
    reader.readAsText(file)
})

const onFileChangeA = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    fileNameA.value = file.name
    inputA.value = (await readFileText(file)).trim()
    e.target.value = ''
    await parseCertA()
}

const onFileChangeB = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    fileNameB.value = file.name
    inputB.value = (await readFileText(file)).trim()
    e.target.value = ''
    await parseCertB()
}

// ─── Parse actions ────────────────────────────────────────────────────────────
const parseCertA = async () => {
    errorA.value = ''
    certA.value = null
    if (!inputA.value.trim()) { errorA.value = t('certCompare.message.inputRequired'); return }
    try {
        certA.value = await parseCertInfo(inputA.value)
        ElMessage.success(t('certCompare.message.parsedA'))
    } catch (e) {
        errorA.value = t('certCompare.message.parseFailedA', { error: e.message })
        ElMessage.error(t('certCompare.message.parseFailedA', { error: e.message }))
    }
}

const parseCertB = async () => {
    errorB.value = ''
    certB.value = null
    if (!inputB.value.trim()) { errorB.value = t('certCompare.message.inputRequired'); return }
    try {
        certB.value = await parseCertInfo(inputB.value)
        ElMessage.success(t('certCompare.message.parsedB'))
    } catch (e) {
        errorB.value = t('certCompare.message.parseFailedB', { error: e.message })
        ElMessage.error(t('certCompare.message.parseFailedB', { error: e.message }))
    }
}

// ─── Comparison ───────────────────────────────────────────────────────────────
const getFields = () => [
    { label: t('certCompare.fields.version'), key: 'version' },
    { label: t('certCompare.fields.serialNumber'), key: 'serialNumber' },
    { label: t('certCompare.fields.signatureAlgorithm'), key: 'signatureAlgorithm' },
    { label: t('certCompare.fields.issuer'), key: 'issuer' },
    { label: t('certCompare.fields.subject'), key: 'subject' },
    { label: t('certCompare.fields.notBefore'), key: 'notBefore' },
    { label: t('certCompare.fields.notAfter'), key: 'notAfter' },
    { label: t('certCompare.fields.validityDays'), key: 'validityDays' },
    { label: t('certCompare.fields.keyType'), key: 'keyType' },
    { label: t('certCompare.fields.keyLength'), key: 'keyLength' },
    { label: t('certCompare.fields.basicConstraints'), key: 'basicConstraints' },
    { label: t('certCompare.fields.keyUsage'), key: 'keyUsage' },
    { label: t('certCompare.fields.extendedKeyUsage'), key: 'extendedKeyUsage' },
    { label: 'Subject Key Identifier', key: 'ski' },
    { label: 'Authority Key Identifier', key: 'aki' },
    { label: t('certCompare.fields.san'), key: 'san' },
]

const compareNow = () => {
    if (!certA.value || !certB.value) {
        ElMessage.warning(t('certCompare.message.parseBothRequired'))
        return
    }
    const fields = getFields()
    compareRows.value = fields.map(f => {
        const va = certA.value[f.key] || ''
        const vb = certB.value[f.key] || ''
        return {
            field: f.label,
            valueA: va,
            valueB: vb,
            isDifferent: va !== vb,
        }
    })
}

const clearAll = () => {
    inputA.value = ''; inputB.value = ''
    fileNameA.value = ''; fileNameB.value = ''
    errorA.value = ''; errorB.value = ''
    certA.value = null; certB.value = null
    compareRows.value = []
}

// ─── Table row class ──────────────────────────────────────────────────────────
const rowClassName = ({ row }) => row.isDifferent ? 'diff-row' : ''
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

.input-row {
    margin-bottom: 16px;
}

.cert-input-card {
    height: 100%;
}

.card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.cert-label {
    font-size: 15px;
    font-weight: 600;
    padding: 2px 10px;
    border-radius: 4px;
}

.cert-label-a {
    background: #ecf5ff;
    color: #409eff;
}

.cert-label-b {
    background: #f0f9eb;
    color: #67c23a;
}

.mono-textarea :deep(textarea) {
    font-family: 'Courier New', Courier, monospace;
    font-size: 12px;
}

.input-actions {
    display: flex;
    align-items: center;
    margin-top: 10px;
    flex-wrap: wrap;
    gap: 8px;
}

.upload-filename {
    font-size: 12px;
    color: #606266;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 120px;
}

.parse-error {
    margin-top: 8px;
    font-size: 12px;
    color: #f56c6c;
}

/* ── Compare button ── */
.compare-btn-wrapper {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 12px;
    margin: 16px 0 24px;
}

/* ── Summary bar ── */
.result-section {
    margin-top: 8px;
}

.summary-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 16px;
    flex-wrap: wrap;
}

.summary-tag {
    font-size: 13px;
}

/* ── Comparison table ── */
.compare-table {
    width: 100%;
}

.cell-value {
    font-family: 'Courier New', Courier, monospace;
    font-size: 12px;
    word-break: break-all;
    white-space: pre-wrap;
}

:deep(.diff-row td) {
    background-color: #fff8e1 !important;
}

:deep(.diff-row .cell-a),
:deep(.diff-row .cell-b) {
    color: #e6a23c;
    font-weight: 500;
}
</style>
