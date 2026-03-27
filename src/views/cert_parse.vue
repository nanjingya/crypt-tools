<!--
 * @Author: wangzhengnan
 * @Date: 2026-01-16 17:45:45
 * @LastEditTime: 2026-01-21 10:51:29
 * @LastEditors: wangzhengnan
 * @FilePath: \crypt-tools\src\views\cert_parse.vue
 * @Description: 证书解析工具（基于 ASN1.js）
-->
<template>
    <div class="container">
        <div class="title">证书解析工具</div>
        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>输入证书</span>
                </div>
            </template>
            <el-form label-position="top">
                <el-form-item label="证书内容">
                    <el-input
                        v-model="certInput"
                        type="textarea"
                        :rows="8"
                        placeholder="请输入或粘贴证书内容（支持 PEM 格式或纯 Base64 字符串）"
                    />
                </el-form-item>
                <el-form-item label="或上传证书文件">
                    <div
                        class="upload-zone"
                        :class="{ 'is-dragover': isDragOver }"
                        @click="triggerFileInput"
                        @dragover.prevent="isDragOver = true"
                        @dragleave.prevent="isDragOver = false"
                        @drop.prevent="onFileDrop"
                    >
                        <el-icon class="upload-icon"><Upload /></el-icon>
                        <p class="upload-text">点击选择文件，或将文件拖拽到此处</p>
                        <p class="upload-hint">支持 .pem .crt .cer .der .p7b 格式</p>
                        <span v-if="uploadedFileName" class="upload-filename">{{ uploadedFileName }}</span>
                    </div>
                    <input
                        ref="fileInputRef"
                        type="file"
                        accept=".pem,.crt,.cer,.der,.p7b"
                        style="display: none"
                        @change="onFileChange"
                    />
                </el-form-item>
                <el-form-item>
                    <el-button type="primary" @click="parseCertificate">解析证书</el-button>
                    <el-button @click="clearAll">清空</el-button>
                </el-form-item>
            </el-form>
        </el-card>

        <el-card v-if="certInfo.issuer || certInfo.user" class="result-card">
            <template #header>
                <div class="card-header">
                    <span>解析结果</span>
                    <span v-if="certInfo.certType" class="cert-type-badge" :class="certInfo.certType.toLowerCase()">
                        {{ certInfo.certType }}
                    </span>
                </div>
            </template>

            <!-- 摘要栏 -->
            <div class="cert-summary">
                <el-tag v-if="certInfo.keyLength" type="primary" class="summary-tag">
                    密钥长度: {{ certInfo.keyLength }}
                </el-tag>
                <el-tag v-if="certInfo.hashAlgorithm" type="info" class="summary-tag">
                    哈希: {{ certInfo.hashAlgorithm }}
                </el-tag>
                <el-tag :type="certInfo.isExpired ? 'danger' : 'success'" class="summary-tag">
                    {{ certInfo.isExpired ? '已过期 / 未生效' : '证书有效' }}
                </el-tag>
                <el-tag v-if="!certInfo.isExpired && certInfo.daysUntilExpiry !== ''"
                    :type="certInfo.daysUntilExpiry < 30 ? 'warning' : 'success'"
                    class="summary-tag">
                    剩余 {{ certInfo.daysUntilExpiry }} 天
                </el-tag>
                <el-tag v-if="certInfo.isSelfSigned" type="warning" class="summary-tag">
                    自签名证书
                </el-tag>
                <el-tag v-if="certInfo.basicConstraints && certInfo.basicConstraints.startsWith('CA')" type="danger" class="summary-tag">
                    CA 证书
                </el-tag>
            </div>

            <el-descriptions :column="2" border>
                <el-descriptions-item label="版本" :span="2">
                    {{ certInfo.version }}
                </el-descriptions-item>
                <el-descriptions-item label="序列号 (Serial Number)" :span="2">
                    <el-input v-model="certInfo.serialNumber" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item label="签名算法" :span="2">
                    {{ certInfo.signatureAlgorithm }}
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.hashAlgorithm" label="哈希算法">
                    <el-tag type="info" size="small">{{ certInfo.hashAlgorithm }}</el-tag>
                </el-descriptions-item>
                <el-descriptions-item label="是否自签名">
                    <el-tag :type="certInfo.isSelfSigned ? 'warning' : 'success'" size="small">
                        {{ certInfo.isSelfSigned ? '是（自签名）' : '否' }}
                    </el-tag>
                </el-descriptions-item>
                <el-descriptions-item label="颁发者 (Issuer)" :span="2">
                    <el-input v-model="certInfo.issuer" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item label="主题 (Subject)" :span="2">
                    <el-input v-model="certInfo.subject" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item label="使用者 (User)" :span="2">
                    <el-input v-model="certInfo.user" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item label="用户标识 (UID)" :span="2">
                    <el-input v-model="certInfo.uid" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item label="生效时间 (Not Before)">
                    {{ certInfo.notBefore }}
                </el-descriptions-item>
                <el-descriptions-item label="失效时间 (Not After)">
                    {{ certInfo.notAfter }}
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.validityDays !== ''" label="有效期总天数">
                    {{ certInfo.validityDays }} 天
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.daysUntilExpiry !== ''" label="距离过期">
                    <el-tag :type="certInfo.isExpired ? 'danger' : certInfo.daysUntilExpiry < 30 ? 'warning' : 'success'" size="small">
                        {{ certInfo.isExpired ? '已过期' : certInfo.daysUntilExpiry + ' 天后过期' }}
                    </el-tag>
                </el-descriptions-item>
                <el-descriptions-item label="公钥算法" :span="2">
                    {{ certInfo.publicKeyAlgorithm }}
                </el-descriptions-item>
                <el-descriptions-item label="公钥类型" :span="2">
                    <el-input v-model="certInfo.certType" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.keyLength" label="密钥长度" :span="2">
                    <el-tag type="primary" size="small">{{ certInfo.keyLength }}</el-tag>
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.publicKeyDetails" label="公钥详细信息" :span="2">
                    <el-input v-model="certInfo.publicKeyDetails" readonly type="textarea" :rows="3" size="small" />
                </el-descriptions-item>
                <el-descriptions-item label="证书签名算法" :span="2">
                    {{ certInfo.certSignatureAlgorithm }}
                </el-descriptions-item>
                <el-descriptions-item label="结构公钥数据" :span="2">
                    <el-tabs v-model="publicKeyTab" type="border-card">
                        <el-tab-pane label="Base64" name="base64">
                            <div class="copy-field-wrapper">
                                <el-input 
                                    v-model="certInfo.publicKeyBase64" 
                                    type="textarea" 
                                    :rows="4" 
                                    readonly 
                                    size="small"
                                    placeholder="公钥数据将在这里显示"
                                />
                                <el-button 
                                    type="success" 
                                    size="small" 
                                    @click="copyToClipboard(certInfo.publicKeyBase64, '公钥数据')"
                                    :disabled="!certInfo.publicKeyBase64"
                                    style="margin-top: 8px;"
                                >
                                    复制
                                </el-button>
                            </div>
                        </el-tab-pane>
                        <el-tab-pane label="Bit" name="bit">
                            <div class="copy-field-wrapper">
                                <el-input 
                                    v-model="certInfo.publicKeyBits" 
                                    type="textarea" 
                                    :rows="4" 
                                    readonly 
                                    size="small"
                                    placeholder="公钥 Bit 字符串将在这里显示"
                                />
                                <el-button 
                                    type="success" 
                                    size="small" 
                                    @click="copyToClipboard(certInfo.publicKeyBits, '公钥 Bit 字符串')"
                                    :disabled="!certInfo.publicKeyBits"
                                    style="margin-top: 8px;"
                                >
                                    复制
                                </el-button>
                            </div>
                        </el-tab-pane>
                    </el-tabs>
                </el-descriptions-item>
                <el-descriptions-item label="裸公钥" :span="2">
                    <el-tabs v-model="rawPublicKeyTab" type="border-card">
                        <el-tab-pane label="Base64" name="base64">
                            <div class="copy-field-wrapper">
                                <el-input 
                                    v-model="certInfo.rawPublicKeyBase64" 
                                    type="textarea" 
                                    :rows="4" 
                                    readonly 
                                    size="small"
                                    placeholder="裸公钥 (subjectPublicKey BIT STRING) 将在这里显示"
                                />
                                <el-button 
                                    type="success" 
                                    size="small" 
                                    @click="copyToClipboard(certInfo.rawPublicKeyBase64, '裸公钥')"
                                    :disabled="!certInfo.rawPublicKeyBase64"
                                    style="margin-top: 8px;"
                                >
                                    复制
                                </el-button>
                            </div>
                        </el-tab-pane>
                        <el-tab-pane label="Bit" name="bit">
                            <div class="copy-field-wrapper">
                                <el-input 
                                    v-model="certInfo.rawPublicKeyBits" 
                                    type="textarea" 
                                    :rows="4" 
                                    readonly 
                                    size="small"
                                    placeholder="裸公钥 Bit 字符串将在这里显示"
                                />
                                <el-button 
                                    type="success" 
                                    size="small" 
                                    @click="copyToClipboard(certInfo.rawPublicKeyBits, '裸公钥 Bit 字符串')"
                                    :disabled="!certInfo.rawPublicKeyBits"
                                    style="margin-top: 8px;"
                                >
                                    复制
                                </el-button>
                            </div>
                        </el-tab-pane>
                    </el-tabs>
                </el-descriptions-item>
                <el-descriptions-item label="签名值" :span="2">
                    <el-tabs v-model="signatureTab" type="border-card">
                        <el-tab-pane label="Base64" name="base64">
                            <div class="copy-field-wrapper">
                                <el-input 
                                    v-model="certInfo.signatureValueBase64" 
                                    type="textarea" 
                                    :rows="4" 
                                    readonly 
                                    size="small"
                                    placeholder="签名值将在这里显示"
                                />
                                <el-button 
                                    type="success" 
                                    size="small" 
                                    @click="copyToClipboard(certInfo.signatureValueBase64, '签名值')"
                                    :disabled="!certInfo.signatureValueBase64"
                                    style="margin-top: 8px;"
                                >
                                    复制
                                </el-button>
                            </div>
                        </el-tab-pane>
                    </el-tabs>
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.keyUsage" label="密钥用法 (Key Usage)" :span="2">
                    <el-input v-model="certInfo.keyUsage" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.extendedKeyUsage" label="扩展密钥用法 (Extended Key Usage)" :span="2">
                    <el-input v-model="certInfo.extendedKeyUsage" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.crlDistributionPoints" label="CRL 颁发点 (CRL Distribution Points)" :span="2">
                    <el-input v-model="certInfo.crlDistributionPoints" readonly type="textarea" :rows="3" size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.authorityKeyIdentifier" label="颁发者密钥标识符 (Authority Key Identifier)" :span="2">
                    <el-input v-model="certInfo.authorityKeyIdentifier" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.subjectKeyIdentifier" label="使用者密钥标识符 (Subject Key Identifier)" :span="2">
                    <el-input v-model="certInfo.subjectKeyIdentifier" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.authorityInfoAccess" label="授权信息访问 (Authority Information Access)" :span="2">
                    <el-input v-model="certInfo.authorityInfoAccess" readonly type="textarea" :rows="3" size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.basicConstraints" label="基本约束 (Basic Constraints)" :span="2">
                    <el-input v-model="certInfo.basicConstraints" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.subjectAltName" label="主题备用名称 (Subject Alternative Name)" :span="2">
                    <el-input v-model="certInfo.subjectAltName" readonly type="textarea" :rows="3" size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.certTemplate" label="证书模板 (Certificate Template)" :span="2">
                    <el-input v-model="certInfo.certTemplate" readonly size="small" />
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.fingerprintSHA256" label="指纹 SHA-256" :span="2">
                    <div class="copy-field-wrapper">
                        <el-input v-model="certInfo.fingerprintSHA256" readonly size="small" />
                        <el-button type="success" size="small" @click="copyToClipboard(certInfo.fingerprintSHA256, 'SHA-256 指纹')" style="margin-top: 8px;">复制</el-button>
                    </div>
                </el-descriptions-item>
                <el-descriptions-item v-if="certInfo.fingerprintSHA1" label="指纹 SHA-1" :span="2">
                    <div class="copy-field-wrapper">
                        <el-input v-model="certInfo.fingerprintSHA1" readonly size="small" />
                        <el-button type="success" size="small" @click="copyToClipboard(certInfo.fingerprintSHA1, 'SHA-1 指纹')" style="margin-top: 8px;">复制</el-button>
                    </div>
                </el-descriptions-item>
            </el-descriptions>
        </el-card>
    </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { Upload } from '@element-plus/icons-vue'

let ASN1Lib = null
let Base64Lib = null

// 触发文件选择框
const triggerFileInput = () => {
    fileInputRef.value?.click()
}

// 读取文件并填充到 certInput
const readCertFile = (file) => {
    if (!file) return
    const name = file.name.toLowerCase()
    uploadedFileName.value = file.name

    // 统一用 ArrayBuffer 读取，根据首字节判断是 DER 还是文本
    const reader = new FileReader()
    reader.onload = async (e) => {
        const bytes = new Uint8Array(e.target.result)
        if (bytes[0] === 0x30) {
            // 二进制 DER，转 Base64
            let binary = ''
            bytes.forEach(b => binary += String.fromCharCode(b))
            certInput.value = btoa(binary)
        } else {
            // 文本格式（PEM / Base64）
            certInput.value = new TextDecoder().decode(bytes).trim()
        }
        await parseCertificate()
    }
    reader.readAsArrayBuffer(file)
}

// input[type=file] change 事件
const onFileChange = (e) => {
    const file = e.target.files?.[0]
    if (file) readCertFile(file)
    // 重置 input，允许重复选同一文件
    e.target.value = ''
}

// 拖拽 drop 事件
const onFileDrop = (e) => {
    isDragOver.value = false
    const file = e.dataTransfer?.files?.[0]
    if (file) readCertFile(file)
}

// 加载 ASN1.js 库的函数
const loadASN1Lib = async () => {
    if (ASN1Lib && Base64Lib) {
        return { ASN1: ASN1Lib, Base64: Base64Lib }
    }
    try {
        // @lapo/asn1js 使用 ES 模块，需要从各自的文件导入
        const asn1Module = await import('@lapo/asn1js/asn1.js')
        const base64Module = await import('@lapo/asn1js/base64.js')
        
        if (asn1Module.ASN1 && base64Module.Base64) {
            ASN1Lib = asn1Module.ASN1
            Base64Lib = base64Module.Base64
            return { ASN1: ASN1Lib, Base64: Base64Lib }
        }
    } catch (e) {
    }
    
    // 方法2: 如果 npm 导入失败，尝试从全局变量获取（需要原生 script 引入）
    if (typeof window !== 'undefined') {
        // 尝试直接访问全局变量（根据原生 HTML 的使用方式）
        ASN1Lib = window.ASN1
        Base64Lib = window.Base64
        
        if (ASN1Lib && Base64Lib) {
            console.log('成功从全局变量导入 ASN1.js')
            return { ASN1: ASN1Lib, Base64: Base64Lib }
        }
        
        // 尝试通过 require（如果在全局环境中定义了）
        if (window.require) {
            try {
                ASN1Lib = window.require('./asn1')
                Base64Lib = window.require('./base64')
                if (ASN1Lib && Base64Lib) {
                    return { ASN1: ASN1Lib, Base64: Base64Lib }
                }
            } catch (e) {
                // 忽略
            }
        }
    }    
    return null
}

const certInput = ref('')
const fileInputRef = ref(null)
const isDragOver = ref(false)
const uploadedFileName = ref('')
const publicKeyTab = ref('base64')
const rawPublicKeyTab = ref('base64')
const signatureTab = ref('base64')
const certInfo = reactive({
    version: '',
    serialNumber: '',
    signatureAlgorithm: '',
    issuer: '',
    subject: '',
    user: '',
    uid: '',
    notBefore: '',
    notAfter: '',
    publicKeyAlgorithm: '',
    certType: '',
    publicKeyDetails: '',
    certSignatureAlgorithm: '',
    publicKeyBase64: '',
    publicKeyBits: '',
    rawPublicKeyBase64: '',
    rawPublicKeyBits: '',
    signatureValueBase64: '',
    keyUsage: '',
    extendedKeyUsage: '',
    crlDistributionPoints: '',
    authorityKeyIdentifier: '',
    subjectKeyIdentifier: '',
    authorityInfoAccess: '',
    basicConstraints: '',
    subjectAltName: '',
    fingerprintSHA256: '',
    fingerprintSHA1: '',
    isExpired: false,
    keyLength: '',
    hashAlgorithm: '',
    isSelfSigned: false,
    validityDays: '',
    daysUntilExpiry: '',
    certTemplate: ''
})

// SM2 和 RSA 相关的 OID
const OID_SM2_ECC = "1.2.156.10197.1.301"
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
const OID_SM2_WITH_SM3 = "1.2.156.10197.1.501"
const OID_RSA_WITH_SHA1 = "1.2.840.113549.1.1.5"
const OID_RSA_WITH_SHA256 = "1.2.840.113549.1.1.11"
const OID_RSA_WITH_SHA384 = "1.2.840.113549.1.1.12"
const OID_RSA_WITH_SHA512 = "1.2.840.113549.1.1.13"

// 证书扩展 OID
const OID_KEY_USAGE = "2.5.29.15"
const OID_EXTENDED_KEY_USAGE = "2.5.29.37"
const OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"
const OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
const OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1"
const OID_BASIC_CONSTRAINTS = "2.5.29.19"
const OID_SUBJECT_ALT_NAME = "2.5.29.17"
const OID_CERT_TEMPLATE_NAME = "1.3.6.1.4.1.311.20.2"   // 微软CA：证书模板名称
const OID_CERT_TEMPLATE_INFO = "1.3.6.1.4.1.311.21.7"   // 微软CA：证书模板信息

// 从签名算法 OID 提取哈希算法名称
const getHashAlgorithm = (sigAlgOid) => {
    const map = {
        [OID_SM2_WITH_SM3]: 'SM3',
        [OID_RSA_WITH_SHA1]: 'SHA-1',
        [OID_RSA_WITH_SHA256]: 'SHA-256',
        [OID_RSA_WITH_SHA384]: 'SHA-384',
        [OID_RSA_WITH_SHA512]: 'SHA-512',
    }
    return map[sigAlgOid] || ''
}

// 扩展密钥用法 OID 映射
const EXTENDED_KEY_USAGE_NAMES = {
    "1.3.6.1.5.5.7.3.1": "服务器身份验证 (Server Authentication)",
    "1.3.6.1.5.5.7.3.2": "客户端身份验证 (Client Authentication)",
    "1.3.6.1.5.5.7.3.3": "代码签名 (Code Signing)",
    "1.3.6.1.5.5.7.3.4": "安全电子邮件 (Email Protection)",
    "1.3.6.1.5.5.7.3.5": "IP 安全终端系统 (IPsec End System)",
    "1.3.6.1.5.5.7.3.6": "IP 安全隧道终端 (IPsec Tunnel)",
    "1.3.6.1.5.5.7.3.7": "IP 安全用户 (IPsec User)",
    "1.3.6.1.5.5.7.3.8": "时间戳 (Time Stamping)",
    "1.3.6.1.5.5.7.3.9": "OCSP 签名 (OCSP Signing)",
    "1.2.156.10197.6.1": "SM2 加密 (SM2 Encryption)",
    "1.2.156.10197.6.2": "SM2 签名 (SM2 Signing)"
}

// 获取 OID 描述（如果 oids 对象可用）
const getOidDescription = (oid) => {
    try {
        if (typeof oids !== 'undefined' && oids[oid]) {
            return oids[oid].d || oid
        }
        // 常用 OID 映射
        const oidMap = {
            [OID_SM2_ECC]: 'SM2 椭圆曲线公钥',
            [OID_RSA_ENCRYPTION]: 'RSA 加密',
            [OID_SM2_WITH_SM3]: 'SM2withSM3',
            [OID_RSA_WITH_SHA1]: 'RSAwithSHA1',
            [OID_RSA_WITH_SHA256]: 'RSAwithSHA256',
            [OID_RSA_WITH_SHA384]: 'RSAwithSHA384',
            [OID_RSA_WITH_SHA512]: 'RSAwithSHA512'
        }
        return oidMap[oid] || oid
    } catch (e) {
        return oid
    }
}

// 解析 DN（Distinguished Name）
const parseDN = (dn) => {
    if (!dn || !dn.sub) return ""
    const parts = []
    // DN 是 SEQUENCE，包含多个 RDN
    for (let i = 0; i < dn.sub.length; i++) {
        const rdn = dn.sub[i]
        // RDN 是 SET，包含多个 AttributeTypeAndValue
        if (rdn.sub) {
            for (let j = 0; j < rdn.sub.length; j++) {
                const attr = rdn.sub[j]
                if (attr.sub && attr.sub.length >= 2) {
                    const attrType = attr.sub[0].content()
                    const attrValue = attr.sub[1].content()
                    let typeName = ""
                    // 常见的属性类型 OID
                    if (attrType === "2.5.4.3" || attrType.indexOf("2.5.4.3") !== -1) typeName = "CN"
                    else if (attrType === "2.5.4.6" || attrType.indexOf("2.5.4.6") !== -1) typeName = "C"
                    else if (attrType === "2.5.4.7" || attrType.indexOf("2.5.4.7") !== -1) typeName = "L"
                    else if (attrType === "2.5.4.8" || attrType.indexOf("2.5.4.8") !== -1) typeName = "ST"
                    else if (attrType === "2.5.4.10" || attrType.indexOf("2.5.4.10") !== -1) typeName = "O"
                    else if (attrType === "2.5.4.11" || attrType.indexOf("2.5.4.11") !== -1) typeName = "OU"
                    else if (attrType === "2.5.4.4" || attrType.indexOf("2.5.4.4") !== -1) typeName = "SN"
                    else if (attrType === "2.5.4.5" || attrType.indexOf("2.5.4.5") !== -1) typeName = "SERIALNUMBER"
                    else if (attrType === "1.2.840.113549.1.9.1" || attrType.indexOf("1.2.840.113549.1.9.1") !== -1) typeName = "E"
                    else if (attrType === "0.9.2342.19200300.100.1.1" || attrType.indexOf("0.9.2342.19200300.100.1.1") !== -1) typeName = "UID"
                    else {
                        // 尝试从 OID 获取描述
                        const oidDesc = getOidDescription(attrType)
                        typeName = oidDesc !== attrType ? oidDesc : attrType
                    }
                    parts.push({ type: typeName, value: attrValue, oid: attrType })
                }
            }
        }
    }
    return parts
}

// 格式化 DN 为字符串
const formatDN = (dnParts) => {
    if (!dnParts || dnParts.length === 0) return ''
    return dnParts.map(p => `${p.type}=${p.value}`).join(', ')
}

// 从 DN 中提取特定字段
const extractField = (dnParts, fieldName) => {
    if (!dnParts || dnParts.length === 0) return ''
    const field = dnParts.find(p => p.type === fieldName)
    return field ? field.value : ''
}

// 解析时间
const parseTime = (timeObj) => {
    if (!timeObj) return ""
    try {
        return timeObj.content()
    } catch (e) {
        return ""
    }
}

// 解析公钥信息
const parsePublicKeyInfo = (publicKeyInfo, ASN1) => {
    if (!publicKeyInfo || !publicKeyInfo.sub || publicKeyInfo.sub.length < 2) {
        return { algorithm: "", algorithmName: "", keyType: "", publicKey: "", keyDetails: "" }
    }

    const algorithm = publicKeyInfo.sub[0]
    const publicKey = publicKeyInfo.sub[1]

    let algOid = ""
    if (algorithm.sub && algorithm.sub.length > 0) {
        algOid = algorithm.sub[0].content()
    }

    let keyType = ""
    if (algOid === OID_SM2_ECC) {
        keyType = "SM2"
    } else if (algOid === OID_RSA_ENCRYPTION) {
        keyType = "RSA"
    } else {
        keyType = "未知"
    }

    let publicKeyData = ""
    let keyDetails = ""
    let keyLength = ""
    if (publicKey && ASN1) {
        try {
            publicKeyData = publicKey.toB64String()
            
            // 尝试解析公钥内容
            const keyStream = publicKey.stream
            const keyStart = publicKey.posContent()
            const keyEnd = publicKey.posEnd()
            
            if (keyStart < keyEnd) {
                const unusedBits = keyStream.get(keyStart)
                const actualKeyStart = keyStart + 1
                
                if (keyType === "RSA" && actualKeyStart < keyEnd) {
                    // RSA 公钥结构: RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
                    try {
                        const keyDataArray = []
                        const enc = keyStream.enc
                        for (let i = actualKeyStart; i < keyEnd; i++) {
                            if (typeof enc === 'string') {
                                keyDataArray.push(enc.charCodeAt(i))
                            } else {
                                keyDataArray.push(enc[i])
                            }
                        }
                        const rsaKey = ASN1.decode(keyDataArray, 0)
                        if (rsaKey.sub && rsaKey.sub.length >= 2) {
                            const modulusNode = rsaKey.sub[0]
                            const modulus = modulusNode.content()
                            const exponent = rsaKey.sub[1].content()
                            keyDetails = `模数(N): ${modulus.substring(0, 100)}...\n指数(e): ${exponent}`
                            // 计算 RSA 密钥长度：模数字节数 × 8（去除前导 0x00 填充字节）
                            const mStart = modulusNode.posContent()
                            const mEnd = modulusNode.posEnd()
                            let bits = (mEnd - mStart) * 8
                            if (keyDataArray[mStart] === 0x00) bits -= 8
                            keyLength = `${bits} 位`
                        }
                    } catch (e) {
                        keyDetails = `RSA公钥数据长度: ${keyEnd - actualKeyStart} 字节`
                    }
                } else if (keyType === "SM2" && actualKeyStart < keyEnd) {
                    // SM2 公钥是椭圆曲线点
                    try {
                        const keyDataArray = []
                        const enc = keyStream.enc
                        for (let i = actualKeyStart; i < keyEnd; i++) {
                            if (typeof enc === 'string') {
                                keyDataArray.push(enc.charCodeAt(i))
                            } else {
                                keyDataArray.push(enc[i])
                            }
                        }
                        const sm2Key = ASN1.decode(keyDataArray, 0)
                        if (sm2Key.sub && sm2Key.sub.length >= 2) {
                            const x = sm2Key.sub[0].content()
                            const y = sm2Key.sub[1].content()
                            keyDetails = `X坐标: ${x.substring(0, 50)}...\nY坐标: ${y.substring(0, 50)}...`
                        } else {
                            keyDetails = `SM2公钥数据长度: ${keyEnd - actualKeyStart} 字节`
                        }
                        keyLength = "256 位"
                    } catch (e) {
                        keyDetails = `SM2公钥数据长度: ${keyEnd - actualKeyStart} 字节`
                    }
                }
            }
        } catch (e) {
            console.warn('解析公钥详情失败:', e)
            keyDetails = ""
        }
    }

    return {
        algorithm: algOid,
        algorithmName: getOidDescription(algOid),
        keyType: keyType,
        publicKey: publicKeyData,
        keyDetails: keyDetails,
        keyLength: keyLength
    }
}

// 解析证书版本
const parseVersion = (tbs, index) => {
    let version = "v1"
    let currentIndex = index
    if (tbs[currentIndex].tag.tagNumber === 0 && tbs[currentIndex].tag.tagClass === 2) {
        version = "v" + (parseInt(tbs[currentIndex].sub[0].content()) + 1)
        currentIndex++
    }
    return { version, nextIndex: currentIndex }
}

// 解析签名算法
const parseSignatureAlgorithm = (tbs, index) => {
    let sigAlgOid = ""
    let sigAlgName = ""
    if (tbs[index].sub && tbs[index].sub.length > 0) {
        sigAlgOid = tbs[index].sub[0].content()
        sigAlgName = getOidDescription(sigAlgOid)
    }
    return { sigAlgOid, sigAlgName, nextIndex: index + 1 }
}

// 解析有效期
const parseValidity = (validity) => {
    let notBefore = ""
    let notAfter = ""
    if (validity.sub && validity.sub.length >= 2) {
        notBefore = parseTime(validity.sub[0])
        notAfter = parseTime(validity.sub[1])
    }
    return { notBefore, notAfter }
}

// 提取公钥原始数据（字节数组）- 根据 extractPublicKeyBase64 的逻辑提取 BIT STRING 的字节数据
const extractPublicKeyBytes = (publicKeyInfoObj) => {
    try {
        if (publicKeyInfoObj && publicKeyInfoObj.sub && publicKeyInfoObj.sub.length >= 2) {
            const publicKeyBitString = publicKeyInfoObj.sub[1]
            if (publicKeyBitString && publicKeyBitString.stream) {
                // 从 BIT STRING 的 stream 中读取字节数据（包括 tag、length 和 content）
                const stream = publicKeyBitString.stream
                const start = publicKeyBitString.posContent()
                const end = publicKeyBitString.posEnd()
                
                if (start < end) {
                    const bytes = []
                    for (let i = start; i < end; i++) {
                        bytes.push(stream.get(i))
                    }
                    return bytes
                }
            }
        }
    } catch (e) {
        console.warn('提取公钥字节数据失败:', e)
    }
    return null
}

// 提取公钥 Base64
const extractPublicKeyBase64 = (publicKeyInfoObj) => {
    try {
        if (publicKeyInfoObj && publicKeyInfoObj.sub && publicKeyInfoObj.sub.length >= 2) {
            const publicKeyBitString = publicKeyInfoObj.sub[1]
            if (publicKeyBitString) {
                return publicKeyBitString.toB64String()
            }
        }
    } catch (e) {
        console.warn('提取公钥 Base64 失败:', e)
    }
    return ""
}


// 提取公钥 Bit 字符串
const extractPublicKeyBits = (publicKeyInfoObj) => {
    try {
        const bytes = extractPublicKeyBytes(publicKeyInfoObj)
        if (bytes && bytes.length > 0) {
            // 转换为 bit 字符串
            let bitString = ""
            for (let i = 0; i < bytes.length; i++) {
                const byte = bytes[i]
                for (let bit = 7; bit >= 0; bit--) {
                    bitString += (byte >> bit) & 1 ? '1' : '0'
                }
            }
            return bitString
        }
    } catch (e) {
        console.warn('提取公钥 Bit 字符串失败:', e)
    }
    return ""
}

// 提取裸公钥原始数据（字节数组）- 从 subjectPublicKey BIT STRING 中提取（跳过 unused bits）
const extractRawPublicKeyBytes = (publicKeyInfoObj) => {
    try {
        if (publicKeyInfoObj && publicKeyInfoObj.sub && publicKeyInfoObj.sub.length >= 2) {
            const publicKeyBitString = publicKeyInfoObj.sub[1] // subjectPublicKey BIT STRING
            if (publicKeyBitString && publicKeyBitString.stream) {
                // 从 BIT STRING 的 stream 中读取原始字节数据（跳过 unused bits）
                const stream = publicKeyBitString.stream
                const start = publicKeyBitString.posContent()
                const end = publicKeyBitString.posEnd()
                
                if (start < end) {
                    // BIT STRING 的第一个字节是 unused bits，跳过
                    const unusedBits = stream.get(start)
                    const actualKeyStart = start + 1
                    
                    if (actualKeyStart < end) {
                        const bytes = []
                        for (let i = actualKeyStart; i < end; i++) {
                            bytes.push(stream.get(i))
                        }
                        return bytes
                    }
                }
            }
        }
    } catch (e) {
        console.warn('提取裸公钥字节数据失败:', e)
    }
    return null
}

// 提取裸公钥 Base64
const extractRawPublicKeyBase64 = (publicKeyInfoObj) => {
    try {
        const bytes = extractRawPublicKeyBytes(publicKeyInfoObj)
        if (bytes && bytes.length > 0) {
            // 转换为 Base64
            const binaryString = String.fromCharCode.apply(null, bytes)
            return btoa(binaryString)
        }
    } catch (e) {
        console.warn('提取裸公钥 Base64 失败:', e)
    }
    return ""
}

// 提取裸公钥 Bit 字符串
const extractRawPublicKeyBits = (publicKeyInfoObj) => {
    try {
        const bytes = extractRawPublicKeyBytes(publicKeyInfoObj)
        if (bytes && bytes.length > 0) {
            // 转换为 bit 字符串
            let bitString = ""
            for (let i = 0; i < bytes.length; i++) {
                const byte = bytes[i]
                for (let bit = 7; bit >= 0; bit--) {
                    bitString += (byte >> bit) & 1 ? '1' : '0'
                }
            }
            return bitString
        }
    } catch (e) {
        console.warn('提取裸公钥 Bit 字符串失败:', e)
    }
    return ""
}

// 提取签名值 Base64
const extractSignatureValueBase64 = (signatureValue) => {
    try {
        if (signatureValue) {
            return signatureValue.toB64String()
        }
    } catch (e) {
        console.warn('提取签名值 Base64 失败:', e)
    }
    return ""
}

// 解析密钥用法 (根据 RFC5280)
// KeyUsage ::= BIT STRING {
//   digitalSignature        (0),
//   nonRepudiation          (1), -- recent editions of X.509 have renamed this bit to contentCommitment
//   keyEncipherment         (2),
//   dataEncipherment        (3),
//   keyAgreement            (4),
//   keyCertSign             (5),
//   cRLSign                 (6),
//   encipherOnly            (7),
//   decipherOnly            (8)
// }
const parseKeyUsage = (extValue) => {
    try {
        if (!extValue) return ""
        
        // KeyUsage 的值是 BIT STRING
        let bitString = null
        if (extValue.tag.tagNumber === 0x03) {
            // 直接是 BIT STRING
            bitString = extValue
        } else if (extValue.sub && extValue.sub.length > 0) {
            // 可能是 SEQUENCE 包含 BIT STRING
            bitString = extValue.sub[0]
        }
        
        if (!bitString || bitString.tag.tagNumber !== 0x03) {
            console.warn('密钥用法不是 BIT STRING 格式')
            return ""
        }
        
        const stream = bitString.stream
        const start = bitString.posContent()
        const end = bitString.posEnd()
        
        if (start >= end) return ""
        
        // BIT STRING 的第一个字节是未使用的位数 (unused bits)
        const unusedBits = stream.get(start)
        const actualStart = start + 1
        
        // RFC5280 定义的密钥用法位标志（从位0开始）
        const usageNames = [
            "digitalSignature (0)",      // bit 0
            "nonRepudiation (1)",        // bit 1 (contentCommitment)
            "keyEncipherment (2)",      // bit 2
            "dataEncipherment (3)",     // bit 3
            "keyAgreement (4)",         // bit 4
            "keyCertSign (5)",          // bit 5
            "cRLSign (6)",              // bit 6
            "encipherOnly (7)",         // bit 7
            "decipherOnly (8)"          // bit 8
        ]
        
        const bits = []
        
        // 解析 BIT STRING 中的位
        for (let i = actualStart; i < end; i++) {
            const byte = stream.get(i)
            const byteIndex = i - actualStart
            
            // 遍历每个字节的8位
            for (let bitPos = 0; bitPos < 8; bitPos++) {
                // 计算全局位索引：字节索引 * 8 + 位位置
                const bitIndex = byteIndex * 8 + bitPos
                
                // 检查是否超过定义的位数（最多9位）
                if (bitIndex >= usageNames.length) break
                
                // 检查该位是否被设置
                // 从最高位（MSB）开始：0x80 = 10000000, 0x40 = 01000000, ...
                const bitMask = 0x80 >> bitPos
                if (byte & bitMask) {
                    bits.push(usageNames[bitIndex])
                }
            }
        }
        
        // 如果最后一个字节有未使用的位，需要跳过
        if (unusedBits > 0 && end > actualStart) {
            const lastByteIndex = end - actualStart - 1
            const lastByte = stream.get(end - 1)
            // 移除未使用位对应的标志（如果有的话）
            // 这里通常不需要特殊处理，因为未使用的位不会影响已解析的位
        }
        
        return bits.length > 0 ? bits.join(", ") : ""
    } catch (e) {
        console.warn('解析密钥用法失败:', e)
        return ""
    }
}

// 解析扩展密钥用法
const parseExtendedKeyUsage = (extValue) => {
    try {
        if (!extValue) return ""
        
        // ExtendedKeyUsage ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
        // KeyPurposeId ::= OBJECT IDENTIFIER
        
        let oidList = null
        if (extValue.tag.tagNumber === 0x10 && extValue.sub) {
            // SEQUENCE of OIDs
            oidList = extValue.sub
        } else if (extValue.sub && extValue.sub.length > 0) {
            oidList = extValue.sub
        }
        
        if (!oidList) return ""
        const usages = []
        for (let i = 0; i < oidList.length; i++) {
            const usageOid = oidList[i]
            if (usageOid && usageOid.tag.tagNumber === 0x06) { // OBJECT IDENTIFIER
                const oid = usageOid.content()
                const usageName = EXTENDED_KEY_USAGE_NAMES[oid] || oid
                usages.push(usageName)
            }
        }
        
        return usages.length > 0 ? usages.join(", ") : ""
    } catch (e) {
        console.warn('解析扩展密钥用法失败:', e)
        return ""
    }
}

// 解析 CRL 颁发点 (根据 RFC5280)
// CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
// DistributionPoint ::= SEQUENCE {
//   distributionPoint [0] DistributionPointName OPTIONAL,
//   reasons [1] ReasonFlags OPTIONAL,
//   cRLIssuer [2] GeneralNames OPTIONAL
// }
// DistributionPointName ::= CHOICE {
//   fullName [0] GeneralNames,
//   nameRelativeToCRLIssuer [1] RelativeDistinguishedName
// }
// GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
// GeneralName ::= CHOICE {
//   uniformResourceIdentifier [6] IA5String,
//   ...
// }
const parseCRLDistributionPoints = (extValue) => {
    try {
        if (!extValue || !extValue.sub) return ""
        const points = []
        
        // CRLDistributionPoints 是 SEQUENCE OF DistributionPoint
        for (let i = 0; i < extValue.sub.length; i++) {
            const distributionPoint = extValue.sub[i]
            if (!distributionPoint || !distributionPoint.sub) continue
            
            let pointInfo = {
                uris: [],
                reasons: "",
                crlIssuer: ""
            }
            
            // 遍历 DistributionPoint 的各个可选字段
            for (let j = 0; j < distributionPoint.sub.length; j++) {
                const field = distributionPoint.sub[j]
                if (!field) continue
                
                // [0] distributionPoint (DistributionPointName)
                if (field.tag.tagNumber === 0 && field.tag.tagClass === 2) {
                    // DistributionPointName 是 CHOICE
                    const distPointName = field.sub && field.sub.length > 0 ? field.sub[0] : field
                    
                    // [0] fullName (GeneralNames)
                    if (distPointName.tag.tagNumber === 0 && distPointName.tag.tagClass === 2) {
                        // GeneralNames ::= SEQUENCE OF GeneralName
                        let generalNames = distPointName.sub && distPointName.sub.length > 0 ? distPointName.sub[0] : distPointName
                        
                        // 处理 GeneralName 的函数
                        const processGeneralName = (generalName) => {
                            if (!generalName) return
                            
                            // GeneralName 是 CHOICE，tagNumber 表示类型（context-specific）
                            // 如果是构造类型（constructed），从 sub 中获取
                            // 如果是原始类型（primitive），从 stream.enc 中直接读取
                            
                            // [6] uniformResourceIdentifier (IA5String) - primitive
                            if (generalName.tag.tagNumber === 6 && generalName.tag.tagClass === 2) {
                                let uri = ""
                                if (generalName.tag.tagConstructed) {
                                    // 构造类型，从 sub 获取
                                    if (generalName.sub && generalName.sub.length > 0) {
                                        uri = generalName.sub[0].content()
                                    }
                                } else {
                                    // 原始类型，从 stream.enc 直接读取
                                    try {
                                        const stream = generalName.stream
                                        const start = generalName.posContent()
                                        const end = generalName.posEnd()
                                        
                                        // 使用 stream.get() 方法读取字节
                                        const bytes = []
                                        for (let idx = start; idx < end; idx++) {
                                            bytes.push(stream.get(idx))
                                        }
                                        // 将字节数组转换为字符串
                                        uri = String.fromCharCode.apply(null, bytes)
                                        
                                        console.log('读取 URI:', { start, end, length: end - start, uri })
                                    } catch (e) {
                                        console.warn('读取 URI 失败:', e, generalName)
                                    }
                                }
                                if (uri) pointInfo.uris.push(uri)
                            }
                            // [4] directoryName (Name) - constructed
                            else if (generalName.tag.tagNumber === 4 && generalName.tag.tagClass === 2) {
                                if (generalName.sub && generalName.sub.length > 0) {
                                    const dn = formatDN(parseDN(generalName.sub[0]))
                                    pointInfo.uris.push(`LDAP: ${dn}`)
                                }
                            }
                            // [2] dNSName (IA5String) - primitive
                            else if (generalName.tag.tagNumber === 2 && generalName.tag.tagClass === 2) {
                                let dns = ""
                                if (generalName.tag.tagConstructed) {
                                    if (generalName.sub && generalName.sub.length > 0) {
                                        dns = generalName.sub[0].content()
                                    }
                                } else {
                                    try {
                                        const stream = generalName.stream
                                        const start = generalName.posContent()
                                        const end = generalName.posEnd()
                                        
                                        // 使用 stream.get() 方法读取字节
                                        const bytes = []
                                        for (let idx = start; idx < end; idx++) {
                                            bytes.push(stream.get(idx))
                                        }
                                        // 将字节数组转换为字符串
                                        dns = String.fromCharCode.apply(null, bytes)
                                    } catch (e) {
                                        console.warn('读取 DNS 失败:', e)
                                    }
                                }
                                if (dns) pointInfo.uris.push(`DNS: ${dns}`)
                            }
                            // [1] rfc822Name (IA5String) - primitive
                            else if (generalName.tag.tagNumber === 1 && generalName.tag.tagClass === 2) {
                                let email = ""
                                if (generalName.tag.tagConstructed) {
                                    if (generalName.sub && generalName.sub.length > 0) {
                                        email = generalName.sub[0].content()
                                    }
                                } else {
                                    try {
                                        const stream = generalName.stream
                                        const start = generalName.posContent()
                                        const end = generalName.posEnd()
                                        
                                        // 使用 stream.get() 方法读取字节
                                        const bytes = []
                                        for (let idx = start; idx < end; idx++) {
                                            bytes.push(stream.get(idx))
                                        }
                                        // 将字节数组转换为字符串
                                        email = String.fromCharCode.apply(null, bytes)
                                    } catch (e) {
                                        console.warn('读取 Email 失败:', e)
                                    }
                                }
                                if (email) pointInfo.uris.push(`Email: ${email}`)
                            }
                        }
                        
                        // 如果 generalNames 是 SEQUENCE (tagNumber = 16 = 0x10)，遍历其 sub
                        if (generalNames.tag.tagNumber === 16 || generalNames.tag.tagNumber === 0x10) {
                            // SEQUENCE，遍历其 sub
                            if (generalNames.sub && generalNames.sub.length > 0) {
                                for (let k = 0; k < generalNames.sub.length; k++) {
                                    processGeneralName(generalNames.sub[k])
                                }
                            }
                        } else {
                            // 如果不是 SEQUENCE，可能 generalNames 本身就是单个 GeneralName
                            // 或者需要从 distPointName.sub 中获取所有 GeneralName
                            if (distPointName.sub && distPointName.sub.length > 0) {
                                // 遍历 distPointName.sub，查找所有 GeneralName
                                for (let k = 0; k < distPointName.sub.length; k++) {
                                    const item = distPointName.sub[k]
                                    // 如果是 SEQUENCE，遍历其 sub
                                    if (item.tag.tagNumber === 16 || item.tag.tagNumber === 0x10) {
                                        if (item.sub && item.sub.length > 0) {
                                            for (let m = 0; m < item.sub.length; m++) {
                                                processGeneralName(item.sub[m])
                                            }
                                        }
                                    } else {
                                        // 直接是 GeneralName
                                        processGeneralName(item)
                                    }
                                }
                            } else {
                                // 直接处理 generalNames 作为 GeneralName
                                processGeneralName(generalNames)
                            }
                        }
                    }
                    // [1] nameRelativeToCRLIssuer (RelativeDistinguishedName)
                    else if (distPointName.tag.tagNumber === 1 && distPointName.tag.tagClass === 2) {
                        const rdn = formatDN(parseDN(distPointName.sub[0]))
                        pointInfo.uris.push(`RDN: ${rdn}`)
                    }
                }
                // [1] reasons (ReasonFlags) - BIT STRING
                else if (field.tag.tagNumber === 1 && field.tag.tagClass === 2) {
                    const reasonFlags = field.sub && field.sub.length > 0 ? field.sub[0] : field
                    if (reasonFlags && reasonFlags.tag.tagNumber === 0x03) { // BIT STRING
                        const reasons = parseReasonFlags(reasonFlags)
                        pointInfo.reasons = reasons
                    }
                }
                // [2] cRLIssuer (GeneralNames)
                else if (field.tag.tagNumber === 2 && field.tag.tagClass === 2) {
                    let crlIssuerNames = field.sub && field.sub.length > 0 ? field.sub[0] : field
                    // 如果是 SEQUENCE，取其 sub
                    if (crlIssuerNames.tag.tagNumber === 0x10 && crlIssuerNames.sub) {
                        const issuerNames = []
                        for (let k = 0; k < crlIssuerNames.sub.length; k++) {
                            const gn = crlIssuerNames.sub[k]
                            if (gn && gn.tag.tagNumber === 4 && gn.tag.tagClass === 2) { // directoryName
                                const dn = formatDN(parseDN(gn.sub[0]))
                                issuerNames.push(dn)
                            }
                        }
                        pointInfo.crlIssuer = issuerNames.join(", ")
                    }
                }
            }
            
            // 格式化输出
            let pointStr = ""
            if (pointInfo.uris.length > 0) {
                pointStr = pointInfo.uris.join("\n")
            }
            if (pointInfo.reasons) {
                pointStr += (pointStr ? "\n" : "") + `原因: ${pointInfo.reasons}`
            }
            if (pointInfo.crlIssuer) {
                pointStr += (pointStr ? "\n" : "") + `CRL颁发者: ${pointInfo.crlIssuer}`
            }
            
            if (pointStr) {
                points.push(pointStr)
            }
        }
        
        return points.length > 0 ? points.join("\n\n") : ""
    } catch (e) {
        console.warn('解析CRL颁发点失败:', e)
        return ""
    }
}

// 解析 ReasonFlags (BIT STRING)
// ReasonFlags ::= BIT STRING {
//   unused (0),
//   keyCompromise (1),
//   cACompromise (2),
//   affiliationChanged (3),
//   superseded (4),
//   cessationOfOperation (5),
//   certificateHold (6),
//   privilegeWithdrawn (7),
//   aACompromise (8)
// }
const parseReasonFlags = (reasonFlags) => {
    try {
        if (!reasonFlags || reasonFlags.tag.tagNumber !== 0x03) return ""
        
        const stream = reasonFlags.stream
        const start = reasonFlags.posContent()
        const end = reasonFlags.posEnd()
        if (start >= end) return ""
        
        const unusedBits = stream.get(start)
        const actualStart = start + 1
        
        const reasonNames = [
            "unused",
            "keyCompromise",
            "cACompromise",
            "affiliationChanged",
            "superseded",
            "cessationOfOperation",
            "certificateHold",
            "privilegeWithdrawn",
            "aACompromise"
        ]
        
        const reasons = []
        for (let i = actualStart; i < end; i++) {
            const byte = stream.get(i)
            const byteIndex = i - actualStart
            for (let bitPos = 0; bitPos < 8; bitPos++) {
                const bitIndex = byteIndex * 8 + bitPos
                if (bitIndex >= reasonNames.length) break
                const bitMask = 0x80 >> bitPos
                if (byte & bitMask) {
                    reasons.push(reasonNames[bitIndex])
                }
            }
        }
        
        return reasons.length > 0 ? reasons.join(", ") : ""
    } catch (e) {
        return ""
    }
}

// 解析颁发者密钥标识符
const parseAuthorityKeyIdentifier = (extValue) => {
    try {
        if (!extValue || !extValue.sub) return ""
        
        // AuthorityKeyIdentifier ::= SEQUENCE {
        //   keyIdentifier             [0] KeyIdentifier           OPTIONAL,
        //   authorityCertIssuer       [1] GeneralNames            OPTIONAL,
        //   authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL
        // }
        // KeyIdentifier ::= OCTET STRING
        
        for (let i = 0; i < extValue.sub.length; i++) {
            const item = extValue.sub[i]
            // 查找 [0] keyIdentifier
            if (item.tag.tagNumber === 0 && item.tag.tagClass === 2) { // [0] IMPLICIT
                const keyIdOctets = item.sub && item.sub.length > 0 ? item.sub[0] : item
                if (keyIdOctets && (keyIdOctets.tag.tagNumber === 0x04 || keyIdOctets.tag.tagNumber === 0x80)) {
                    const stream = keyIdOctets.stream
                    const start = keyIdOctets.posContent()
                    const end = keyIdOctets.posEnd()
                    const bytes = []
                    for (let j = start; j < end; j++) {
                        bytes.push(stream.get(j).toString(16).padStart(2, '0'))
                    }
                    return bytes.join(":").toUpperCase()
                }
            }
        }
        return ""
    } catch (e) {
        console.warn('解析颁发者密钥标识符失败:', e)
        return ""
    }
}

// 解析使用者密钥标识符
const parseSubjectKeyIdentifier = (extValue) => {
    try {
        if (!extValue) return ""
        
        // SubjectKeyIdentifier ::= KeyIdentifier
        // KeyIdentifier ::= OCTET STRING
        
        let keyId = null
        if (extValue.tag.tagNumber === 0x04) {
            // 直接是OCTET STRING
            keyId = extValue
        } else if (extValue.sub && extValue.sub.length > 0) {
            // 可能是SEQUENCE包含OCTET STRING
            keyId = extValue.sub[0]
        }
        
        if (keyId && keyId.tag.tagNumber === 0x04) { // OCTET STRING
            const stream = keyId.stream
            const start = keyId.posContent()
            const end = keyId.posEnd()
            const bytes = []
            for (let i = start; i < end; i++) {
                bytes.push(stream.get(i).toString(16).padStart(2, '0'))
            }
            return bytes.join(":").toUpperCase()
        }
        return ""
    } catch (e) {
        console.warn('解析使用者密钥标识符失败:', e)
        return ""
    }
}

// 解析授权信息访问
const parseAuthorityInfoAccess = (extValue) => {
    try {
        if (!extValue || !extValue.sub) return ""
        const accessDescriptions = []
        
        for (let i = 0; i < extValue.sub.length; i++) {
            const desc = extValue.sub[i]
            if (desc.sub && desc.sub.length >= 2) {
                const accessMethod = desc.sub[0].content() // OID
                const accessLocation = desc.sub[1]
                
                let location = ""
                if (accessLocation.sub && accessLocation.sub.length > 0) {
                    const locationType = accessLocation.tag.tagNumber
                    if (locationType === 0x06) { // uniformResourceIdentifier
                        location = accessLocation.sub[0].content()
                    } else if (locationType === 0x04) { // directoryName
                        location = formatDN(parseDN(accessLocation.sub[0]))
                    }
                }
                
                const methodNames = {
                    "1.3.6.1.5.5.7.48.1": "OCSP",
                    "1.3.6.1.5.5.7.48.2": "CA Issuers"
                }
                const methodName = methodNames[accessMethod] || accessMethod
                accessDescriptions.push(`${methodName}: ${location}`)
            }
        }
        
        return accessDescriptions.length > 0 ? accessDescriptions.join("\n") : ""
    } catch (e) {
        return ""
    }
}

// 解析 Certificate Template Name (1.3.6.1.4.1.311.20.2)
const parseCertTemplateName = (value) => {
    try {
        // 内容是一个 BMPString 或 UTF8String
        return value.content() || ""
    } catch (e) {
        return ""
    }
}

// 解析 Certificate Template Information (1.3.6.1.4.1.311.21.7)
const parseCertTemplateInfo = (value) => {
    try {
        // SEQUENCE { templateID OBJECT IDENTIFIER, majorVersion INTEGER, minorVersion INTEGER }
        if (!value || !value.sub || value.sub.length < 1) return ""
        const parts = []
        const templateOid = value.sub[0].content()
        parts.push(`模板OID: ${templateOid}`)
        if (value.sub.length >= 2) parts.push(`主版本: ${value.sub[1].content()}`)
        if (value.sub.length >= 3) parts.push(`次版本: ${value.sub[2].content()}`)
        return parts.join(', ')
    } catch (e) {
        return ""
    }
}

// 解析 Basic Constraints 扩展 (2.5.29.19)
const parseBasicConstraints = (value) => {
    try {
        // BasicConstraints ::= SEQUENCE { cA BOOLEAN OPTIONAL, pathLenConstraint INTEGER OPTIONAL }
        if (!value || !value.sub) {
            // 空 SEQUENCE 表示终端实体证书
            return "终端实体证书 (End Entity)"
        }
        let isCA = false
        let pathLen = null
        for (let i = 0; i < value.sub.length; i++) {
            const item = value.sub[i]
            if (item.tag.tagNumber === 0x01) { // BOOLEAN
                const content = item.content()
                isCA = content === true || content === 'true' || content === 'TRUE' || content === 1
            } else if (item.tag.tagNumber === 0x02) { // INTEGER
                pathLen = item.content()
            }
        }
        if (isCA) {
            return pathLen !== null
                ? `CA证书, 最大路径长度: ${pathLen}`
                : "CA证书 (无路径长度限制)"
        }
        return "终端实体证书 (End Entity)"
    } catch (e) {
        return ""
    }
}

// 解析 Subject Alternative Name 扩展 (2.5.29.17)
const parseSubjectAltName = (value) => {
    try {
        // SubjectAltName ::= GeneralNames ::= SEQUENCE OF GeneralName
        if (!value || !value.sub) return ""
        const names = []
        const typeLabels = {
            0: "otherName",
            1: "rfc822Name",     // email
            2: "dNSName",        // DNS
            3: "x400Address",
            4: "directoryName",
            5: "ediPartyName",
            6: "uniformResourceIdentifier", // URI
            7: "iPAddress",
            8: "registeredID"
        }
        for (let i = 0; i < value.sub.length; i++) {
            const item = value.sub[i]
            const tagNum = item.tag.tagNumber
            const label = typeLabels[tagNum] || `[${tagNum}]`
            let val = ""
            try {
                if (tagNum === 7) {
                    // iPAddress: 读取原始字节，转为点分十进制
                    const start = item.posContent()
                    const end = item.posEnd()
                    const bytes = []
                    for (let j = start; j < end; j++) {
                        bytes.push(item.stream.get(j))
                    }
                    if (bytes.length === 4) {
                        val = bytes.join('.')
                    } else if (bytes.length === 16) {
                        // IPv6
                        const parts = []
                        for (let k = 0; k < 16; k += 2) {
                            parts.push(((bytes[k] << 8) | bytes[k + 1]).toString(16).padStart(4, '0'))
                        }
                        val = parts.join(':')
                    } else {
                        val = bytes.map(b => b.toString(16).padStart(2, '0')).join(':')
                    }
                } else {
                    val = item.content() || ""
                    if (typeof val !== 'string') val = String(val)
                }
            } catch (e) {
                val = "(解析失败)"
            }
            names.push(`${label}: ${val}`)
        }
        return names.join("\n")
    } catch (e) {
        return ""
    }
}

// 解析证书扩展
const parseExtensions = (extensions, ASN1) => {
    const extData = {
        keyUsage: "",
        extendedKeyUsage: "",
        crlDistributionPoints: "",
        authorityKeyIdentifier: "",
        subjectKeyIdentifier: "",
        authorityInfoAccess: "",
        basicConstraints: "",
        subjectAltName: "",
        certTemplate: ""
    }

    if (!extensions || !extensions.sub) {
        console.warn('扩展字段为空或没有子元素')
        return extData
    }
    
    console.log('开始解析扩展，扩展数量:', extensions.sub.length)
    for (let i = 0; i < extensions.sub.length; i++) {
        const ext = extensions.sub[i]
        console.log(ext, ' -- ', ext.sub[0].content())
        if (!ext || !ext.sub || ext.sub.length < 1) {
            console.warn(`扩展 ${i} 格式不正确`)
            continue
        }
        
        // 获取扩展OID
        let extOid = ""
        try {
            if (ext.sub[0].tag.tagNumber === 0x06) { // OBJECT IDENTIFIER
                extOid = ext.sub[0].content()
                // 去除可能的空格和换行，并只取第一行（OID可能在多行文本的第一行）
                extOid = extOid.trim()
                // 如果包含换行符，只取第一行
                if (extOid.includes('\n')) {
                    extOid = extOid.split('\n')[0].trim()
                }
                // 如果包含其他分隔符（如空格、制表符），也只取第一部分
                if (extOid.includes(' ') || extOid.includes('\t')) {
                    extOid = extOid.split(/[\s\t]/)[0].trim()
                }
            } else {
                console.warn(`扩展 ${i} 第一个元素不是OID`)
                continue
            }
        } catch (e) {
            console.warn(`扩展 ${i} 获取OID失败:`, e)
            continue
        }
        
        console.log(`解析扩展 ${i}, OID: "${extOid}" (原始值: "${ext.sub[0].content()}")`)
        
        let extValue = null
        
        // Extension ::= SEQUENCE {
        //   extnID      OBJECT IDENTIFIER,
        //   critical    BOOLEAN DEFAULT FALSE,
        //   extnValue   OCTET STRING
        // }
        // 检查是否有 critical 标志（BOOLEAN）
        let valueIndex = 1
        if (ext.sub.length > 1 && ext.sub[1].tag.tagNumber === 0x01) { // BOOLEAN (critical)
            valueIndex = 2
        }
        
        if (ext.sub.length > valueIndex && ext.sub[valueIndex]) {
            extValue = ext.sub[valueIndex]
            
            // extnValue 是 OCTET STRING，需要解码其中的DER编码数据
            if (extValue.tag.tagNumber === 0x04) { // OCTET STRING
                try {
                    const stream = extValue.stream
                    const start = extValue.posContent()
                    const end = extValue.posEnd()
                    const bytes = []
                    for (let j = start; j < end; j++) {
                        const byte = stream.get(j)
                        bytes.push(byte)
                    }
                    // 解码OCTET STRING中的DER编码数据
                    extValue = ASN1.decode(bytes, 0)
                    console.log(`扩展 ${extOid} 解码成功`)
                } catch (e) {
                    console.warn(`扩展 ${extOid} 解码失败:`, e)
                    // 如果解码失败，尝试直接使用原始值
                    continue
                }
            } else {
                // 如果不是OCTET STRING，可能已经是解码后的结构
                console.log(`扩展 ${extOid} 不是OCTET STRING，直接使用`)
            }
        } else {
            console.warn(`扩展 ${extOid} 没有值`)
            continue
        }
        // 根据OID解析对应的扩展（使用if-else以便更好地调试）
        if (extOid === OID_KEY_USAGE) {
            extData.keyUsage = parseKeyUsage(extValue)
            console.log(`密钥用法解析结果: ${extData.keyUsage}`)
        } else if (extOid === OID_EXTENDED_KEY_USAGE) {
            extData.extendedKeyUsage = parseExtendedKeyUsage(extValue)
            console.log(`扩展密钥用法解析结果: ${extData.extendedKeyUsage}`)
        } else if (extOid === OID_CRL_DISTRIBUTION_POINTS) {
            extData.crlDistributionPoints = parseCRLDistributionPoints(extValue)
            console.log(`CRL颁发点解析结果: ${extData.crlDistributionPoints}`)
        } else if (extOid === OID_AUTHORITY_KEY_IDENTIFIER) {
            extData.authorityKeyIdentifier = parseAuthorityKeyIdentifier(extValue)
            console.log(`颁发者密钥标识符解析结果: ${extData.authorityKeyIdentifier}`)
        } else if (extOid === OID_SUBJECT_KEY_IDENTIFIER) {
            extData.subjectKeyIdentifier = parseSubjectKeyIdentifier(extValue)
            console.log(`使用者密钥标识符解析结果: ${extData.subjectKeyIdentifier}`)
        } else if (extOid === OID_AUTHORITY_INFO_ACCESS) {
            extData.authorityInfoAccess = parseAuthorityInfoAccess(extValue)
            console.log(`授权信息访问解析结果: ${extData.authorityInfoAccess}`)
        } else if (extOid === OID_BASIC_CONSTRAINTS) {
            extData.basicConstraints = parseBasicConstraints(extValue)
            console.log(`基本约束解析结果: ${extData.basicConstraints}`)
        } else if (extOid === OID_SUBJECT_ALT_NAME) {
            extData.subjectAltName = parseSubjectAltName(extValue)
            console.log(`主题备用名称解析结果: ${extData.subjectAltName}`)
        } else if (extOid === OID_CERT_TEMPLATE_NAME) {
            extData.certTemplate = parseCertTemplateName(extValue)
            console.log(`证书模板名称解析结果: ${extData.certTemplate}`)
        } else if (extOid === OID_CERT_TEMPLATE_INFO) {
            const info = parseCertTemplateInfo(extValue)
            extData.certTemplate = extData.certTemplate ? `${extData.certTemplate} (${info})` : info
            console.log(`证书模板信息解析结果: ${extData.certTemplate}`)
        } else {
            console.log(`未处理的扩展OID: ${extOid} (常量值: OID_KEY_USAGE="${OID_KEY_USAGE}", 匹配: ${extOid === OID_KEY_USAGE})`)
        }
    }
    
    return extData
}

// 解析证书主体 (TBSCertificate)
const parseTBSCertificate = (tbs, ASN1) => {
    let index = 0

    // 解析版本
    const { version, nextIndex } = parseVersion(tbs, index)
    index = nextIndex

    // 序列号
    const serialNumber = tbs[index].content()
    index++

    // 签名算法
    const { sigAlgOid, sigAlgName, nextIndex: sigIndex } = parseSignatureAlgorithm(tbs, index)
    index = sigIndex

    // 颁发者
    const issuerParts = parseDN(tbs[index])
    const issuer = formatDN(issuerParts)
    index++

    // 有效期
    const { notBefore, notAfter } = parseValidity(tbs[index])
    index++

    // 主题
    const subjectParts = parseDN(tbs[index])
    const subject = formatDN(subjectParts)
    index++

    // 公钥信息
    const publicKeyInfoObj = tbs[index]
    const publicKeyInfo = parsePublicKeyInfo(publicKeyInfoObj, ASN1)
    index++

    // 解析扩展（可选，[3] EXPLICIT Extensions）
    let extensions = null
    // 尝试多种方式查找扩展字段
    if (index < tbs.length) {
        const nextField = tbs[index]
        // 检查是否是 [3] EXPLICIT Extensions
        if (nextField.tag.tagNumber === 3 && nextField.tag.tagClass === 2) {
            extensions = nextField.sub && nextField.sub.length > 0 ? nextField.sub[0] : nextField
            index++
        } else {
            // 也可能扩展字段没有EXPLICIT标签，直接是SEQUENCE
            // 检查是否是SEQUENCE类型（可能是扩展）
            if (nextField.tag.tagNumber === 0x10 && nextField.sub && nextField.sub.length > 0) {
                // 检查第一个子元素是否是OID（扩展通常以OID开头）
                const firstChild = nextField.sub[0]
                if (firstChild && firstChild.sub && firstChild.sub.length > 0) {
                    const firstOid = firstChild.sub[0]
                    if (firstOid && firstOid.tag.tagNumber === 0x06) {
                        const oid = firstOid.content()
                        // 如果是扩展OID，则认为是扩展字段
                        if (oid.startsWith("2.5.29.") || oid === OID_AUTHORITY_INFO_ACCESS) {
                            extensions = nextField
                            index++
                        }
                    }
                }
            }
        }
    }

    const extData = extensions ? parseExtensions(extensions, ASN1) : {
        keyUsage: "",
        extendedKeyUsage: "",
        crlDistributionPoints: "",
        authorityKeyIdentifier: "",
        subjectKeyIdentifier: "",
        authorityInfoAccess: "",
        basicConstraints: "",
        subjectAltName: "",
        certTemplate: ""
    }

    return {
        version,
        serialNumber,
        sigAlgOid,
        sigAlgName,
        issuerParts,
        issuer,
        subjectParts,
        subject,
        notBefore,
        notAfter,
        publicKeyInfo,
        publicKeyInfoObj,
        ...extData
    }
}

// 填充证书信息到响应式对象
const fillCertInfo = (parsedData, signatureAlgorithm, signatureValue) => {
    const {
        version,
        serialNumber,
        sigAlgOid,
        sigAlgName,
        issuerParts,
        issuer,
        subjectParts,
        subject,
        notBefore,
        notAfter,
        publicKeyInfo,
        publicKeyInfoObj
    } = parsedData

    // 解析证书签名算法
    let certSigAlgOid = ""
    let certSigAlgName = ""
    if (signatureAlgorithm.sub && signatureAlgorithm.sub.length > 0) {
        certSigAlgOid = signatureAlgorithm.sub[0].content()
        certSigAlgName = getOidDescription(certSigAlgOid)
    }

    // 提取 Base64 编码和 Bit 字符串（公钥结构体中的 INTEGER）
    const publicKeyBase64 = extractPublicKeyBase64(publicKeyInfoObj)
    const publicKeyBits = extractPublicKeyBits(publicKeyInfoObj)
    
    // 提取裸公钥（subjectPublicKey BIT STRING 的原始数据）
    const rawPublicKeyBase64 = extractRawPublicKeyBase64(publicKeyInfoObj)
    const rawPublicKeyBits = extractRawPublicKeyBits(publicKeyInfoObj)
    
    const signatureValueBase64 = extractSignatureValueBase64(signatureValue)

    // 填充证书信息
    certInfo.version = version
    certInfo.serialNumber = serialNumber
    certInfo.signatureAlgorithm = sigAlgName + " (" + sigAlgOid + ")"
    certInfo.issuer = issuer
    certInfo.subject = subject
    certInfo.user = extractField(subjectParts, 'CN') || ''
    certInfo.uid = extractField(subjectParts, 'UID') || ''
    certInfo.notBefore = notBefore
    certInfo.notAfter = notAfter
    certInfo.publicKeyAlgorithm = publicKeyInfo.algorithmName + " (" + publicKeyInfo.algorithm + ")"
    certInfo.certType = publicKeyInfo.keyType
    certInfo.publicKeyDetails = publicKeyInfo.keyDetails
    certInfo.certSignatureAlgorithm = certSigAlgName + " (" + certSigAlgOid + ")"
    certInfo.publicKeyBase64 = publicKeyBase64
    certInfo.publicKeyBits = publicKeyBits
    certInfo.rawPublicKeyBase64 = rawPublicKeyBase64
    certInfo.rawPublicKeyBits = rawPublicKeyBits
    certInfo.signatureValueBase64 = signatureValueBase64
    certInfo.keyUsage = parsedData.keyUsage || ''
    certInfo.extendedKeyUsage = parsedData.extendedKeyUsage || ''
    certInfo.crlDistributionPoints = parsedData.crlDistributionPoints || ''
    certInfo.authorityKeyIdentifier = parsedData.authorityKeyIdentifier || ''
    certInfo.subjectKeyIdentifier = parsedData.subjectKeyIdentifier || ''
    certInfo.authorityInfoAccess = parsedData.authorityInfoAccess || ''
    certInfo.basicConstraints = parsedData.basicConstraints || ''
    certInfo.subjectAltName = parsedData.subjectAltName || ''
    certInfo.certTemplate = parsedData.certTemplate || ''

    // 密钥长度
    certInfo.keyLength = publicKeyInfo.keyLength || ''

    // 哈希算法（从 TBS 签名算法 OID 提取）
    certInfo.hashAlgorithm = getHashAlgorithm(sigAlgOid)

    // 是否自签名（颁发者 DN = 主题 DN）
    certInfo.isSelfSigned = !!issuer && issuer === subject

    // 有效期计算
    try {
        const now = new Date()
        const notAfterDate = new Date(notAfter)
        const notBeforeDate = new Date(notBefore)
        certInfo.isExpired = now > notAfterDate || now < notBeforeDate
        certInfo.validityDays = Math.round((notAfterDate - notBeforeDate) / (1000 * 60 * 60 * 24))
        certInfo.daysUntilExpiry = Math.round((notAfterDate - now) / (1000 * 60 * 60 * 24))
    } catch (e) {
        certInfo.isExpired = false
        certInfo.validityDays = ''
        certInfo.daysUntilExpiry = ''
    }
}

// 解析证书
const parseCertificate = async () => {
    try {
        if (!certInput.value || !certInput.value.trim()) {
            ElMessage.warning('请输入证书内容')
            return
        }

        // 尝试加载 ASN1.js 库（如果还没加载）
        const lib = await loadASN1Lib()
        if (!lib || !lib.ASN1 || !lib.Base64) {
            ElMessage.error('ASN1.js 库未加载，请检查是否已安装 @lapo/asn1js')
            return
        }
        
        // 使用加载的库
        const ASN1 = lib.ASN1
        const Base64 = lib.Base64

        // 重置结果
        Object.keys(certInfo).forEach(key => {
            certInfo[key] = (key === 'isExpired' || key === 'isSelfSigned') ? false : ''
        })

        try {
            // 解码 Base64
            const der = Base64.unarmor(certInput.value.trim())
            const cert = ASN1.decode(der, 0)

            if (!cert || !cert.sub || cert.sub.length < 3) {
                throw new Error("无效的证书格式")
            }

            // Certificate ::= SEQUENCE {
            //   tbsCertificate      TBSCertificate,
            //   signatureAlgorithm  AlgorithmIdentifier,
            //   signatureValue      BIT STRING
            // }
            const tbsCertificate = cert.sub[0]
            const signatureAlgorithm = cert.sub[1]
            const signatureValue = cert.sub[2]

            if (!tbsCertificate || !tbsCertificate.sub) {
                throw new Error("无法解析证书主体")
            }   
            
            // 解析证书主体
            const parsedData = parseTBSCertificate(tbsCertificate.sub, ASN1)

            // 填充证书信息
            fillCertInfo(parsedData, signatureAlgorithm, signatureValue)

            // 计算证书指纹
            try {
                const derBuffer = new Uint8Array(der).buffer
                const sha256Buffer = await crypto.subtle.digest('SHA-256', derBuffer)
                const sha1Buffer = await crypto.subtle.digest('SHA-1', derBuffer)
                const toHex = (buf) => Array.from(new Uint8Array(buf))
                    .map(b => b.toString(16).padStart(2, '0').toUpperCase())
                    .join(':')
                certInfo.fingerprintSHA256 = toHex(sha256Buffer)
                certInfo.fingerprintSHA1 = toHex(sha1Buffer)
            } catch (e) {
                certInfo.fingerprintSHA256 = ''
                certInfo.fingerprintSHA1 = ''
            }

            ElMessage.success('证书解析成功')
        } catch (error) {
            ElMessage.error('证书解析失败：' + (error.message || '未知错误'))
        }
    } catch (error) {
        ElMessage.error('解析失败：' + (error.message || '未知错误'))
    }
}

// 复制到剪贴板
const copyToClipboard = async (text, label = '内容') => {
    if (!text || !text.trim()) {
        ElMessage.warning(`${label}为空，无法复制`)
        return
    }

    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text)
            ElMessage.success(`${label}已复制到剪贴板`)
        } else {
            // 降级方案：使用传统的 document.execCommand
            const textarea = document.createElement('textarea')
            textarea.value = text
            textarea.style.position = 'fixed'
            textarea.style.opacity = '0'
            document.body.appendChild(textarea)
            textarea.select()
            document.execCommand('copy')
            document.body.removeChild(textarea)
            ElMessage.success(`${label}已复制到剪贴板`)
        }
    } catch (error) {
        ElMessage.error(`复制${label}失败: ${error.message || '未知错误'}`)
    }
}

// 清空所有内容
const clearAll = () => {
    certInput.value = ''
    uploadedFileName.value = ''
    Object.keys(certInfo).forEach(key => {
        certInfo[key] = key === 'isExpired' ? false : ''
    })
}

// 组件挂载时检查库是否加载
onMounted(() => {
  
})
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

.settings-card,
.result-card {
    margin-bottom: 20px;
}

.card-header {
    font-weight: bold;
    font-size: 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.cert-type-badge {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: bold;
}

.cert-type-badge.sm2 {
    background-color: #ff9800;
    color: white;
}

.cert-type-badge.rsa {
    background-color: #2196F3;
    color: white;
}

.el-descriptions {
    margin-top: 20px;
}

.el-input {
    width: 100%;
}

.copy-field-wrapper {
    width: 100%;
}

.copy-field-wrapper .el-input {
    font-family: monospace;
    font-size: 12px;
}

.upload-zone {
    width: 100%;
    border: 2px dashed #dcdfe6;
    border-radius: 8px;
    padding: 28px 20px;
    text-align: center;
    cursor: pointer;
    transition: border-color 0.2s, background-color 0.2s;
    background-color: #fafafa;
    box-sizing: border-box;
}

.upload-zone:hover,
.upload-zone.is-dragover {
    border-color: #409eff;
    background-color: #ecf5ff;
}

.upload-icon {
    font-size: 36px;
    color: #c0c4cc;
    margin-bottom: 8px;
}

.upload-zone:hover .upload-icon,
.upload-zone.is-dragover .upload-icon {
    color: #409eff;
}

.upload-text {
    margin: 4px 0;
    font-size: 14px;
    color: #606266;
}

.upload-hint {
    margin: 2px 0;
    font-size: 12px;
    color: #909399;
}

.cert-summary {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 12px 0 16px;
    border-bottom: 1px solid #ebeef5;
    margin-bottom: 16px;
}

.summary-tag {
    font-size: 13px;
}

.upload-filename {
    display: inline-block;
    margin-top: 8px;
    padding: 2px 10px;
    background: #e6f7ff;
    border-radius: 10px;
    font-size: 12px;
    color: #409eff;
}
</style>
