import { ElMessage } from 'element-plus'
import sm2SelfSignCert from '@/utils/sm2SelfSignCert.js'

/** 常见 DN OID → X509 库支持的短名（RSA/ECC 路径仅支持这些） */
const DN_OID_TO_SHORT = {
    '2.5.4.3': 'CN',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
    '2.5.4.6': 'C',
    '2.5.4.8': 'ST',
    '2.5.4.7': 'L',
    '2.5.4.9': 'Street',
    '1.2.840.113549.1.9.1': 'E'
}

const orgUnitOf = (form) => form.organizationUnit || form.organizationUint || ''

const parseDays = (form) => {
    if (form.validityMode === 'range' && form.notBefore && form.notAfter) {
        const start = new Date(form.notBefore)
        const end = new Date(form.notAfter)
        if (!Number.isNaN(start.getTime()) && !Number.isNaN(end.getTime()) && end > start) {
            return Math.max(1, Math.ceil((end - start) / (1000 * 60 * 60 * 24)))
        }
    }
    return parseInt(form.days, 10) || 365
}

const hexToBytes = (hex) => {
    const clean = String(hex || '').replace(/[\s:]/g, '')
    if (!clean || clean.length % 2) return null
    const out = []
    for (let i = 0; i < clean.length; i += 2) {
        out.push(parseInt(clean.substr(i, 2), 16))
    }
    return out
}

const toPublicKeyPem = (spkiBytes) => {
    const b64 = X509.encoding.Base64.stringify(spkiBytes)
    const lines = b64.match(/.{1,64}/g) || [b64]
    return `-----BEGIN PUBLIC KEY-----\r\n${lines.join('\r\n')}\r\n-----END PUBLIC KEY-----\r\n`
}

const certTool = {
    getAlg(form) {
        const { alg } = form
        const algorithmType = alg.substring(0, 3)
        return {
            algorithmType,
            algorithmParam: algorithmType === 'RSA' ? parseInt(alg.substring(4), 10) : alg.substring(4)
        }
    },

    isSM2(form) {
        return this.getAlg(form).algorithmType === 'SM2'
    },

    /**
     * 应用自定义 DN：映射已知 OID；无法映射的给出提示
     */
    applyCustomDN(x509Name, customDN = []) {
        const unsupported = []
        ;(customDN || []).forEach(item => {
            if (!item?.oid || !item?.value) return
            const oid = String(item.oid).trim()
            const short = DN_OID_TO_SHORT[oid] || (['CN', 'O', 'OU', 'C', 'ST', 'L', 'Street', 'E'].includes(oid) ? oid : null)
            if (short) x509Name.setKey(short, item.value)
            else unsupported.push(oid)
        })
        if (unsupported.length) {
            ElMessage.warning(`RSA/ECC 路径暂不支持自定义 OID：${unsupported.join(', ')}（请使用 SM2 页或标准 DN 字段）`)
        }
        return x509Name
    },

    getSubject(form) {
        const commonName = form.commonName
        const organization = form.organization
        const organizationUnit = orgUnitOf(form)
        const { country, state, locality, street, email } = form
        const x509Name = X509.X509Name(commonName)
        ;[
            { id: 'CN', value: commonName },
            { id: 'O', value: organization },
            { id: 'OU', value: organizationUnit },
            { id: 'C', value: country },
            { id: 'ST', value: state },
            { id: 'L', value: locality },
            { id: 'Street', value: street },
            { id: 'E', value: email }
        ].forEach(node => node.value && x509Name.setKey(node.id, node.value))

        this.applyCustomDN(x509Name, form.customDN)
        return x509Name
    },

    getSubjectAltNames(form) {
        const { subjectAltNames } = form
        if (!subjectAltNames) return null
        const lines = linesOf(subjectAltNames)
        if (lines.length === 0) return null
        return X509.SubjectAltNames(lines)
    },

    resolveSan(form, csrSans) {
        const formSans = this.getSubjectAltNames(form)
        const mode = form.sanMode || 'csr'
        if (mode === 'form') return formSans || X509.SubjectAltNames([])
        if (mode === 'merge') {
            const merged = X509.SubjectAltNames([
                ...(csrSans?.all?.() || []),
                ...(formSans?.all?.() || [])
            ])
            return merged
        }
        // 默认保留 CSR 中的 SAN
        return csrSans || formSans || X509.SubjectAltNames([])
    },

    buildCertInfo(form, subject, subjectAltNames) {
        const days = parseDays(form)
        const cer = X509.X509CertificateInfo(subject, subjectAltNames || X509.SubjectAltNames([]))
            .isCa(!!form.signAsCA)
            .days(days)

        const keyUsage = (form.keyUsage || []).reduce((value, nodeValue) => {
            const bit = X509.KeyUsage[nodeValue]
            return bit != null ? value | bit : value
        }, 0)

        if (cer.isCa() && (keyUsage & X509.KeyUsage.KeyCertSign) === 0) {
            ElMessage.warning('作为 CA 签发时，密钥用法必须勾选「证书签发 (KeyCertSign)」')
            return null
        }
        if (keyUsage > 0) cer.keyUsage(keyUsage)

        const extendedKeyUsages = (form.extendedKeyUsage || [])
            .map(nodeValue => X509.ExtendKeyUsages[nodeValue])
            .filter(Boolean)
        if (extendedKeyUsages.length > 0) cer.extendedKeyUsage(extendedKeyUsages)

        if (form.serialNumber) {
            const bytes = hexToBytes(form.serialNumber)
            if (bytes) cer.serialNumber(bytes)
            else ElMessage.warning('序列号应为十六进制，已忽略自定义序列号')
        }
        return cer
    },

    sm2Options(form, extra = {}) {
        const subjectAltNames = this.getSubjectAltNames(form)
        const days = parseDays(form)
        const customDN = (form.customDN || [])
            .filter(item => item.oid && item.value)
            .map(item => ({ oid: item.oid, value: item.value }))

        return {
            commonName: form.commonName,
            organization: form.organization,
            organizationUnit: orgUnitOf(form),
            country: form.country,
            state: form.state,
            locality: form.locality,
            street: form.street,
            email: form.email,
            customDN,
            days,
            notBefore: form.validityMode === 'range' && form.notBefore ? new Date(form.notBefore) : undefined,
            notAfter: form.validityMode === 'range' && form.notAfter ? new Date(form.notAfter) : undefined,
            serialNumberHex: form.serialNumber || '',
            keyUsage: sm2SelfSignCert.toKeyUsage(form.keyUsage),
            extendedKeyUsage: (form.extendedKeyUsage || []).map(name => sm2SelfSignCert.extendedKeyUsageOID(name)),
            isCA: !!(form.signAsCA || form.isCA),
            subjectAltName: subjectAltNames ? subjectAltNames.all() : [],
            ...extra
        }
    },

    async generateKeyPair(form) {
        if (this.isSM2(form)) {
            const response = sm2SelfSignCert.generateKeyPair()
            return { public_key: response.publicKey, private_key: response.privateKey }
        }
        const alg = this.getAlg(form)
        return await X509.keypair(alg.algorithmType, alg.algorithmParam)
    },

    async generateCsr(form) {
        if (this.isSM2(form)) {
            const response = sm2SelfSignCert.generateCSR(this.sm2Options(form))
            return {
                csr: response.csr,
                public_key: response.publicKey,
                private_key: response.privateKey
            }
        }
        const alg = this.getAlg(form)
        const subject = this.getSubject(form)
        const subjectAltNames = this.getSubjectAltNames(form)
        return await X509.csr(alg.algorithmType, alg.algorithmParam, subject, subjectAltNames)
    },

    async generateSelfSign(form) {
        if (this.isSM2(form)) {
            const response = sm2SelfSignCert.generateSelfSignedCertificate(this.sm2Options(form))
            return {
                cer: response.certificate,
                public_key: response.publicKey,
                private_key: response.privateKey,
                meta: response
            }
        }
        const alg = this.getAlg(form)
        const subject = this.getSubject(form)
        const subjectAltNames = this.getSubjectAltNames(form)
        const cer = this.buildCertInfo(form, subject, subjectAltNames)
        if (!cer) return
        return await X509.selfSignedCertificate(alg.algorithmType, alg.algorithmParam, cer)
    },

    async generateSelfSignCsr(form, certificateSigning, generatedPrivateKey) {
        if (!certificateSigning || !generatedPrivateKey) {
            ElMessage.warning('请先生成 CSR 与私钥')
            return
        }
        if (this.isSM2(form)) {
            const response = sm2SelfSignCert.generateSelfSignedCertificateFromCSR(
                certificateSigning,
                generatedPrivateKey,
                this.sm2Options(form)
            )
            return { cer: response.certificate }
        }
        const subject = this.getSubject(form)
        const subjectAltNames = this.getSubjectAltNames(form)
        const cer = this.buildCertInfo(form, subject, subjectAltNames)
        if (!cer) return
        return await X509.selfSignedCertificateWithCSR(certificateSigning, generatedPrivateKey, cer)
    },

    /** CSR 签发：支持 SAN 策略（csr / form / merge） */
    async sign(form) {
        if (!form.csr?.trim() || !form.certCA?.trim() || !form.privateKeyCA?.trim()) {
            ElMessage.warning('请填写 CSR、CA 证书与 CA 私钥')
            return
        }

        if (sm2SelfSignCert.isSM2CSR(form.csr)) {
            const sans = this.getSubjectAltNames(form)
            const response = sm2SelfSignCert.issueCertificate(
                form.csr,
                form.certCA,
                form.privateKeyCA,
                {
                    ...this.sm2Options(form),
                    // SM2：表单 SAN 非空则覆盖/补充
                    subjectAltName: (form.sanMode === 'csr')
                        ? undefined
                        : (sans ? sans.all() : [])
                }
            )
            return response
        }

        try {
            const csrInfo = await X509.parse(form.csr)
            if (!csrInfo?.subject || !csrInfo?.publicKey) {
                throw new Error('无法解析 CSR')
            }
            const sans = this.resolveSan(form, csrInfo.subjectAltNames)
            const destinationInfo = this.buildCertInfo(form, csrInfo.subject, sans)
            if (!destinationInfo) return

            // 走公钥签发路径，以便控制 SAN（原生 issue(CSR) 会强制 reset 为 CSR 内 SAN）
            const pubPem = toPublicKeyPem(csrInfo.publicKey)
            return await X509.issue(pubPem, destinationInfo, form.certCA, form.privateKeyCA)
        } catch (e) {
            ElMessage.error('CSR 签发失败：' + (e.message || e))
        }
    },

    async publicSign(form) {
        if (!form.publicKey?.trim() || !form.certCA?.trim() || !form.privateKeyCA?.trim()) {
            ElMessage.warning('请填写公钥、CA 证书与 CA 私钥')
            return
        }
        if (sm2SelfSignCert.isSM2PublicKey(form.publicKey)) {
            const response = sm2SelfSignCert.issueCertificateFromPublicKey(
                form.publicKey,
                form.certCA,
                form.privateKeyCA,
                this.sm2Options(form),
                {
                    CN: form.commonName,
                    O: form.organization,
                    OU: orgUnitOf(form),
                    C: form.country,
                    ST: form.state,
                    L: form.locality,
                    Street: form.street
                }
            )
            return response
        }
        const subject = this.getSubject(form)
        const subjectAltNames = this.getSubjectAltNames(form)
        const destinationInfo = this.buildCertInfo(form, subject, subjectAltNames)
        if (!destinationInfo) return
        return await X509.issue(form.publicKey, destinationInfo, form.certCA, form.privateKeyCA)
    }
}

export default certTool
export { DN_OID_TO_SHORT, parseDays, orgUnitOf }
