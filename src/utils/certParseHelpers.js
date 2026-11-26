/** 证书解析辅助：时间格式化、导出、CSR/CRL 属性、签名校验（原生解析） */

import { parseX509Pem, verifySelf, UnsupportedSignatureError } from './x509Native.js'
import { verifyPqcCertPem, verifyPqcCsrPem } from './pqcCert.js'

const OID_CHALLENGE_PASSWORD = '1.2.840.113549.1.9.7'
const OID_EXTENSION_REQUEST = '1.2.840.113549.1.9.14'
const OID_SAN = '2.5.29.17'
const OID_KEY_USAGE = '2.5.29.15'
const OID_EKU = '2.5.29.37'
const OID_AKI = '2.5.29.35'
const OID_CRL_NUMBER = '2.5.29.20'

const OID_ALT_SIGNATURE_VALUE = '2.5.29.74'
const OID_DELTA_CERT_REQUEST_SIG = '1.2.156.112562.2.3.2.2'

const CSR_ATTR_NAMES = {
    [OID_CHALLENGE_PASSWORD]: 'challengePassword',
    [OID_EXTENSION_REQUEST]: 'extensionRequest',
    '1.2.156.112562.2.3.2.1': '抗量子混合 Delta 证书请求 (deltaCertificateRequest)',
    '1.2.156.112562.2.3.2.2': '抗量子混合 Delta 请求签名 (deltaCertificateRequestSignature)',
    '1.2.156.112562.2.3.2.3': '抗量子双证书加密公钥 (pqcExtensionProtectionKey / ML-KEM)'
}

const EXT_OID_NAMES = {
    [OID_SAN]: '主题备用名称 (SAN)',
    [OID_KEY_USAGE]: '密钥用法 (Key Usage)',
    [OID_EKU]: '扩展密钥用法 (EKU)',
    [OID_AKI]: '颁发者密钥标识符 (AKI)',
    [OID_CRL_NUMBER]: 'CRL 序号 (CRL Number)',
    '2.5.29.72': '备用主体公钥信息 (SubjectAltPublicKeyInfo)',
    '2.5.29.73': '备用签名算法 (AltSignatureAlgorithm)',
    '2.5.29.74': '备用签名值 (AltSignatureValue)',
    '1.2.156.112562.2.3.2.3': '抗量子双证书加密公钥 (PQC Protection Key / ML-KEM)'
}

/** UTCTime / GeneralizedTime → 本地 + UTC 可读字符串 */
export function formatAsnTime(raw) {
    const empty = { raw: '', local: '', utc: '', display: '', date: null }
    if (raw == null || raw === '') return empty

    const s = String(raw).trim()
    let date = null

    const genMatch = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?(Z)?$/i)
    const utcMatch = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z)?$/i)

    if (genMatch) {
        const y = +genMatch[1]
        const mo = +genMatch[2] - 1
        const d = +genMatch[3]
        const h = +genMatch[4]
        const mi = +genMatch[5]
        const sec = +genMatch[6]
        date = genMatch[7]
            ? new Date(Date.UTC(y, mo, d, h, mi, sec))
            : new Date(y, mo, d, h, mi, sec)
    } else if (utcMatch) {
        let y = +utcMatch[1]
        y = y >= 50 ? 1900 + y : 2000 + y
        date = new Date(Date.UTC(y, +utcMatch[2] - 1, +utcMatch[3], +utcMatch[4], +utcMatch[5], +utcMatch[6]))
    } else {
        const parsed = Date.parse(s)
        if (!Number.isNaN(parsed)) date = new Date(parsed)
    }

    if (!date || Number.isNaN(date.getTime())) {
        return { raw: s, local: s, utc: s, display: s, date: null }
    }

    const local = date.toLocaleString('zh-CN', { hour12: false })
    const utc = date.toUTCString()
    return {
        raw: s,
        local,
        utc,
        display: `${local}（UTC: ${utc}）`,
        date
    }
}

export function downloadText(filename, text, mime = 'text/plain;charset=utf-8') {
    const blob = new Blob([text], { type: mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
}

export function downloadBytes(filename, uint8Array) {
    const blob = new Blob([uint8Array], { type: 'application/octet-stream' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
}

export function pemWrap(type, derBytesOrBase64) {
    let b64 = ''
    if (derBytesOrBase64 instanceof Uint8Array) {
        let binary = ''
        derBytesOrBase64.forEach(b => { binary += String.fromCharCode(b) })
        b64 = btoa(binary)
    } else {
        b64 = String(derBytesOrBase64 || '').replace(/\s/g, '')
    }
    const lines = b64.match(/.{1,64}/g) || [b64]
    const label = String(type || 'CERTIFICATE').toUpperCase()
    return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}

const line = (label, value) => `${label}: ${value ?? '—'}`

/** 导出用纯文本报告 */
export function buildParseReport(kind, data) {
    const rows = [`类型: ${kind}`, `生成时间: ${new Date().toLocaleString('zh-CN')}`, '']

    if (kind === 'cert') {
        rows.push(
            line('版本', data.version),
            line('序列号', data.serialNumber),
            line('签名算法', data.signatureAlgorithm),
            line('颁发者', data.issuer),
            line('主题', data.subject),
            line('生效时间', data.notBefore),
            line('失效时间', data.notAfter),
            line('公钥算法', data.publicKeyAlgorithm),
            line('密钥长度', data.keyLength),
            line('是否自签名', data.isSelfSigned ? '是' : '否'),
            line('密钥用法', data.keyUsage),
            line('扩展密钥用法', data.extendedKeyUsage),
            line('SAN', data.subjectAltName),
            line('SHA-256 指纹', data.fingerprintSHA256)
        )
        if (data.verifyResult?.message) rows.push(line('签名校验', data.verifyResult.message))
    } else if (kind === 'csr') {
        rows.push(
            line('版本', data.version),
            line('申请主体', data.subject),
            line('签名算法', data.sigAlg),
            line('公钥类型', data.keyType),
            line('密钥长度', data.keyLength),
            line('challengePassword', data.challengePassword ? '（已设置）' : '无'),
            line('请求 SAN', data.requestedSan),
            line('请求 Key Usage', data.requestedKeyUsage),
            line('请求 EKU', data.requestedEku)
        )
    } else if (kind === 'crl') {
        rows.push(
            line('版本', data.version),
            line('颁发者', data.issuer),
            line('本次更新', data.thisUpdate),
            line('下次更新', data.nextUpdate),
            line('AKI', data.aki),
            line('CRL 序号', data.crlNumber),
            line('吊销条目数', data.revokedCount)
        )
        if (data.revoked?.length) {
            rows.push('', '吊销列表:')
            data.revoked.forEach((r, i) => {
                rows.push(`  ${i + 1}. 序列号=${r.serial} 时间=${r.date} 原因=${r.reason}`)
            })
        }
    } else {
        rows.push(JSON.stringify(data, null, 2))
    }

    return rows.join('\n')
}

const nodeBytes = (node) => {
    if (!node?.stream) return []
    const start = node.posContent()
    const end = node.posEnd()
    const bytes = []
    for (let i = start; i < end; i++) bytes.push(node.stream.get(i))
    return bytes
}

const decodeOctetExt = (node, ASN1) => {
    if (!node || !ASN1) return node
    if (node.tag?.tagNumber === 0x04) {
        try {
            return ASN1.decode(nodeBytes(node), 0)
        } catch {
            return node
        }
    }
    return node
}

const collectAttributes = (attrsNode) => {
    const list = []
    if (!attrsNode?.sub) return list
    for (const item of attrsNode.sub) {
        if (item.tag?.tagNumber === 0x11 && item.sub) {
            item.sub.forEach(a => list.push(a))
        } else {
            list.push(item)
        }
    }
    return list
}

/** 解析 PKCS#10 attributes（challengePassword、extensionRequest 等） */
export function parseCsrAttributes(infoNode, ctx) {
    const {
        ASN1,
        normalizeOid,
        parseKeyUsage,
        parseSubjectAltName,
        parseExtendedKeyUsage,
        getOidDescription
    } = ctx

    const result = {
        challengePassword: '',
        extensionRequest: { san: '', keyUsage: '', eku: '', rawList: [] },
        attributes: []
    }

    if (!infoNode?.sub) return result

    let attrsNode = null
    for (const child of infoNode.sub) {
        if (child?.tag?.tagClass === 2 && child.tag.tagNumber === 0) {
            attrsNode = child
            break
        }
    }
    if (!attrsNode) return result

    const attrList = collectAttributes(attrsNode)

    for (const attr of attrList) {
        if (!attr?.sub?.length) continue

        let oid = ''
        try {
            oid = normalizeOid(attr.sub[0].content?.() || '')
        } catch {
            continue
        }

        const valuesSet = attr.sub[1]
        const values = valuesSet?.sub || []
        const attrName = CSR_ATTR_NAMES[oid] || getOidDescription?.(oid) || oid

        result.attributes.push({
            oid,
            name: attrName,
            count: values.length
        })

        if (oid === OID_CHALLENGE_PASSWORD) {
            try {
                const v = values[0]
                result.challengePassword = v?.content?.() != null ? String(v.content()) : ''
            } catch { /* ignore */ }
        } else if (oid === OID_EXTENSION_REQUEST) {
            for (const val of values) {
                let extSeq = decodeOctetExt(val, ASN1)
                if (extSeq.tag?.tagNumber === 0x04) extSeq = decodeOctetExt(extSeq, ASN1)
                if (extSeq.tag?.tagNumber !== 0x10 || !extSeq.sub) continue

                for (const ext of extSeq.sub) {
                    if (!ext?.sub?.length) continue
                    let extOid = ''
                    try {
                        extOid = normalizeOid(ext.sub[0].content?.() || '')
                    } catch {
                        continue
                    }

                    let valueIndex = 1
                    if (ext.sub.length > 1 && ext.sub[1].tag?.tagNumber === 0x01) valueIndex = 2
                    let extValue = ext.sub[valueIndex]
                    extValue = decodeOctetExt(extValue, ASN1)

                    const entry = {
                        oid: extOid,
                        name: EXT_OID_NAMES[extOid] || getOidDescription?.(extOid) || extOid
                    }
                    result.extensionRequest.rawList.push(entry)

                    if (extOid === OID_SAN && parseSubjectAltName) {
                        result.extensionRequest.san = parseSubjectAltName(extValue) || result.extensionRequest.san
                    } else if (extOid === OID_KEY_USAGE && parseKeyUsage) {
                        result.extensionRequest.keyUsage = parseKeyUsage(extValue) || result.extensionRequest.keyUsage
                    } else if (extOid === OID_EKU && parseExtendedKeyUsage) {
                        result.extensionRequest.eku = parseExtendedKeyUsage(extValue) || result.extensionRequest.eku
                    }
                }
            }
        }
    }

    return result
}

/** 解析 CRL TBSCertList 末尾 extensions [0] */
export function parseCrlExtensions(extensionsNode, ctx) {
    const {
        ASN1,
        normalizeOid,
        parseAuthorityKeyIdentifier,
        getOidDescription
    } = ctx

    const result = { aki: '', crlNumber: '', extensionsSummary: [] }
    if (!extensionsNode?.sub) return result

    for (const ext of extensionsNode.sub) {
        if (!ext?.sub?.length) continue

        let extOid = ''
        try {
            extOid = normalizeOid(ext.sub[0].content?.() || '')
        } catch {
            continue
        }

        let valueIndex = 1
        if (ext.sub.length > 1 && ext.sub[1].tag?.tagNumber === 0x01) valueIndex = 2

        let extValue = ext.sub[valueIndex]
        extValue = decodeOctetExt(extValue, ASN1)

        let summary = ''
        const name = EXT_OID_NAMES[extOid] || getOidDescription?.(extOid) || extOid

        if (extOid === OID_AKI && parseAuthorityKeyIdentifier) {
            result.aki = parseAuthorityKeyIdentifier(extValue) || ''
            summary = result.aki
        } else if (extOid === OID_CRL_NUMBER) {
            try {
                if (extValue.tag?.tagNumber === 0x02) {
                    result.crlNumber = String(extValue.content())
                } else if (extValue.sub?.[0]) {
                    result.crlNumber = String(extValue.sub[0].content())
                }
                summary = result.crlNumber
            } catch { /* ignore */ }
        } else {
            try {
                summary = extValue.content?.() != null ? String(extValue.content()).slice(0, 120) : '（已解析）'
            } catch {
                summary = '（已解析）'
            }
        }

        result.extensionsSummary.push({ oid: extOid, name, summary })
    }

    return result
}

/**
 * 校验证书/CSR 自身签名（原生解析，支持 SM2 / RSA / ECDSA / Ed25519 / 抗量子及混合对象）。
 * - 自签名证书：用证书自身公钥验证；混合证书额外验证 Catalyst 备用签名（2.5.29.74）
 * - 非自签名证书：需要颁发者公钥，本函数不做判定（请使用证书链校验）
 * - CSR：用请求内公钥验证；混合 CSR 额外验证 DeltaCertificateRequestSignature
 * @returns {Promise<{ok: boolean|null, selfSignedByKey: boolean|null, selfSignedByDN: boolean|null, message: string}>}
 */
export async function verifyX509Signature(pem, kind) {
    const unknown = (message, extra = {}) => ({ ok: null, selfSignedByKey: null, selfSignedByDN: null, message, ...extra })
    let parsed
    try {
        parsed = parseX509Pem(pem)
    } catch (e) {
        return unknown(`无法解析输入：${e.message}`)
    }
    if (parsed.kind !== kind) {
        return unknown(kind === 'cert' ? '输入不是 X.509 证书' : '输入不是 PKCS#10 CSR')
    }

    try {
        if (parsed.kind === 'cert') {
            if (!parsed.selfIssued) {
                return unknown(
                    `非自签名证书（颁发者：${parsed.issuer.str || '未知'}）：签名需用颁发者公钥验证，请在「证书链校验」中校验`,
                    { selfSignedByDN: false, selfSignedByKey: false }
                )
            }
            const hybrid = parsed.extensions.some((e) => e.oid === OID_ALT_SIGNATURE_VALUE)
            if (hybrid) {
                const h = await verifyPqcCertPem(pem)
                const ok = h.valid
                const pqcText = h.pqc
                    ? `；抗量子备用签名（${h.pqc.algorithm}）${h.pqc.valid ? '验证通过' : '验证失败'}`
                    : ''
                return {
                    ok,
                    selfSignedByKey: ok,
                    selfSignedByDN: true,
                    message: `自签名混合证书：外层 ${h.outer.algorithm} 签名${h.outer.valid ? '验证通过' : '验证失败'}${pqcText}`,
                }
            }
            const r = await verifySelf(parsed)
            return {
                ok: r.valid,
                selfSignedByKey: r.valid,
                selfSignedByDN: true,
                message: `自签名证书（${r.algorithm}）：${r.valid ? '签名验证通过' : '签名验证失败'}`,
            }
        }

        // CSR
        const hybrid = parsed.attributes.some((a) => a.oid === OID_DELTA_CERT_REQUEST_SIG)
        if (hybrid) {
            const h = await verifyPqcCsrPem(pem)
            const pqcText = h.pqc
                ? `；抗量子 Delta 签名（${h.pqc.algorithm}）${h.pqc.valid ? '验证通过' : '验证失败'}`
                : ''
            return {
                ok: h.valid,
                selfSignedByKey: null,
                selfSignedByDN: null,
                message: `混合 CSR：外层 ${h.outer.algorithm} 签名${h.outer.valid ? '验证通过' : '验证失败'}${pqcText}`,
            }
        }
        const r = await verifySelf(parsed)
        return {
            ok: r.valid,
            selfSignedByKey: null,
            selfSignedByDN: null,
            message: `CSR 签名（${r.algorithm}）：${r.valid ? '验证通过' : '验证失败'}`,
        }
    } catch (e) {
        if (e instanceof UnsupportedSignatureError) return unknown(e.message)
        return { ok: false, selfSignedByKey: null, selfSignedByDN: null, message: e.message || String(e) }
    }
}

/** 从输入文本提取可用于 forge 的 PEM */
export function inputToPem(text, kind) {
    const raw = String(text || '').trim()
    if (!raw) return ''
    if (/-----BEGIN/.test(raw)) return raw

    const labels = {
        cert: 'CERTIFICATE',
        csr: 'CERTIFICATE REQUEST',
        crl: 'X509 CRL'
    }
    const label = labels[kind]
    if (!label) return raw
    return pemWrap(label, raw)
}

export function pemTypeForKind(kind) {
    const map = {
        cert: 'CERTIFICATE',
        csr: 'CERTIFICATE REQUEST',
        crl: 'X509 CRL',
        pubkey: 'PUBLIC KEY',
        'pubkey-rsa': 'RSA PUBLIC KEY'
    }
    return map[kind] || 'CERTIFICATE'
}
