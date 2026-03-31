<!--
 * @Author: wzn
 * @Date: 2026-03-25
 * @Description: 证书模板一致性校验（证书 vs 模板JSON/XML）
-->
<template>
  <div class="container">
    <div class="title">{{ t('certTemplateCheck.title') }}</div>

    <el-row :gutter="16">
      <el-col :xs="24" :lg="12">
        <el-card class="card">
          <template #header>
            <div class="card-header">
              <span>{{ t('certTemplateCheck.templateInput') }}</span>
              <el-tag v-if="templateObj" type="success" size="small">{{ t('certTemplateCheck.parsed') }}</el-tag>
            </div>
          </template>

          <el-input
            v-model="templateJson"
            type="textarea"
            :rows="14"
            :placeholder="t('certTemplateCheck.templatePlaceholder')"
            class="mono-textarea"
          />

          <div class="actions">
            <el-button size="small" type="primary" @click="parseTemplate">{{ t('certTemplateCheck.parseTemplate') }}</el-button>
            <el-button size="small" @click="fillExample">{{ t('certTemplateCheck.fillExample') }}</el-button>
          </div>
          <div v-if="templateError" class="error">{{ templateError }}</div>
        </el-card>
      </el-col>

      <el-col :xs="24" :lg="12">
        <el-card class="card">
          <template #header>
            <div class="card-header">
              <span>{{ t('certTemplateCheck.certInput') }}</span>
              <el-tag v-if="certInfo" type="success" size="small">{{ t('certTemplateCheck.parsed') }}</el-tag>
            </div>
          </template>

          <el-input
            v-model="certText"
            type="textarea"
            :rows="14"
            :placeholder="t('certTemplateCheck.certPlaceholder')"
            class="mono-textarea"
          />

          <div class="actions">
            <el-button size="small" @click="triggerFile" :icon="Upload">{{ t('certTemplateCheck.uploadFile') }}</el-button>
            <span v-if="fileName" class="upload-filename">{{ fileName }}</span>
            <input
              ref="fileInputRef"
              type="file"
              accept=".pem,.crt,.cer,.der"
              style="display:none"
              @change="onFileChange"
            />
            <el-button size="small" type="primary" @click="parseCert" style="margin-left:auto">{{ t('certTemplateCheck.parseCert') }}</el-button>
          </div>

          <div v-if="certError" class="error">{{ certError }}</div>
        </el-card>
      </el-col>
    </el-row>

    <div class="center-actions">
      <el-button type="primary" size="large" :disabled="!templateObj || !certInfo" @click="runCheck">
        {{ t('certTemplateCheck.checkNow') }}
      </el-button>
      <el-button size="large" @click="clearAll">{{ t('common.button.clear') }}</el-button>
    </div>

    <div v-if="rows.length" class="result">
      <div class="summary-bar">
        <el-tag type="info" class="summary-tag">{{ t('certTemplateCheck.summary.total', { n: checkCount }) }}</el-tag>
        <el-tag type="success" class="summary-tag">{{ t('certTemplateCheck.summary.pass', { n: passCount }) }}</el-tag>
        <el-tag type="danger" class="summary-tag">{{ t('certTemplateCheck.summary.fail', { n: failCount }) }}</el-tag>
      </div>

      <el-table :data="rows" border :row-class-name="rowClassName">
        <el-table-column :label="t('certTemplateCheck.table.item')" prop="item" min-width="200" fixed>
          <template #default="{ row }">
            <span :class="row.kind === 'info' ? 'info-label' : ''">{{ row.item }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('certTemplateCheck.table.expected')" min-width="220">
          <template #default="{ row }">
            <span class="cell-wrap">{{ row.expected }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('certTemplateCheck.table.actual')" min-width="220">
          <template #default="{ row }">
            <span class="cell-wrap">{{ row.actual }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('certTemplateCheck.table.detail')" min-width="260">
          <template #default="{ row }">
            <span v-if="row.detail" class="cell-wrap" :class="!row.pass && row.kind !== 'info' ? 'detail-fail' : 'detail-info'">{{ row.detail }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('certTemplateCheck.table.status')" width="90" align="center">
          <template #default="{ row }">
            <el-tag v-if="row.kind !== 'info'" :type="row.pass ? 'success' : 'danger'" size="small">
              {{ row.pass ? t('certTemplateCheck.pass') : t('certTemplateCheck.fail') }}
            </el-tag>
            <el-tag v-else type="info" size="small">{{ t('certTemplateCheck.info') }}</el-tag>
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

// ─── Inputs ──────────────────────────────────────────────────────────────────
const templateJson = ref('')
const templateObj = ref(null)
const templateError = ref('')

const certText = ref('')
const certInfo = ref(null)
const certError = ref('')
const fileInputRef = ref(null)
const fileName = ref('')

const rows = ref([])

const checkCount = computed(() => rows.value.filter(r => r.kind !== 'info').length)
const passCount = computed(() => rows.value.filter(r => r.kind !== 'info' && r.pass).length)
const failCount = computed(() => rows.value.filter(r => r.kind !== 'info' && !r.pass).length)

// ─── ASN1 library (same family as cert_parse / cert_compare) ─────────────────
let ASN1Lib = null
let Base64Lib = null
const loadASN1Lib = async () => {
  if (ASN1Lib && Base64Lib) return { ASN1: ASN1Lib, Base64: Base64Lib }
  const asn1Module = await import('@lapo/asn1js/asn1.js')
  const base64Module = await import('@lapo/asn1js/base64.js')
  ASN1Lib = asn1Module.ASN1
  Base64Lib = base64Module.Base64
  return { ASN1: ASN1Lib, Base64: Base64Lib }
}

// ─── OIDs ────────────────────────────────────────────────────────────────────
const OID_SM2_ECC = '1.2.156.10197.1.301'
const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1'
const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'
const OID_SM2_WITH_SM3 = '1.2.156.10197.1.501'
const OID_RSA_WITH_SHA256 = '1.2.840.113549.1.1.11'
const OID_RSA_WITH_SHA384 = '1.2.840.113549.1.1.12'
const OID_RSA_WITH_SHA512 = '1.2.840.113549.1.1.13'
const OID_RSA_WITH_SHA1 = '1.2.840.113549.1.1.5'

const OID_KEY_USAGE = '2.5.29.15'
const OID_BASIC_CONSTRAINTS = '2.5.29.19'
const OID_SKI = '2.5.29.14'
const OID_AKI = '2.5.29.35'
const OID_CRL_DP = '2.5.29.31'
const OID_AIA = '1.3.6.1.5.5.7.1.1'

// ─── KeyUsage bit names ───────────────────────────────────────────────────────
const KEY_USAGE_BITS = [
  { bit: 0x80, name: 'digitalSignature' },
  { bit: 0x40, name: 'nonRepudiation' },
  { bit: 0x20, name: 'keyEncipherment' },
  { bit: 0x10, name: 'dataEncipherment' },
  { bit: 0x08, name: 'keyAgreement' },
  { bit: 0x04, name: 'keyCertSign' },
  { bit: 0x02, name: 'cRLSign' },
  { bit: 0x01, name: 'encipherOnly' },
]
const keyUsageTagLabel = (tag) => {
  if (tag === '' || tag === null || tag === undefined) return ''
  const n = parseInt(tag)
  if (isNaN(n)) return String(tag)
  const names = KEY_USAGE_BITS.filter(b => n & b.bit).map(b => b.name)
  return names.length ? `${n}（${names.join('、')}）` : String(n)
}

// ─── OID friendly names ───────────────────────────────────────────────────────
const OID_NAMES = {
  '2.5.29.15': 'KeyUsage',
  '2.5.29.19': 'BasicConstraints',
  '2.5.29.14': 'SubjectKeyIdentifier',
  '2.5.29.35': 'AuthorityKeyIdentifier',
  '2.5.29.31': 'CRLDistributionPoints',
  '1.3.6.1.5.5.7.1.1': 'AuthorityInfoAccess',
  '2.5.29.17': 'SubjectAltName',
  '2.5.29.32': 'CertificatePolicies',
  '2.5.29.37': 'ExtendedKeyUsage',
  '1.2.156.10197.1.501': 'SM2withSM3',
  '1.2.156.10197.1.301': 'SM2',
}
const oidFriendlyName = (oid) => OID_NAMES[oid] ? `${oid} (${OID_NAMES[oid]})` : oid

/** asn1js OID content() appends \\n + human-readable name; map/compare need dotted OID only. */
const normalizeOidContent = (raw) => {
  const s = String(raw || '').trim()
  if (!s) return ''
  return s.split(/\r?\n/)[0].trim()
}

const oidToAlgName = (oid) => {
  const id = normalizeOidContent(oid)
  const map = {
    [OID_SM2_ECC]: 'SM2',
    [OID_RSA_ENCRYPTION]: 'RSA',
    [OID_SM2_WITH_SM3]: 'SM3WithSM2',
    [OID_RSA_WITH_SHA1]: 'SHA1WithRSA',
    [OID_RSA_WITH_SHA256]: 'SHA256WithRSA',
    [OID_RSA_WITH_SHA384]: 'SHA384WithRSA',
    [OID_RSA_WITH_SHA512]: 'SHA512WithRSA',
  }
  return map[id] || id
}

// ─── Template parsing ────────────────────────────────────────────────────────
const stripJsonTrailingCommas = (s) => {
  // Minimal best-effort: remove trailing commas before } or ]
  // This is NOT a full JSON5 parser, but solves common paste issues like `},` or `, }`.
  return String(s || '').replace(/,\s*([}\]])/g, '$1')
}

const extractFirstJsonChunk = (s) => {
  const text = String(s || '').trim()
  if (!text) return ''
  const firstBrace = text.indexOf('{')
  const firstBracket = text.indexOf('[')
  let start = -1
  if (firstBrace === -1) start = firstBracket
  else if (firstBracket === -1) start = firstBrace
  else start = Math.min(firstBrace, firstBracket)
  if (start === -1) return text

  // Scan to find the matching closing bracket, ignoring content inside strings.
  const stack = []
  let inStr = false
  let quote = ''
  let escape = false
  for (let i = start; i < text.length; i++) {
    const ch = text[i]
    if (inStr) {
      if (escape) {
        escape = false
        continue
      }
      if (ch === '\\') {
        escape = true
        continue
      }
      if (ch === quote) {
        inStr = false
        quote = ''
      }
      continue
    }

    if (ch === '"' || ch === "'") {
      inStr = true
      quote = ch
      continue
    }

    if (ch === '{' || ch === '[') {
      stack.push(ch)
      continue
    }
    if (ch === '}' || ch === ']') {
      const last = stack.pop()
      const ok = (last === '{' && ch === '}') || (last === '[' && ch === ']')
      if (!ok) break
      if (stack.length === 0) {
        return text.slice(start, i + 1)
      }
    }
  }
  // Fallback: cut at the last closing brace/bracket.
  const endObj = text.lastIndexOf('}')
  const endArr = text.lastIndexOf(']')
  const end = Math.max(endObj, endArr)
  return end > start ? text.slice(start, end + 1) : text.slice(start)
}

const safeParseTemplate = (raw) => {
  const chunk = extractFirstJsonChunk(raw)
  const normalized = stripJsonTrailingCommas(chunk).trim()
  if (!normalized) throw new Error(t('certTemplateCheck.message.jsonEmpty'))
  try {
    return JSON.parse(normalized)
  } catch {
    // Common case: user copies a single object but leaves a trailing comma like `},`
    const normalized2 = normalized.replace(/\s*,\s*$/, '')
    return JSON.parse(normalized2)
  }
}

const xmlToPolicies = (xml) => {
  if (!xml) return []
  const doc = new DOMParser().parseFromString(xml, 'application/xml')
  const parseError = doc.querySelector('parsererror')
  if (parseError) throw new Error(t('certTemplateCheck.message.xmlParseFailed'))
  const nodes = Array.from(doc.querySelectorAll('policyList > policy'))
  return nodes.map(n => {
    const attrs = {}
    for (const a of Array.from(n.attributes || [])) attrs[a.name] = a.value
    return attrs
  })
}

const parseTemplate = () => {
  templateError.value = ''
  templateObj.value = null
  rows.value = []
  try {
    const obj = safeParseTemplate(templateJson.value)
    templateObj.value = obj
    ElMessage.success(t('certTemplateCheck.message.templateParsed'))
  } catch (e) {
    templateError.value = t('certTemplateCheck.message.jsonParseFailed', { error: e?.message || String(e) })
    ElMessage.error(templateError.value)
  }
}

const fillExample = () => {
  templateJson.value = `{
  "id": "62580992e1827078f0fe1e45",
  "name": "单位证书SM2双证",
  "shortName": "ENT_SM2_DOUBLE",
  "certType": 1,
  "certVersion": "3",
  "sigalg": "SM3WithSM2",
  "alg": "SM2",
  "algLength": 256,
  "templateDn": "CN=XXXX,OU=XXXX,O=XXXX,C=CN",
  "templateXml": "<?xml version=\\"1.0\\" encoding=\\"UTF-8\\"?><ctml id=\\"ENT_SM2_DOUBLE\\"><policyList><policy type=\\"basePolicy\\" name=\\"SubjectDNPolicy\\" subjectDN=\\"CN=XXXX,OU=XXXX,O=XXXX,C=CN\\"/><policy type=\\"basePolicy\\" name=\\"KeyPolicy\\" keyType=\\"SM2\\" keyLength=\\"256\\" signAlg=\\"SM3WithSM2\\"/><policy type=\\"stdExtPolicy\\" name=\\"KeyUsagePolicy\\" isCritical=\\"true\\" keyUsageTag=\\"128\\"/><policy type=\\"stdExtPolicy\\" name=\\"BasicConstraintsPolicy\\" isCritical=\\"false\\" whetherCA=\\"false\\"/><policy type=\\"stdExtPolicy\\" name=\\"CRLDistPointPolicy\\"/><policy type=\\"stdExtPolicy\\" name=\\"SubjectKeyIdentifierPolicy\\"/><policy type=\\"stdExtPolicy\\" name=\\"AuthorityKeyIdentifierPolicy\\"/><policy type=\\"stdExtPolicy\\" name=\\"AuthInfoAccessPolicy\\"/><policy type=\\"selfExtPolicy\\" name=\\"身份证号\\" OID=\\"2.16.840.1.113732.2\\" value=\\"XXXX\\"/><policy type=\\"selfExtPolicy\\" name=\\"唯一标识\\" OID=\\"1.2.156.112562.2.1.1.23\\" value=\\"XXXX\\"/></policyList></ctml>"
}`
  parseTemplate()
}

// ─── Certificate read/upload ─────────────────────────────────────────────────
const triggerFile = () => fileInputRef.value?.click()

const bytesToBase64 = (bytes) => {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

const onFileChange = async (e) => {
  const file = e.target.files?.[0]
  if (!file) return
  fileName.value = file.name
  try {
    const buf = await file.arrayBuffer()
    const bytes = new Uint8Array(buf)
    // DER: usually starts with 0x30 (SEQUENCE)
    if (bytes[0] === 0x30) {
      certText.value = bytesToBase64(bytes)
    } else {
      certText.value = new TextDecoder().decode(bytes).trim()
    }
    await parseCert()
  } finally {
    e.target.value = ''
  }
}

// ─── Certificate parsing ─────────────────────────────────────────────────────
const parseASN1Date = (s) => {
  if (!s) return null
  const clean = String(s).replace(/Z$/, '').trim()
  if (clean.length === 12) {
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
  }
  if (clean.length === 14) {
    return new Date(
      parseInt(clean.slice(0, 4)),
      parseInt(clean.slice(4, 6)) - 1,
      parseInt(clean.slice(6, 8)),
      parseInt(clean.slice(8, 10)),
      parseInt(clean.slice(10, 12)),
      parseInt(clean.slice(12, 14))
    )
  }
  const d = new Date(s)
  return isNaN(d) ? null : d
}

const parseDNToString = (dn) => {
  if (!dn?.sub) return ''
  const parts = []
  for (const rdn of dn.sub) {
    if (!rdn?.sub) continue
    for (const attr of rdn.sub) {
      if (!attr?.sub || attr.sub.length < 2) continue
      const oid = attr.sub[0].content()
      const val = attr.sub[1].content()
      let k = oid
      if (oid.includes('2.5.4.3')) k = 'CN'
      else if (oid.includes('2.5.4.11')) k = 'OU'
      else if (oid.includes('2.5.4.10')) k = 'O'
      else if (oid.includes('2.5.4.6')) k = 'C'
      else if (oid.includes('1.2.840.113549.1.9.1')) k = 'E'
      else if (oid.includes('0.9.2342.19200300.100.1.1')) k = 'UID'
      parts.push(`${k}=${val}`)
    }
  }
  return parts.join(', ')
}

const parseDNStringToMap = (dnStr) => {
  const map = new Map()
  const s = String(dnStr || '').trim()
  if (!s) return map
  const parts = s.split(',').map(x => x.trim()).filter(Boolean)
  for (const p of parts) {
    const eq = p.indexOf('=')
    if (eq <= 0) continue
    const k = p.slice(0, eq).trim()
    const v = p.slice(eq + 1).trim()
    if (!k) continue
    // keep first occurrence
    if (!map.has(k)) map.set(k, v)
  }
  return map
}

const parseVersionNumber = (tbsSubs, idx) => {
  // [0] EXPLICIT Version (INTEGER) - 0=v1,1=v2,2=v3
  if (tbsSubs[idx]?.tag?.tagClass === 2 && tbsSubs[idx]?.tag?.tagNumber === 0 && tbsSubs[idx]?.sub?.[0]) {
    const v = parseInt(tbsSubs[idx].sub[0].content())
    return { versionNumber: String(v + 1), next: idx + 1 }
  }
  return { versionNumber: '1', next: idx }
}

const parsePublicKey = (spki) => {
  const alg = spki?.sub?.[0]
  const bitStr = spki?.sub?.[1]
  const oidRaw = alg?.sub?.[0]?.content?.() || ''
  const oid = normalizeOidContent(oidRaw)
  // SM2 证书常用 ecPublicKey + parameters = SM2 曲线 OID
  if (oid === OID_EC_PUBLIC_KEY && alg?.sub?.length >= 2) {
    const param = alg.sub[1]
    let curveOid = ''
    if (param?.tag?.tagNumber === 0x06) curveOid = normalizeOidContent(param.content?.() || '')
    else if (param?.sub?.[0]?.tag?.tagNumber === 0x06) curveOid = normalizeOidContent(param.sub[0].content?.() || '')
    if (curveOid === OID_SM2_ECC) {
      return { keyType: 'SM2', keyLength: 256 }
    }
  }
  const keyType = oidToAlgName(oidRaw)
  let keyLength = ''
  if (oid === OID_SM2_ECC) keyLength = 256
  if (oid === OID_RSA_ENCRYPTION && bitStr?.stream) {
    try {
      const start = bitStr.posContent() + 1
      const end = bitStr.posEnd()
      const bytes = []
      for (let i = start; i < end; i++) bytes.push(bitStr.stream.get(i))
      if (bytes[0] === 0x30) {
        let pos = 1
        if (bytes[pos] & 0x80) pos += (bytes[pos] & 0x7f) + 1
        else pos++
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
          keyLength = bytes[pos] === 0x00 ? (modLen - 1) * 8 : modLen * 8
        }
      }
    } catch { /* ignore */ }
  }
  return { keyType, keyLength }
}

/** DER BOOLEAN true is 0xff (or 0x01); asn1js content() is often a one-char string, not "true". */
const asn1BooleanIsTrue = (boolNode) => {
  if (boolNode?.tag?.tagNumber !== 0x01) return false
  const c = boolNode.content()
  const s = String(c)
  if (s === '\xff' || s === '\x01') return true
  return s.toLowerCase() === 'true'
}

const parseExtensionsMap = (extensionsSeq) => {
  const map = new Map()
  if (!extensionsSeq?.sub) return map
  for (const ext of extensionsSeq.sub) {
    const subs = ext?.sub || []
    if (!subs.length) continue
    const oid = normalizeOidContent(subs[0]?.content?.() || '')
    let critical = false
    let valueIdx = 1
    if (subs[1]?.tag?.tagNumber === 0x01) {
      // BOOLEAN
      critical = asn1BooleanIsTrue(subs[1])
      valueIdx = 2
    }
    const valueOctet = subs[valueIdx]
    map.set(oid, { oid, critical, valueOctet })
  }
  return map
}

const getKeyUsageMask = async (libs, ext) => {
  const { ASN1 } = libs
  const valueOctet = ext?.valueOctet
  if (!valueOctet?.tag || valueOctet.tag.tagNumber !== 0x04) return ''
  try {
    const stream = valueOctet.stream
    const start = valueOctet.posContent()
    const end = valueOctet.posEnd()
    const bytes = []
    for (let i = start; i < end; i++) bytes.push(stream.get(i))
    const decoded = ASN1.decode(bytes, 0)
    if (decoded?.tag?.tagNumber !== 0x03) return ''
    const s2 = decoded.stream
    const cStart = decoded.posContent()
    const unused = s2.get(cStart)
    const b0 = s2.get(cStart + 1) || 0
    void unused
    // First octet of KeyUsage bit string: e.g. 0x80 (decimal 128) = digitalSignature only
    return String(b0)
  } catch {
    return ''
  }
}

const getBasicConstraintsIsCA = async (libs, ext) => {
  const { ASN1 } = libs
  const valueOctet = ext?.valueOctet
  if (!valueOctet?.tag || valueOctet.tag.tagNumber !== 0x04) return ''
  try {
    const stream = valueOctet.stream
    const start = valueOctet.posContent()
    const end = valueOctet.posEnd()
    const bytes = []
    for (let i = start; i < end; i++) bytes.push(stream.get(i))
    const decoded = ASN1.decode(bytes, 0)
    // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
    if (!decoded?.sub?.length) return 'false'
    const first = decoded.sub[0]
    if (first?.tag?.tagNumber === 0x01) {
      return asn1BooleanIsTrue(first) ? 'true' : 'false'
    }
    return 'false'
  } catch {
    return ''
  }
}

const normalizePemOrBase64 = (s) =>
  String(s || '')
    .trim()
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '')

const parseCert = async () => {
  certError.value = ''
  certInfo.value = null
  rows.value = []

  if (!certText.value.trim()) {
    certError.value = t('certTemplateCheck.message.certInputRequired')
    ElMessage.warning(certError.value)
    return
  }

  try {
    const libs = await loadASN1Lib()
    const b64 = normalizePemOrBase64(certText.value)
    const der = libs.Base64.unarmor(b64)
    const asn1 = libs.ASN1.decode(der, 0)
    const tbs = asn1?.sub?.[0]
    if (!tbs?.sub?.length) throw new Error(t('certTemplateCheck.message.certParseFailed'))

    let idx = 0
    const { versionNumber, next } = parseVersionNumber(tbs.sub, idx)
    idx = next

    idx++ // serialNumber

    const sigAlgOid = tbs.sub[idx]?.sub?.[0]?.content?.() || ''
    const sigalg = oidToAlgName(sigAlgOid)
    idx++

    const issuer = parseDNToString(tbs.sub[idx]); idx++
    const validity = tbs.sub[idx]; idx++
    const subject = parseDNToString(tbs.sub[idx]); idx++
    const { keyType, keyLength } = parsePublicKey(tbs.sub[idx]); idx++

    let notBefore = ''
    let notAfter = ''
    if (validity?.sub?.length >= 2) {
      notBefore = validity.sub[0].content()
      notAfter = validity.sub[1].content()
    }
    const d1 = parseASN1Date(notBefore)
    const d2 = parseASN1Date(notAfter)
    const validityDays = (d1 && d2) ? String(Math.round((d2 - d1) / 86400000)) : ''

    let extensions = null
    for (let i = idx; i < tbs.sub.length; i++) {
      const node = tbs.sub[i]
      if (node?.tag?.tagClass === 2 && node?.tag?.tagNumber === 3 && node?.sub?.[0]) {
        extensions = node.sub[0]
        break
      }
    }
    const extMap = parseExtensionsMap(extensions)
    const kuExt = extMap.get(OID_KEY_USAGE)
    const bcExt = extMap.get(OID_BASIC_CONSTRAINTS)
    const keyUsageTag = await getKeyUsageMask(libs, kuExt)
    const isCA = await getBasicConstraintsIsCA(libs, bcExt)

    certInfo.value = {
      versionNumber,
      sigalg,
      sigAlgOid,
      issuer,
      subject,
      keyType,
      keyLength: keyLength === '' ? '' : String(keyLength),
      validityDays,
      extensions: extMap,
      extCritical: {
        keyUsage: kuExt?.critical ?? '',
        basicConstraints: bcExt?.critical ?? '',
      },
      keyUsageTag,
      isCA,
    }

    ElMessage.success(t('certTemplateCheck.message.certParsed'))
  } catch (e) {
    certError.value = t('certTemplateCheck.message.certParseError', { error: e?.message || String(e) })
    ElMessage.error(certError.value)
  }
}

// ─── Matching helpers ─────────────────────────────────────────────────────────
const normalizeDN = (s) =>
  String(s || '')
    .split(',')
    .map(x => x.trim())
    .filter(Boolean)
    .join(', ')

const dnMatchesWithXXXX = (expected, actual) => {
  const e = normalizeDN(expected)
  if (!e) return true
  const a = normalizeDN(actual)

  // Order-insensitive compare: template DN may be "CN,OU,O,C" but cert may output "C,O,OU,CN"
  // Also allow cert DN to contain extra attributes; we only validate keys present in template.
  const eMap = parseDNStringToMap(e)
  const aMap = parseDNStringToMap(a)

  for (const [k, evRaw] of eMap.entries()) {
    if (!aMap.has(k)) return false
    const ev = String(evRaw || '').trim()
    const av = String(aMap.get(k) || '').trim()
    if (ev === 'XXXX') continue
    if (ev !== av) return false
  }
  return true
}

// kind: 'check' (default) | 'info' (informational, not counted in pass/fail)
const addRow = (item, expected, actual, pass, detail = '', kind = 'check') => {
  rows.value.push({ item, expected: expected ?? '', actual: actual ?? '', pass: !!pass, detail, kind })
}
const addInfoRow = (item, value, detail = '') => {
  rows.value.push({ item, expected: '', actual: value ?? '', pass: true, detail, kind: 'info' })
}

const checkPresence = (item, oid) => {
  const ok = certInfo.value?.extensions?.has(oid)
  const ext = certInfo.value?.extensions?.get(oid)
  const criticalStr = ext ? `，Critical=${ext.critical}` : ''
  const actual = ok ? `${t('certTemplateCheck.actual.present')}${criticalStr}` : t('certTemplateCheck.actual.missing')
  const detail = ok ? '' : `证书中未找到扩展项 ${oidFriendlyName(oid)}`
  addRow(item, t('certTemplateCheck.expected.present'), actual, !!ok, detail)
}

const checkDNPerField = (prefix, expectedDN, actualDN) => {
  const eMap = parseDNStringToMap(normalizeDN(expectedDN))
  const aMap = parseDNStringToMap(normalizeDN(actualDN))
  if (!eMap.size) {
    addRow(prefix, normalizeDN(expectedDN), normalizeDN(actualDN),
      dnMatchesWithXXXX(expectedDN, actualDN))
    return
  }
  for (const [k, evRaw] of eMap.entries()) {
    const ev = String(evRaw).trim()
    const av = String(aMap.get(k) ?? '').trim()
    const isWild = ev === 'XXXX'
    const hasFiled = aMap.has(k)
    const pass = isWild ? hasFiled : ev === av
    let detail = ''
    if (!pass) {
      detail = !hasFiled
        ? `证书主题中缺少 ${k} 字段`
        : `期望值 "${ev}"，实际值 "${av}"`
    }
    const expectedDisplay = isWild ? `${ev}（通配，不校验具体值）` : ev
    addRow(`${prefix} › ${k}`, expectedDisplay, av || '（缺失）', pass, detail)
  }
}

const runCheck = () => {
  rows.value = []
  if (!templateObj.value || !certInfo.value) return

  const tpl = templateObj.value
  const ci = certInfo.value
  const policies = (() => {
    try { return xmlToPolicies(tpl.templateXml || '') } catch { return [] }
  })()

  // ── 基础字段 ────────────────────────────────────────────────────────────────
  const chk = (item, exp, act) => {
    const e = String(exp ?? ''), a = String(act ?? '')
    const pass = e === a
    addRow(item, e, a, pass, pass ? '' : `期望 "${e}"，实际 "${a}"`)
  }

  chk(t('certTemplateCheck.items.certVersion'), tpl.certVersion, ci.versionNumber)
  chk(t('certTemplateCheck.items.sigalg'), tpl.sigalg, ci.sigalg)
  chk(t('certTemplateCheck.items.alg'), tpl.alg, ci.keyType)
  chk(t('certTemplateCheck.items.algLength'), tpl.algLength, ci.keyLength)

  // ── 主题DN（来自 templateDn 字段，逐字段展开）──────────────────────────────
  if (tpl.templateDn) {
    checkDNPerField(t('certTemplateCheck.items.templateDn'), String(tpl.templateDn), String(ci.subject || ''))
  }

  // ── XML policies ────────────────────────────────────────────────────────────
  const subjectPolicy = policies.find(p => p.name === 'SubjectDNPolicy')
  if (subjectPolicy?.subjectDN) {
    checkDNPerField(t('certTemplateCheck.items.subjectDNPolicy'), subjectPolicy.subjectDN, ci.subject)
  }

  const keyPolicy = policies.find(p => p.name === 'KeyPolicy')
  if (keyPolicy) {
    if (keyPolicy.keyType) chk(t('certTemplateCheck.items.keyType'), keyPolicy.keyType, ci.keyType)
    if (keyPolicy.keyLength) chk(t('certTemplateCheck.items.keyLength'), keyPolicy.keyLength, ci.keyLength)
    if (keyPolicy.signAlg) chk(t('certTemplateCheck.items.signAlg'), keyPolicy.signAlg, ci.sigalg)
  }

  const validPolicy = policies.find(p => p.name === 'ValidDatePolicy')
  if (validPolicy?.defaultValidDate) {
    chk(t('certTemplateCheck.items.validityDays'), validPolicy.defaultValidDate, ci.validityDays)
  }

  // ── KeyUsage（显示位含义）────────────────────────────────────────────────────
  const kuPolicy = policies.find(p => p.name === 'KeyUsagePolicy')
  if (kuPolicy) {
    if (kuPolicy.keyUsageTag !== undefined && kuPolicy.keyUsageTag !== '') {
      const eTag = String(kuPolicy.keyUsageTag)
      const aTag = String(ci.keyUsageTag ?? '')
      const pass = eTag === aTag
      addRow(
        t('certTemplateCheck.items.keyUsageTag'),
        keyUsageTagLabel(eTag),
        aTag !== '' ? keyUsageTagLabel(aTag) : '（未解析）',
        pass,
        pass ? '' : `期望 ${keyUsageTagLabel(eTag)}，实际 ${aTag !== '' ? keyUsageTagLabel(aTag) : '未解析'}`
      )
    }
    if (typeof kuPolicy.isCritical !== 'undefined') {
      const exp = String(kuPolicy.isCritical).toLowerCase()
      const raw = ci.extCritical.keyUsage
      const act = raw === '' ? '（未解析）' : String(!!raw).toLowerCase()
      const pass = raw !== '' && exp === act
      addRow(t('certTemplateCheck.items.keyUsageCritical'), exp, act, pass,
        pass ? '' : `KeyUsage Critical 期望 ${exp}，实际 ${act}`)
    }
  }

  // ── BasicConstraints ────────────────────────────────────────────────────────
  const bcPolicy = policies.find(p => p.name === 'BasicConstraintsPolicy')
  if (bcPolicy) {
    if (typeof bcPolicy.whetherCA !== 'undefined') {
      const exp = String(bcPolicy.whetherCA).toLowerCase()
      const act = String(ci.isCA).toLowerCase()
      const pass = exp === act
      addRow(t('certTemplateCheck.items.whetherCA'), exp, act, pass,
        pass ? '' : `是否CA：期望 ${exp}，实际 ${act}`)
    }
    if (typeof bcPolicy.isCritical !== 'undefined') {
      const exp = String(bcPolicy.isCritical).toLowerCase()
      const raw = ci.extCritical.basicConstraints
      const act = raw === '' ? '（未解析）' : String(!!raw).toLowerCase()
      const pass = raw !== '' && exp === act
      addRow(t('certTemplateCheck.items.basicConstraintsCritical'), exp, act, pass,
        pass ? '' : `BasicConstraints Critical 期望 ${exp}，实际 ${act}`)
    }
  }

  // ── 标准扩展项存在性 ─────────────────────────────────────────────────────────
  if (policies.some(p => p.name === 'CRLDistPointPolicy')) checkPresence(t('certTemplateCheck.items.crlDp'), OID_CRL_DP)
  if (policies.some(p => p.name === 'SubjectKeyIdentifierPolicy')) checkPresence(t('certTemplateCheck.items.ski'), OID_SKI)
  if (policies.some(p => p.name === 'AuthorityKeyIdentifierPolicy')) checkPresence(t('certTemplateCheck.items.aki'), OID_AKI)
  if (policies.some(p => p.name === 'AuthInfoAccessPolicy')) checkPresence(t('certTemplateCheck.items.aia'), OID_AIA)

  // ── 自定义扩展 ───────────────────────────────────────────────────────────────
  const selfExtPolicies = policies.filter(p => p.type === 'selfExtPolicy' && p.OID)
  for (const p of selfExtPolicies) {
    const optional = String(p.mustSpecify || '').toLowerCase() === 'false'
    const oid = String(p.OID)
    const present = !!ci.extensions?.has(oid)
    const label = `${t('certTemplateCheck.items.selfExt')} ${p.name || ''} (${oid})`
    if (optional) {
      if (present) addRow(label, `${t('certTemplateCheck.expected.present')}（可选）`, t('certTemplateCheck.actual.present'), true)
    } else {
      const detail = present ? '' : `证书中未找到自定义扩展 OID ${oid}（${p.name || ''}）`
      addRow(label, t('certTemplateCheck.expected.present'), present ? t('certTemplateCheck.actual.present') : t('certTemplateCheck.actual.missing'), present, detail)
    }
  }

  // ── 证书实际扩展项清单（信息行）──────────────────────────────────────────────
  if (ci.extensions?.size) {
    addInfoRow('── 证书实际扩展项清单 ──', '', '')
    for (const [oid, ext] of ci.extensions.entries()) {
      addInfoRow(
        `  ${oidFriendlyName(oid)}`,
        `Critical=${ext.critical}`,
        ''
      )
    }
  }

  ElMessage.success(t('certTemplateCheck.message.checkDone', { n: checkCount.value }))
}

const clearAll = () => {
  templateJson.value = ''
  templateObj.value = null
  templateError.value = ''
  certText.value = ''
  certInfo.value = null
  certError.value = ''
  fileName.value = ''
  rows.value = []
}

const rowClassName = ({ row }) => {
  if (row.kind === 'info') return 'info-row'
  return row.pass ? '' : 'diff-row'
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
.card {
  height: 100%;
}
.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.mono-textarea :deep(textarea) {
  font-family: 'Courier New', Courier, monospace;
  font-size: 12px;
}
.actions {
  display: flex;
  gap: 8px;
  margin-top: 10px;
  flex-wrap: wrap;
}
.center-actions {
  display: flex;
  justify-content: center;
  align-items: center;
  gap: 12px;
  margin: 16px 0 24px;
}
.upload-filename {
  font-size: 12px;
  color: #606266;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 220px;
}
.error {
  margin-top: 8px;
  font-size: 12px;
  color: #f56c6c;
  word-break: break-all;
}
.result {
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
::deep(.diff-row td) {
  background-color: #fff1f0 !important;
}
::deep(.info-row td) {
  background-color: #f5f7fa !important;
  color: #909399;
}
.cell-wrap {
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 12px;
  line-height: 1.5;
}
.detail-fail {
  color: #f56c6c;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
.detail-info {
  color: #409eff;
  font-size: 12px;
}
.info-label {
  color: #909399;
  font-style: italic;
}
</style>

