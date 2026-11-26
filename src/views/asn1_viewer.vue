<template>
  <div class="tool-container">
    <el-alert class="tool-tips" type="info" :closable="false" show-icon>
      <template #title>{{ $t('asn1.tips_title') }}</template>
      <ul class="tool-tips-list">
        <li>{{ $t('asn1.tips_1') }}</li>
        <li>{{ $t('asn1.tips_2') }}</li>
      </ul>
    </el-alert>

    <el-card class="settings-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('asn1.input_title') }}</span>
        </div>
      </template>
      <el-input
        v-model="input"
        type="textarea"
        :rows="6"
        class="mono-input"
        :placeholder="$t('asn1.placeholder')"
      />
      <div class="btn-row">
        <el-button type="primary" @click="onParse">{{ $t('asn1.btn_parse') }}</el-button>
        <el-button @click="onSample">{{ $t('asn1.btn_sample') }}</el-button>
        <el-button @click="onClear">{{ $t('asn1.btn_clear') }}</el-button>
      </div>
      <el-alert v-if="error" class="error-alert" type="error" :title="error" :closable="false" show-icon />
    </el-card>

    <el-row v-if="roots.length" :gutter="16">
      <el-col :xs="24" :md="12">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header">
              <span>{{ $t('asn1.tree_title') }}</span>
              <span class="header-actions">
                <span class="summary-text">{{ summaryText }}</span>
                <el-button size="small" @click="toggleExpand">{{ $t('asn1.btn_toggle') }}</el-button>
              </span>
            </div>
          </template>
          <el-tree
            :key="treeKey"
            :data="treeData"
            node-key="id"
            highlight-current
            :default-expand-all="expandAll"
            class="asn1-tree"
            @node-click="onSelect"
          />
        </el-card>
      </el-col>

      <el-col :xs="24" :md="12">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header">
              <span>{{ $t('asn1.detail_title') }}</span>
            </div>
          </template>
          <el-empty v-if="!selected" :description="$t('asn1.detail_empty')" :image-size="60" />
          <template v-else>
            <el-descriptions :column="2" border size="small" class="detail-desc">
              <el-descriptions-item :label="$t('asn1.lbl_tag')">{{ selected.label }}</el-descriptions-item>
              <el-descriptions-item :label="$t('asn1.lbl_class')">{{ selected.classLabel }}</el-descriptions-item>
              <el-descriptions-item :label="$t('asn1.lbl_offset')">{{ selected.start }}</el-descriptions-item>
              <el-descriptions-item :label="$t('asn1.lbl_constructed')">{{ selected.constructed ? 'yes' : 'no' }}</el-descriptions-item>
              <el-descriptions-item :label="$t('asn1.lbl_header')">{{ selected.headerLen }} B</el-descriptions-item>
              <el-descriptions-item :label="$t('asn1.lbl_value')">{{ selected.valueLen }} B</el-descriptions-item>
              <el-descriptions-item v-if="selected.oid" :label="$t('asn1.lbl_oid')" :span="2">
                {{ selected.oid }}<span v-if="selected.oidName"> — {{ selected.oidName }}</span>
              </el-descriptions-item>
              <el-descriptions-item v-if="selected.text" :label="$t('asn1.lbl_decoded')" :span="2">
                {{ selected.text }}
              </el-descriptions-item>
            </el-descriptions>
            <el-input :model-value="selected.hex" type="textarea" :rows="8" readonly class="mono-input" />
            <div class="btn-row">
              <el-button size="small" @click="copyText(selected.hex)">{{ $t('asn1.btn_copy') }}</el-button>
            </div>
          </template>
        </el-card>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import {
  parseDerNode,
  pemBlocks,
  base64ToBytes,
  hexToBytes,
  bytesToHex,
  derSeq,
  derOid,
  derUtf8,
  derInteger,
  derBitString,
  derOctetString,
  decodeOid,
  decodeStringNode,
  decodeTimeNode,
  oidName,
  tagLabel,
} from '@/utils/derCodec.js'

const { t } = useI18n()

const input = ref('')
const error = ref('')
const roots = ref([])
const selected = ref(null)
const expandAll = ref(true)
const treeKey = ref(0)

const CLASS_LABELS = ['universal', 'application', 'context', 'private']

const hexPreview = (bytes, max = 32) => {
  const head = bytesToHex(bytes.subarray(0, max))
  return bytes.length > max ? `${head}…` : head
}

const integerText = (bytes) => {
  if (bytes.length === 0) return '0'
  const negative = (bytes[0] & 0x80) !== 0
  if (bytes.length <= 8) {
    let n = 0n
    for (const b of bytes) n = (n << 8n) | BigInt(b)
    if (negative) n -= 1n << BigInt(bytes.length * 8)
    return `${n.toString()}${negative ? ' (negative)' : ''}`
  }
  return `${bytes.length} bytes, 0x${hexPreview(bytes, 16)}`
}

/** 节点摘要：按通用标签类型解释值 */
function describe(node) {
  if (node.tagClass !== 0) return node.constructed ? '' : hexPreview(node.value)
  switch (node.tagNumber) {
    case 1:
      return node.value[0] ? 'TRUE' : 'FALSE'
    case 2:
      return integerText(node.value)
    case 3:
      return `${node.value[0] ?? 0} unused bit(s), ${Math.max(0, node.value.length - 1)} B`
    case 4:
      return `${node.value.length} B: ${hexPreview(node.value)}`
    case 5:
      return 'NULL'
    case 6: {
      const oid = decodeOid(node.value)
      const name = oidName(oid)
      return name ? `${oid} (${name})` : oid
    }
    case 12:
    case 19:
    case 20:
    case 22:
    case 30:
      return decodeStringNode(node)
    case 23:
    case 24: {
      const d = decodeTimeNode(node)
      return d ? d.toISOString() : decodeStringNode(node)
    }
    default:
      return node.constructed ? '' : hexPreview(node.value)
  }
}

/** 二进制 → 结构化信息（供详情面板） */
function toInfo(node) {
  const oid = node.tagClass === 0 && node.tagNumber === 6 ? decodeOid(node.value) : ''
  return {
    label: tagLabel(node),
    classLabel: CLASS_LABELS[node.tagClass] ?? String(node.tagClass),
    constructed: node.constructed,
    start: node.start,
    headerLen: node.valueStart - node.start,
    valueLen: node.end - node.valueStart,
    hex: bytesToHex(node.raw),
    oid,
    oidName: oid ? oidName(oid) : '',
    text: describe(node),
  }
}

/** 树节点：递归构造 el-tree 数据 */
function toTree(node, id) {
  const desc = describe(node)
  const size = node.end - node.start
  const childCount = node.children.length
  const labelParts = [`@${node.start}`, tagLabel(node)]
  if (node.constructed) labelParts.push(`(${childCount})`)
  labelParts.push(`[${size} B]`)
  const label = desc ? `${labelParts.join(' ')} — ${desc}` : labelParts.join(' ')
  return {
    id,
    label,
    payload: node,
    children: node.children.map((c, i) => toTree(c, `${id}.${i}`)),
  }
}

const treeData = computed(() => roots.value.map((n, i) => toTree(n, `r${i}`)))

const countNodes = (nodes) => nodes.reduce((acc, n) => acc + 1 + countNodes(n.children), 0)
const summaryText = computed(() => t('asn1.summary', { roots: roots.value.length, nodes: countNodes(roots.value) }))

/** 输入识别：PEM → hex → Base64 */
function decodeInput(text) {
  const raw = String(text || '').trim()
  if (!raw) throw new Error(t('asn1.msg_empty'))
  if (raw.includes('-----BEGIN ')) {
    const blocks = pemBlocks(raw)
    if (!blocks.length) throw new Error(t('asn1.msg_pem_invalid'))
    return blocks.map((b) => ({ format: `PEM ${b.label}`, der: b.der }))
  }
  const hex = raw.replace(/0x/gi, '').replace(/[\s:]/g, '')
  if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) {
    return [{ format: 'HEX', der: hexToBytes(hex) }]
  }
  return [{ format: 'BASE64', der: base64ToBytes(raw.replace(/\s+/g, '')) }]
}

/** 解析同一段字节中连续的若干 TLV */
function parseAll(der) {
  const out = []
  let off = 0
  while (off < der.length) {
    const node = parseDerNode(der, off)
    out.push(node)
    off = node.end
  }
  return out
}

function onParse() {
  error.value = ''
  selected.value = null
  try {
    const parts = decodeInput(input.value)
    roots.value = parts.flatMap((p) => parseAll(p.der))
    if (!roots.value.length) throw new Error(t('asn1.msg_empty'))
    treeKey.value += 1
  } catch (err) {
    roots.value = []
    error.value = err?.message || String(err)
  }
}

function onSelect(data) {
  if (data?.payload) selected.value = toInfo(data.payload)
}

function onSample() {
  // 由本项目的 DER 编码器生成：SEQUENCE { OID commonName, UTF8String, INTEGER 65537, BIT STRING, OCTET STRING, SEQUENCE{} }
  const der = derSeq([
    derSeq([derOid('2.5.4.3'), derUtf8('example.com')]),
    derInteger(new Uint8Array([0x01, 0x00, 0x01])),
    derBitString(new Uint8Array([0x50, 0xab]), 4),
    derOctetString(new Uint8Array([0xde, 0xad, 0xbe, 0xef])),
    derSeq([]),
  ])
  input.value = bytesToHex(der)
  onParse()
}

function onClear() {
  input.value = ''
  error.value = ''
  roots.value = []
  selected.value = null
}

function toggleExpand() {
  expandAll.value = !expandAll.value
  treeKey.value += 1
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('asn1.msg_copied'))
  } catch {
    ElMessage.error(t('asn1.msg_copy_fail'))
  }
}
</script>

<style scoped>
.settings-card {
  margin-bottom: 16px;
}

.mono-input :deep(textarea) {
  font-family: Menlo, Consolas, monospace;
  font-size: 12px;
}

.btn-row {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
  margin-top: 12px;
}

.error-alert {
  margin-top: 12px;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.summary-text {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}

.asn1-tree {
  font-family: Menlo, Consolas, monospace;
  font-size: 12px;
  max-height: 560px;
  overflow: auto;
}

.detail-desc {
  margin-bottom: 12px;
}
</style>
