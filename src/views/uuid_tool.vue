<template>
    <div class="container">
        <div class="title">{{ $t('uuid.title') }}</div>

        <el-tabs v-model="activeTab" type="border-card" class="uuid-tabs">

            <!-- ========== Tab 1: 生成 ========== -->
            <el-tab-pane :label="$t('uuid.tabs.generate')" name="generate">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('uuid.configHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('uuid.idTypeLabel')">
                            <el-select v-model="genState.idType" style="width: 100%;" @change="onTypeChange">
                                <el-option label="UUID v4（随机）" value="uuidv4" />
                                <el-option label="UUID v7（时间戳 + 随机，2024 标准）" value="uuidv7" />
                                <el-option label="ULID（可排序）" value="ulid" />
                                <el-option label="NanoID（URL 友好）" value="nanoid" />
                                <el-option label="随机十六进制 Token" value="hextoken" />
                            </el-select>
                        </el-form-item>

                        <el-form-item :label="$t('uuid.countLabel')">
                            <el-input-number
                                v-model="genState.count"
                                :min="1"
                                :max="100"
                                :step="1"
                                style="width: 100%;"
                            />
                        </el-form-item>

                        <!-- UUID format options -->
                        <el-form-item v-if="genState.idType === 'uuidv4' || genState.idType === 'uuidv7'" :label="$t('uuid.formatLabel')">
                            <div class="format-options">
                                <el-radio-group v-model="genState.uuidFormat">
                                    <el-radio value="standard">标准 (8-4-4-4-12)</el-radio>
                                    <el-radio value="nodash">无连字符</el-radio>
                                    <el-radio value="upper">大写</el-radio>
                                </el-radio-group>
                            </div>
                        </el-form-item>

                        <!-- NanoID length option -->
                        <el-form-item v-if="genState.idType === 'nanoid'" :label="$t('uuid.nanoidLengthLabel')">
                            <el-input-number
                                v-model="genState.nanoidLen"
                                :min="6"
                                :max="64"
                                :step="1"
                                style="width: 100%;"
                            />
                        </el-form-item>

                        <!-- Hex token length option -->
                        <el-form-item v-if="genState.idType === 'hextoken'" :label="$t('uuid.tokenBytesLabel')">
                            <el-select v-model="genState.hexBytes" style="width: 100%;">
                                <el-option label="16 字节（128 位）" :value="16" />
                                <el-option label="32 字节（256 位）" :value="32" />
                                <el-option label="48 字节（384 位）" :value="48" />
                                <el-option label="64 字节（512 位）" :value="64" />
                            </el-select>
                        </el-form-item>

                        <el-form-item>
                            <el-button type="primary" size="large" @click="doGenerate">{{ $t('uuid.generateBtn') }}</el-button>
                            <el-button @click="clearGenerate">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="genResult.ids.length > 0" class="result-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('uuid.resultHeader') }}</span>
                            <el-tag type="info" style="margin-left: 10px;">
                                {{ $t('uuid.generatedCount', { n: genResult.ids.length }) }}
                            </el-tag>
                        </div>
                    </template>
                    <el-input
                        v-model="genResult.text"
                        type="textarea"
                        :rows="Math.min(genResult.ids.length + 2, 20)"
                        readonly
                        class="mono-textarea"
                        resize="none"
                    />
                    <div class="result-actions">
                        <el-button type="primary" @click="copyAll">{{ $t('uuid.copyAllBtn') }}</el-button>
                        <el-button @click="downloadTxt">{{ $t('uuid.downloadBtn') }}</el-button>
                    </div>
                </el-card>
            </el-tab-pane>

            <!-- ========== Tab 2: 解析 UUID ========== -->
            <el-tab-pane :label="$t('uuid.tabs.parse')" name="parse">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>{{ $t('uuid.parseHeader') }}</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('uuid.uuidLabel')">
                            <el-input
                                v-model="parseState.input"
                                :placeholder="$t('uuid.uuidPlaceholder')"
                                class="mono-input"
                                clearable
                            />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" @click="doParse">{{ $t('uuid.parseBtn') }}</el-button>
                            <el-button @click="clearParse">{{ $t('common.button.clear') }}</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card v-if="parseResult.show" class="result-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('uuid.parseResultHeader') }}</span>
                            <el-tag
                                :type="parseResult.valid ? 'success' : 'danger'"
                                style="margin-left: 10px;"
                            >
                                {{ parseResult.valid ? $t('uuid.formatValid') : $t('uuid.formatInvalid') }}
                            </el-tag>
                        </div>
                    </template>

                    <el-alert
                        v-if="!parseResult.valid"
                        type="error"
                        :title="parseResult.errorMsg"
                        :closable="false"
                        show-icon
                        style="margin-bottom: 16px;"
                    />

                    <template v-if="parseResult.valid">
                        <el-descriptions :column="2" border>
                            <el-descriptions-item :label="$t('uuid.versionLabel')">
                                <el-tag type="primary">v{{ parseResult.version }}</el-tag>
                            </el-descriptions-item>
                            <el-descriptions-item :label="$t('uuid.variantLabel')">
                                <span class="mono-text">{{ parseResult.variant }}</span>
                            </el-descriptions-item>
                            <el-descriptions-item :label="$t('uuid.isValidLabel')" :span="2">
                                <el-tag type="success">{{ $t('uuid.conformsStandard') }}</el-tag>
                            </el-descriptions-item>
                        </el-descriptions>

                        <!-- Hex field breakdown -->
                        <el-divider content-position="left">{{ $t('uuid.hexBreakdown') }}</el-divider>
                        <el-descriptions :column="1" border class="hex-desc">
                            <el-descriptions-item
                                v-for="field in parseResult.fields"
                                :key="field.name"
                                :label="field.name"
                            >
                                <div class="result-row">
                                    <span class="mono-text hex-highlight">{{ field.hex }}</span>
                                    <span v-if="field.note" class="field-note">{{ field.note }}</span>
                                </div>
                            </el-descriptions-item>
                        </el-descriptions>

                        <!-- Version-specific info -->
                        <template v-if="parseResult.version === 1 && parseResult.v1">
                            <el-divider content-position="left">{{ $t('uuid.v1TimeInfo') }}</el-divider>
                            <el-descriptions :column="2" border>
                                <el-descriptions-item :label="$t('uuid.timestampLabel')" :span="2">
                                    <span class="mono-text">{{ parseResult.v1.timestamp }}</span>
                                </el-descriptions-item>
                                <el-descriptions-item label="可读时间" :span="2">
                                    <span>{{ parseResult.v1.dateStr }}</span>
                                </el-descriptions-item>
                                <el-descriptions-item label="时钟序列">
                                    <span class="mono-text">{{ parseResult.v1.clockSeq }}</span>
                                </el-descriptions-item>
                                <el-descriptions-item label="节点 ID (MAC)">
                                    <span class="mono-text">{{ parseResult.v1.node }}</span>
                                </el-descriptions-item>
                            </el-descriptions>
                        </template>

                        <template v-if="parseResult.version === 4">
                            <el-divider content-position="left">UUID v4 说明</el-divider>
                            <el-alert
                                type="info"
                                description="UUID v4 为纯随机生成，除版本位（第13位=4）和变体位（第17位高两位=10）外，所有位均为随机数，不包含时间戳或节点信息。"
                                :closable="false"
                                show-icon
                            />
                        </template>

                        <template v-if="parseResult.version === 7 && parseResult.v7">
                            <el-divider content-position="left">{{ $t('uuid.v7TimeInfo') }}</el-divider>
                            <el-descriptions :column="2" border>
                                <el-descriptions-item :label="$t('uuid.timestampLabel')" :span="2">
                                    <span class="mono-text">{{ parseResult.v7.timestamp }}</span>
                                </el-descriptions-item>
                                <el-descriptions-item label="可读时间" :span="2">
                                    <span>{{ parseResult.v7.dateStr }}</span>
                                </el-descriptions-item>
                                <el-descriptions-item label="随机位数">
                                    <span class="mono-text">74 位（随机填充）</span>
                                </el-descriptions-item>
                                <el-descriptions-item label="时间精度">
                                    <span class="mono-text">毫秒级（前 48 位）</span>
                                </el-descriptions-item>
                            </el-descriptions>
                        </template>
                    </template>
                </el-card>
            </el-tab-pane>

        </el-tabs>
    </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { nanoid } from 'nanoid'

const { t } = useI18n()

// ─── Helpers ───────────────────────────────────────────────────────────────────

const copyText = async (text, label = '内容') => {
    if (!text) return
    try {
        await navigator.clipboard.writeText(text)
        ElMessage.success(t('uuid.message.copySuccess', { label }))
    } catch {
        ElMessage.error(t('uuid.message.copyFailed'))
    }
}

// ─── ID Generators ─────────────────────────────────────────────────────────────

const generateUUIDv4 = () => crypto.randomUUID()

const generateUUIDv7 = () => {
    const now = Date.now()
    const rand = crypto.getRandomValues(new Uint8Array(10))

    // First 48 bits: Unix timestamp in ms
    const timeMsHigh = Math.floor(now / 65536)
    const timeMsLow = now % 65536

    // rand_a (12 bits): version nibble (7) + 12 random bits
    const randAByte0 = (rand[0] & 0x0F) | 0x70   // version = 7
    const randAByte1 = rand[1]
    const randA = randAByte0.toString(16).padStart(2, '0') + randAByte1.toString(16).padStart(2, '0')

    // clock_seq_hi_and_reserved: variant bits = 10xx xxxx
    const variantByte = (rand[2] & 0x3F) | 0x80
    const b = variantByte.toString(16).padStart(2, '0')
    const rest = Array.from(rand.slice(3)).map(x => x.toString(16).padStart(2, '0')).join('')

    const timeHex = timeMsHigh.toString(16).padStart(8, '0')
    const timeLowHex = timeMsLow.toString(16).padStart(4, '0')

    return `${timeHex}-${timeLowHex}-${randA}-${b}${rest.slice(0, 2)}-${rest.slice(2, 14)}`
}

const ULID_CHARS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

const generateULID = () => {
    const now = Date.now()
    let timeStr = ''
    let t2 = now
    for (let i = 9; i >= 0; i--) {
        timeStr = ULID_CHARS[t2 % 32] + timeStr
        t2 = Math.floor(t2 / 32)
    }
    let randStr = ''
    const rand = crypto.getRandomValues(new Uint8Array(10))
    for (const b of rand) {
        randStr += ULID_CHARS[b % 32]
    }
    return timeStr + randStr
}

const generateNanoID = (len) => nanoid(len)

const generateHexToken = (bytes) =>
    Array.from(crypto.getRandomValues(new Uint8Array(bytes)))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('')

const applyUuidFormat = (uuid, format) => {
    switch (format) {
        case 'nodash': return uuid.replace(/-/g, '')
        case 'upper': return uuid.toUpperCase()
        default: return uuid
    }
}

// ─── Tab state ─────────────────────────────────────────────────────────────────

const activeTab = ref('generate')

// ─── Generate state ────────────────────────────────────────────────────────────

const genState = reactive({
    idType: 'uuidv4',
    count: 10,
    uuidFormat: 'standard',
    nanoidLen: 21,
    hexBytes: 32,
})

const genResult = reactive({
    ids: [],
    text: '',
})

const onTypeChange = () => {
    genResult.ids = []
    genResult.text = ''
}

const doGenerate = () => {
    const ids = []
    try {
        for (let i = 0; i < genState.count; i++) {
            let id
            switch (genState.idType) {
                case 'uuidv4':
                    id = applyUuidFormat(generateUUIDv4(), genState.uuidFormat)
                    break
                case 'uuidv7':
                    id = applyUuidFormat(generateUUIDv7(), genState.uuidFormat)
                    break
                case 'ulid':
                    id = generateULID()
                    break
                case 'nanoid':
                    id = generateNanoID(genState.nanoidLen)
                    break
                case 'hextoken':
                    id = generateHexToken(genState.hexBytes)
                    break
                default:
                    id = generateUUIDv4()
            }
            ids.push(id)
        }
        genResult.ids = ids
        genResult.text = ids.join('\n')
        ElMessage.success(t('uuid.message.generateSuccess', { n: ids.length }))
    } catch (e) {
        ElMessage.error(t('uuid.message.generateFailed') + e.message)
    }
}

const clearGenerate = () => {
    genResult.ids = []
    genResult.text = ''
}

const copyAll = () => copyText(genResult.text, t('uuid.copyAllBtn'))

const downloadTxt = () => {
    if (!genResult.text) return
    const blob = new Blob([genResult.text], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `ids_${genState.idType}_${Date.now()}.txt`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success(t('uuid.message.downloadSuccess'))
}

// ─── Parse state ───────────────────────────────────────────────────────────────

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const parseState = reactive({
    input: '',
})

const parseResult = reactive({
    show: false,
    valid: false,
    errorMsg: '',
    version: null,
    variant: '',
    fields: [],
    v1: null,
    v7: null,
})

const parseUUIDv1 = (parts) => {
    const timeLow = parseInt(parts[0], 16)
    const timeMid = parseInt(parts[1], 16)
    const timeHi = parseInt(parts[2], 16) & 0x0FFF  // strip version nibble

    // Reconstruct 60-bit Gregorian timestamp (100ns intervals since 1582-10-15)
    // Compute floor(T / 10000) without BigInt by splitting into safe integer arithmetic:
    //   2^32 = 429496 * 10000 + 7296
    //   2^48 = 28147497671 * 10000 + 656
    const r1 = timeLow % 10000
    const term2 = timeMid * 7296 + r1
    const r2 = term2 % 10000
    const term3 = timeHi * 656 + r2
    const gregMs = Math.floor(timeLow / 10000) +
        timeMid * 429496 + Math.floor(term2 / 10000) +
        timeHi * 28147497671 + Math.floor(term3 / 10000)

    // Convert to Unix ms: subtract Gregorian epoch offset (ms from 1582-10-15 to 1970-01-01)
    const unixMs = gregMs - 12219292800000

    return {
        timestamp: unixMs,
        dateStr: new Date(unixMs).toLocaleString('zh-CN', { hour12: false }),
        clockSeq: parts[3],
        node: parts[4],
    }
}

const parseUUIDv7 = (uuid) => {
    const hex = uuid.replace(/-/g, '')
    const timeMsHigh = parseInt(hex.slice(0, 8), 16)
    const timeMsLow = parseInt(hex.slice(8, 12), 16)
    const timestamp = timeMsHigh * 65536 + timeMsLow
    return {
        timestamp,
        dateStr: new Date(timestamp).toLocaleString('zh-CN', { hour12: false }),
    }
}

const getVariantLabel = (variantNibble) => {
    // variantNibble is the high nibble of the 9th byte (clock_seq_hi_and_res)
    const v = parseInt(variantNibble, 16)
    if ((v & 0x8) === 0) return 'NCS (0xxx) — 向后兼容'
    if ((v & 0xC) === 0x8) return 'RFC 4122 (10xx) — 标准 UUID'
    if ((v & 0xE) === 0xC) return 'Microsoft GUID (110x)'
    return '保留 (111x)'
}

const doParse = () => {
    parseResult.show = false
    parseResult.valid = false
    parseResult.errorMsg = ''
    parseResult.version = null
    parseResult.variant = ''
    parseResult.fields = []
    parseResult.v1 = null
    parseResult.v7 = null

    const raw = parseState.input.trim()
    if (!raw) {
        ElMessage.error(t('uuid.message.noInput'))
        return
    }

    // Normalize — allow without dashes
    let normalized = raw.toLowerCase()
    if (/^[0-9a-f]{32}$/i.test(normalized)) {
        // Insert dashes
        normalized = `${normalized.slice(0,8)}-${normalized.slice(8,12)}-${normalized.slice(12,16)}-${normalized.slice(16,20)}-${normalized.slice(20)}`
    }

    parseResult.show = true

    if (!UUID_REGEX.test(normalized)) {
        parseResult.valid = false
        parseResult.errorMsg = '不是有效的 UUID 格式（期望 8-4-4-4-12 十六进制，用连字符分隔）'
        return
    }

    parseResult.valid = true
    const parts = normalized.split('-')
    // parts: [time_low(8), time_mid(4), time_hi_and_version(4), clock_seq(4), node(12)]

    const versionNibble = parts[2][0]
    const version = parseInt(versionNibble, 16)
    parseResult.version = version

    const variantNibble = parts[3][0]
    parseResult.variant = getVariantLabel(variantNibble)

    // Build field breakdown
    parseResult.fields = [
        {
            name: parts[0].length === 8 && version === 1
                ? 'time_low (时间低位)'
                : version === 7
                ? 'unix_ts_ms 高32位 (时间戳高位)'
                : '随机 / 数据段 A',
            hex: parts[0],
            note: version === 7 ? `${parseInt(parts[0], 16)} (十进制)` : '',
        },
        {
            name: version === 1
                ? 'time_mid (时间中位)'
                : version === 7
                ? 'unix_ts_ms 低16位 (时间戳低位)'
                : '随机 / 数据段 B',
            hex: parts[1],
            note: version === 7 ? `${parseInt(parts[1], 16)} (十进制)` : '',
        },
        {
            name: 'time_hi_and_version (版本 + 时间高位)',
            hex: parts[2],
            note: `版本位 = ${versionNibble} (v${version})`,
        },
        {
            name: 'clock_seq_hi_and_res + clock_seq_low (时钟序列 + 变体位)',
            hex: parts[3],
            note: `变体位高4位 = ${variantNibble}`,
        },
        {
            name: version === 1 ? 'node (节点/MAC地址)' : '随机 / 数据段 E (node field)',
            hex: parts[4],
            note: '',
        },
    ]

    if (version === 1) {
        try {
            parseResult.v1 = parseUUIDv1(parts)
        } catch (e) {
            parseResult.v1 = null
        }
    } else if (version === 7) {
        try {
            parseResult.v7 = parseUUIDv7(normalized)
        } catch (e) {
            parseResult.v7 = null
        }
    }
}

const clearParse = () => {
    parseState.input = ''
    parseResult.show = false
    parseResult.valid = false
    parseResult.version = null
    parseResult.variant = ''
    parseResult.fields = []
    parseResult.v1 = null
    parseResult.v7 = null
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

.uuid-tabs {
    border-radius: 8px;
}

.settings-card {
    margin-bottom: 20px;
}

.result-card {
    margin-top: 20px;
}

.card-header {
    display: flex;
    align-items: center;
    font-weight: 600;
}

.format-options {
    padding: 4px 0;
}

.result-actions {
    display: flex;
    gap: 10px;
    margin-top: 12px;
}

.result-row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    flex-wrap: wrap;
}

.mono-text {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    word-break: break-all;
    flex: 1;
    color: #303133;
}

.mono-textarea :deep(.el-textarea__inner),
.mono-input :deep(.el-input__inner) {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 13px;
}

.hex-desc :deep(.el-descriptions__label) {
    white-space: normal;
    min-width: 200px;
}

.hex-highlight {
    background: #f5f7fa;
    padding: 2px 6px;
    border-radius: 4px;
    border: 1px solid #ebeef5;
    letter-spacing: 0.5px;
}

.field-note {
    font-size: 12px;
    color: #909399;
    white-space: nowrap;
}

:deep(.el-descriptions__label) {
    font-weight: 600;
}

:deep(.el-tabs__content) {
    padding: 20px;
}

@media (max-width: 768px) {
    .container {
        padding: 12px;
    }

    .title {
        font-size: 20px;
    }

    .hex-desc :deep(.el-descriptions__label) {
        min-width: unset;
    }

    .field-note {
        white-space: normal;
    }
}
</style>
