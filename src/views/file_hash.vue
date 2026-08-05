<template>
    <div class="tool-container">
        <el-alert
            class="tool-tips"
            type="info"
            :closable="false"
            show-icon
            :title="$t('fileHash.algoTip')"
        />

        <el-card class="settings-card">
            <template #header>
                <div class="card-header"><span>{{ $t('fileHash.selectFileHeader') }}</span></div>
            </template>

            <div
                class="upload-zone"
                :class="{ 'is-dragover': isDragOver }"
                @click="triggerFileInput"
                @dragover.prevent="isDragOver = true"
                @dragleave.prevent="isDragOver = false"
                @drop.prevent="onFileDrop"
            >
                <el-icon class="upload-icon"><UploadFilled /></el-icon>
                <p class="upload-text">{{ $t('fileHash.uploadZoneText') }}</p>
                <p class="upload-hint">{{ $t('fileHash.uploadZoneHint') }}</p>
            </div>
            <input
                ref="fileInputRef"
                type="file"
                style="display: none"
                @change="onFileChange"
            />

            <div v-if="selectedFile" class="file-selected">
                <div class="file-meta">
                    <el-icon class="file-icon"><Document /></el-icon>
                    <div class="file-info">
                        <div class="file-name" :title="selectedFile.name">{{ selectedFile.name }}</div>
                        <div class="file-size">{{ formatFileSize(selectedFile.size) }} · {{ selectedFile.type || '未知' }}</div>
                    </div>
                </div>
                <el-button type="danger" link :disabled="computing" @click="clearAll">
                    {{ $t('common.button.clear') }}
                </el-button>
            </div>

            <el-descriptions
                v-if="selectedFile"
                class="file-desc"
                :column="2"
                border
                size="small"
            >
                <el-descriptions-item :label="$t('fileHash.filename')">{{ selectedFile.name }}</el-descriptions-item>
                <el-descriptions-item :label="$t('fileHash.size')">{{ formatFileSize(selectedFile.size) }}</el-descriptions-item>
                <el-descriptions-item :label="$t('fileHash.type')">{{ selectedFile.type || '未知' }}</el-descriptions-item>
                <el-descriptions-item :label="$t('fileHash.lastModified')">{{ formatDate(selectedFile.lastModified) }}</el-descriptions-item>
            </el-descriptions>

            <div class="form-item-btns">
                <el-button
                    type="primary"
                    class="encode-btn"
                    :loading="computing"
                    :disabled="!selectedFile"
                    @click="computeHashes"
                >
                    {{ $t('fileHash.computeBtn') }}
                </el-button>
                <el-button :disabled="computing || !selectedFile" @click="clearAll">
                    {{ $t('common.button.clear') }}
                </el-button>
            </div>

            <el-progress
                v-if="computing"
                class="hash-progress"
                :percentage="progress"
                :status="progress === 100 ? 'success' : ''"
            />
        </el-card>

        <el-card v-if="hashResults.md5" class="result-card">
            <template #header>
                <div class="card-header"><span>{{ $t('fileHash.resultsHeader') }}</span></div>
            </template>
            <div class="hash-list">
                <div
                    v-for="item in hashItems"
                    :key="item.key"
                    class="hash-row"
                    :class="{ recommended: item.recommended }"
                >
                    <div class="hash-label">
                        <span>{{ item.label }}</span>
                        <el-tag v-if="item.recommended" type="success" size="small">{{ $t('fileHash.recommended') }}</el-tag>
                    </div>
                    <div class="hash-value">
                        <span class="mono-text" :class="{ 'highlight-text': item.recommended }">{{ hashResults[item.key] }}</span>
                        <el-button
                            size="small"
                            :type="item.recommended ? 'primary' : 'default'"
                            @click="copyText(hashResults[item.key], item.label)"
                        >
                            {{ $t('common.button.copy') }}
                        </el-button>
                    </div>
                </div>
            </div>
        </el-card>

        <el-card v-if="hashResults.md5" class="verify-card">
            <template #header>
                <div class="card-header"><span>{{ $t('fileHash.verifyHeader') }}</span></div>
            </template>
            <el-form label-position="top">
                <el-form-item :label="$t('fileHash.expectedHashLabel')">
                    <el-input
                        v-model="expectedHash"
                        type="textarea"
                        :rows="3"
                        class="mono-textarea"
                        :placeholder="$t('fileHash.expectedHashPlaceholder')"
                        @input="verifyHash"
                    />
                </el-form-item>
            </el-form>
            <el-alert
                v-if="verifyResult"
                :type="verifyResult.match ? 'success' : 'error'"
                :title="verifyResult.match ? $t('fileHash.matchSuccess', { algo: verifyResult.algo }) : $t('fileHash.noMatch')"
                show-icon
                :closable="false"
            />
        </el-card>
    </div>
</template>

<script setup>
import { ref, reactive, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { UploadFilled, Document } from '@element-plus/icons-vue'
import CryptoJS from 'crypto-js'
import { sm3 } from 'sm-crypto'

const { t } = useI18n()

const fileInputRef = ref(null)
const isDragOver = ref(false)
const selectedFile = ref(null)
const computing = ref(false)
const progress = ref(0)
const expectedHash = ref('')
const verifyResult = ref(null)

const hashResults = reactive({
    md5: '',
    sha1: '',
    sha256: '',
    sha384: '',
    sha512: '',
    sm3: '',
})

const hashItems = computed(() => [
    { key: 'md5', label: 'MD5' },
    { key: 'sha1', label: 'SHA-1' },
    { key: 'sha256', label: 'SHA-256', recommended: true },
    { key: 'sha384', label: 'SHA-384' },
    { key: 'sha512', label: 'SHA-512' },
    { key: 'sm3', label: 'SM3' },
])

const triggerFileInput = () => fileInputRef.value?.click()

const onFileChange = (e) => {
    const file = e.target.files?.[0]
    if (file) selectFile(file)
    e.target.value = ''
}

const onFileDrop = (e) => {
    isDragOver.value = false
    const file = e.dataTransfer?.files?.[0]
    if (file) selectFile(file)
}

const selectFile = (file) => {
    selectedFile.value = file
    resetResults()
}

const resetResults = () => {
    Object.keys(hashResults).forEach(k => (hashResults[k] = ''))
    expectedHash.value = ''
    verifyResult.value = null
    progress.value = 0
}

const clearAll = () => {
    selectedFile.value = null
    resetResults()
    if (fileInputRef.value) fileInputRef.value.value = ''
}

const bufToHex = (buf) =>
    Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('')

const computeHashes = async () => {
    if (!selectedFile.value) {
        ElMessage.error(t('fileHash.message.selectFirst'))
        return
    }
    computing.value = true
    progress.value = 0
    resetResults()

    try {
        const buffer = await selectedFile.value.arrayBuffer()
        progress.value = 20

        const [sha1Buf, sha256Buf, sha384Buf, sha512Buf] = await Promise.all([
            crypto.subtle.digest('SHA-1', buffer),
            crypto.subtle.digest('SHA-256', buffer),
            crypto.subtle.digest('SHA-384', buffer),
            crypto.subtle.digest('SHA-512', buffer),
        ])
        progress.value = 60

        hashResults.sha1 = bufToHex(sha1Buf)
        hashResults.sha256 = bufToHex(sha256Buf)
        hashResults.sha384 = bufToHex(sha384Buf)
        hashResults.sha512 = bufToHex(sha512Buf)

        const wordArray = CryptoJS.lib.WordArray.create(buffer)
        hashResults.md5 = CryptoJS.MD5(wordArray).toString()
        progress.value = 80

        const bytes = Array.from(new Uint8Array(buffer))
        const hexStr = bytes.map(b => b.toString(16).padStart(2, '0')).join('')
        hashResults.sm3 = sm3(hexStr)
        progress.value = 100

        ElMessage.success(t('fileHash.message.computeSuccess'))
    } catch (error) {
        ElMessage.error(t('fileHash.message.computeFailed', { error: error?.message || error }))
    } finally {
        computing.value = false
    }
}

const verifyHash = () => {
    const trimmed = expectedHash.value.trim().toLowerCase().replace(/\s+/g, '')
    if (!trimmed) {
        verifyResult.value = null
        return
    }
    const algoMap = {
        MD5: hashResults.md5,
        'SHA-1': hashResults.sha1,
        'SHA-256': hashResults.sha256,
        'SHA-384': hashResults.sha384,
        'SHA-512': hashResults.sha512,
        SM3: hashResults.sm3,
    }
    for (const [algo, val] of Object.entries(algoMap)) {
        if (val && val.toLowerCase() === trimmed) {
            verifyResult.value = { match: true, algo }
            return
        }
    }
    verifyResult.value = { match: false, algo: '' }
}

const formatFileSize = (bytes) => {
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

const formatDate = (ts) => new Date(ts).toLocaleString('zh-CN')

const copyText = async (text, label) => {
    if (!text) return
    try {
        await navigator.clipboard.writeText(text)
        ElMessage.success(`${label} 已复制到剪贴板`)
    } catch {
        ElMessage.error('复制失败，请手动复制')
    }
}
</script>

<style scoped>
.tool-tips {
    margin-bottom: 20px;
}

.file-selected {
    margin-top: 16px;
    padding: 12px 14px;
    border-radius: 10px;
    background: #f0f7ff;
    border: 1px solid #d6e8ff;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
}

.file-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
}

.file-icon {
    font-size: 22px;
    color: #007aff;
    flex-shrink: 0;
}

.file-info {
    min-width: 0;
}

.file-name {
    font-size: 14px;
    font-weight: 600;
    color: #1a1a2e;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.file-size {
    font-size: 12px;
    color: #6b7280;
    margin-top: 2px;
}

.file-desc {
    margin-top: 16px;
}

.hash-progress {
    margin-top: 16px;
}

.hash-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
}

.hash-row {
    padding: 12px 14px;
    border: 1px solid #e8ecf1;
    border-radius: 10px;
    background: #fafbfc;
}

.hash-row.recommended {
    border-color: #b7eb8f;
    background: #f6ffed;
}

.hash-label {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    font-weight: 600;
    color: #1a1a2e;
    margin-bottom: 8px;
}

.hash-value {
    display: flex;
    align-items: flex-start;
    gap: 10px;
}

.mono-text {
    font-family: 'SF Mono', 'Cascadia Code', 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    word-break: break-all;
    flex: 1;
    line-height: 1.5;
    color: #303133;
}

.highlight-text {
    color: #007aff;
    font-weight: 600;
}

.upload-icon {
    font-size: 42px;
    color: #007aff;
    margin-bottom: 8px;
}

.upload-text {
    font-size: 15px;
    color: #303133;
    font-weight: 500;
    margin: 0 0 6px;
}

.upload-hint {
    font-size: 12px;
    color: #909399;
    margin: 0;
}

@media (max-width: 768px) {
    .hash-value {
        flex-direction: column;
        align-items: stretch;
    }
}
</style>
