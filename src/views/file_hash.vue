<template>
    <div class="container">
        <div class="title">{{ $t('fileHash.title') }}</div>

        <!-- Upload section -->
        <el-card class="settings-card">
            <template #header>
                <div class="card-header"><span>{{ $t('fileHash.selectFileHeader') }}</span></div>
            </template>
            <el-form label-position="top">
                <el-form-item :label="$t('fileHash.uploadZoneText')">
                    <div
                        class="upload-zone"
                        :class="{ 'is-dragover': isDragOver }"
                        @click="triggerFileInput"
                        @dragover.prevent="isDragOver = true"
                        @dragleave.prevent="isDragOver = false"
                        @drop.prevent="onFileDrop"
                    >
                        <el-icon class="upload-icon"><Upload /></el-icon>
                        <p class="upload-text">{{ $t('fileHash.uploadZoneText') }}</p>
                        <p class="upload-hint">{{ $t('fileHash.uploadZoneHint') }}</p>
                        <span v-if="selectedFile" class="upload-filename">{{ selectedFile.name }}</span>
                    </div>
                    <input
                        ref="fileInputRef"
                        type="file"
                        style="display: none"
                        @change="onFileChange"
                    />
                </el-form-item>

                <!-- File info -->
                <el-form-item v-if="selectedFile" :label="$t('fileHash.fileInfoLabel')">
                    <el-descriptions :column="2" border>
                        <el-descriptions-item :label="$t('fileHash.filename')">{{ selectedFile.name }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('fileHash.size')">{{ formatFileSize(selectedFile.size) }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('fileHash.type')">{{ selectedFile.type || '未知' }}</el-descriptions-item>
                        <el-descriptions-item :label="$t('fileHash.lastModified')">{{ formatDate(selectedFile.lastModified) }}</el-descriptions-item>
                    </el-descriptions>
                </el-form-item>

                <el-form-item>
                    <el-button
                        type="primary"
                        :loading="computing"
                        :disabled="!selectedFile"
                        @click="computeHashes"
                    >
                        {{ $t('fileHash.computeBtn') }}
                    </el-button>
                    <el-button :disabled="computing" @click="clearAll">{{ $t('common.button.clear') }}</el-button>
                </el-form-item>

                <!-- Progress -->
                <el-form-item v-if="computing">
                    <el-progress :percentage="progress" :status="progress === 100 ? 'success' : ''" style="width: 100%" />
                </el-form-item>
            </el-form>
        </el-card>

        <!-- Results section -->
        <el-card v-if="hashResults.md5" class="result-card">
            <template #header>
                <div class="card-header"><span>{{ $t('fileHash.resultsHeader') }}</span></div>
            </template>
            <el-descriptions :column="1" border>
                <el-descriptions-item label="MD5">
                    <div class="result-row">
                        <span class="mono-text">{{ hashResults.md5 }}</span>
                        <el-button size="small" @click="copyText(hashResults.md5, 'MD5')">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-descriptions-item>
                <el-descriptions-item label="SHA-1">
                    <div class="result-row">
                        <span class="mono-text">{{ hashResults.sha1 }}</span>
                        <el-button size="small" @click="copyText(hashResults.sha1, 'SHA-1')">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-descriptions-item>
                <el-descriptions-item>
                    <template #label>
                        <span class="label-highlight">SHA-256</span>
                        <el-tag type="success" size="small" style="margin-left: 6px;">{{ $t('fileHash.recommended') }}</el-tag>
                    </template>
                    <div class="result-row">
                        <span class="mono-text highlight-text">{{ hashResults.sha256 }}</span>
                        <el-button size="small" type="primary" @click="copyText(hashResults.sha256, 'SHA-256')">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-descriptions-item>
                <el-descriptions-item label="SHA-384">
                    <div class="result-row">
                        <span class="mono-text">{{ hashResults.sha384 }}</span>
                        <el-button size="small" @click="copyText(hashResults.sha384, 'SHA-384')">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-descriptions-item>
                <el-descriptions-item label="SHA-512">
                    <div class="result-row">
                        <span class="mono-text">{{ hashResults.sha512 }}</span>
                        <el-button size="small" @click="copyText(hashResults.sha512, 'SHA-512')">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-descriptions-item>
                <el-descriptions-item label="SM3">
                    <div class="result-row">
                        <span class="mono-text">{{ hashResults.sm3 }}</span>
                        <el-button size="small" @click="copyText(hashResults.sm3, 'SM3')">{{ $t('common.button.copy') }}</el-button>
                    </div>
                </el-descriptions-item>
            </el-descriptions>
        </el-card>

        <!-- Verification section -->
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
import { ref, reactive } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Upload } from '@element-plus/icons-vue'
import CryptoJS from 'crypto-js'
import { sm3 } from 'sm-crypto'

const { t } = useI18n()

// ─── State ───────────────────────────────────────────────────────────────────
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

// ─── File selection ───────────────────────────────────────────────────────────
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

// ─── Hash computation ─────────────────────────────────────────────────────────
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

        // SHA family via Web Crypto API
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

        // MD5 via CryptoJS
        const wordArray = CryptoJS.lib.WordArray.create(buffer)
        hashResults.md5 = CryptoJS.MD5(wordArray).toString()
        progress.value = 80

        // SM3 via sm-crypto (accepts hex string)
        const bytes = Array.from(new Uint8Array(buffer))
        const hexStr = bytes.map(b => b.toString(16).padStart(2, '0')).join('')
        hashResults.sm3 = sm3(hexStr)
        progress.value = 100

        ElMessage.success(t('fileHash.message.computeSuccess'))
    } catch (e) {
        ElMessage.error(t('fileHash.message.computeFailed', { error: e.message }))
    } finally {
        computing.value = false
    }
}

// ─── Verification ─────────────────────────────────────────────────────────────
const verifyHash = () => {
    const trimmed = expectedHash.value.trim().toLowerCase()
    if (!trimmed) {
        verifyResult.value = null
        return
    }
    const algoMap = {
        md5: hashResults.md5,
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

// ─── Clear ────────────────────────────────────────────────────────────────────
const clearAll = () => {
    selectedFile.value = null
    resetResults()
}

// ─── Helpers ──────────────────────────────────────────────────────────────────
const formatFileSize = (bytes) => {
    if (bytes === 0) return '0 B'
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(1024))
    return (bytes / Math.pow(1024, i)).toFixed(2) + ' ' + units[i]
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
.result-card,
.verify-card {
    margin-bottom: 20px;
}

.card-header {
    display: flex;
    align-items: center;
    font-weight: 600;
}

/* Upload zone — matches cert_parse.vue exactly */
.upload-zone {
    width: 100%;
    border: 2px dashed #dcdfe6;
    border-radius: 8px;
    padding: 30px 20px;
    text-align: center;
    cursor: pointer;
    transition: border-color 0.2s, background-color 0.2s;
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

.upload-filename {
    display: inline-block;
    margin-top: 8px;
    padding: 2px 10px;
    background: #e6f7ff;
    border-radius: 10px;
    font-size: 12px;
    color: #409eff;
}

.result-row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
}

.mono-text {
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 12px;
    word-break: break-all;
    flex: 1;
    color: #303133;
}

.highlight-text {
    color: #409eff;
    font-weight: 600;
}

.label-highlight {
    font-weight: 600;
}
</style>
