<template>
    <div class="tool-container">
        <el-alert
            class="algo-tip"
            type="info"
            :closable="false"
            show-icon
        >
            <template #title>
                {{ algoTip }}
            </template>
        </el-alert>

        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>{{ $t('fileEncryption.algorithm') }}</span>
                </div>
            </template>
            <el-radio-group v-model="form.algorithm" size="large" :disabled="isProcessing">
                <el-radio value="aes">{{ $t('fileEncryption.algoAes') }}</el-radio>
                <el-radio value="sm4">{{ $t('fileEncryption.algoSm4') }}</el-radio>
            </el-radio-group>
        </el-card>

        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>{{ $t('fileEncryption.uploadFile') }}</span>
                </div>
            </template>

            <el-upload
                class="upload-area"
                drag
                action=""
                :on-change="handleFileChange"
                :file-list="fileList"
                :show-file-list="false"
                :auto-upload="false"
                :disabled="isProcessing"
            >
                <el-icon class="upload-icon"><UploadFilled /></el-icon>
                <div class="upload-text">{{ $t('fileEncryption.dragOrClick') }}</div>
                <div class="upload-hint">{{ $t('fileEncryption.uploadHint') }}</div>
            </el-upload>

            <div v-if="fileName" class="file-selected">
                <div class="file-meta">
                    <el-icon class="file-icon"><Document /></el-icon>
                    <div class="file-info">
                        <div class="file-name" :title="fileName">{{ fileName }}</div>
                        <div class="file-size">{{ formatSize(fileSize) }}</div>
                    </div>
                </div>
                <el-button type="danger" link :disabled="isProcessing" @click="clearFile">
                    {{ $t('fileEncryption.clearFile') }}
                </el-button>
            </div>
        </el-card>

        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>{{ $t('fileEncryption.encryptionKey') }}</span>
                </div>
            </template>

            <el-form :model="form" :rules="rules" ref="formRef" label-position="top">
                <el-form-item :label="$t('fileEncryption.encryptionKey')" prop="key">
                    <el-input
                        v-model="form.key"
                        :placeholder="$t('fileEncryption.enterKey')"
                        show-password
                        clearable
                        :disabled="isProcessing"
                    >
                        <template #prefix>
                            <el-icon><Key /></el-icon>
                        </template>
                    </el-input>
                    <div class="key-hint">{{ $t('fileEncryption.keyHint') }}</div>
                </el-form-item>
            </el-form>
        </el-card>

        <div class="buttons-wrapper">
            <el-button
                type="primary"
                class="encode-btn"
                @click="submitForm('encrypt')"
                :disabled="!file || isProcessing"
                :loading="isProcessing && currentAction === 'encrypt'"
                :icon="Lock"
            >
                {{ $t('fileEncryption.encryptFile') }}
            </el-button>
            <el-button
                type="success"
                class="decode-btn"
                @click="submitForm('decrypt')"
                :disabled="!file || isProcessing"
                :loading="isProcessing && currentAction === 'decrypt'"
                :icon="Unlock"
            >
                {{ $t('fileEncryption.decryptFile') }}
            </el-button>
        </div>

        <el-card v-if="encryptedData || decryptedBlob" class="result-card">
            <template #header>
                <div class="card-header">
                    <span>{{ $t('fileEncryption.resultTitle') }}</span>
                </div>
            </template>

            <div v-if="encryptedData" class="result-item success">
                <div class="result-left">
                    <el-icon class="result-icon"><CircleCheckFilled /></el-icon>
                    <div>
                        <div class="result-title">{{ $t('fileEncryption.encryptSuccess') }}</div>
                        <div class="result-name">{{ encryptedFileName }}</div>
                    </div>
                </div>
                <a :href="downloadEncryptedLink" :download="encryptedFileName" class="download-link">
                    <el-button type="primary" :icon="Download">
                        {{ $t('fileEncryption.downloadEncryptedFile') }}
                    </el-button>
                </a>
            </div>

            <div v-if="decryptedBlob" class="result-item success">
                <div class="result-left">
                    <el-icon class="result-icon"><CircleCheckFilled /></el-icon>
                    <div>
                        <div class="result-title">{{ $t('fileEncryption.decryptSuccess') }}</div>
                        <div class="result-name">{{ decryptedFileName }}</div>
                    </div>
                </div>
                <a :href="downloadDecryptedLink" :download="decryptedFileName" class="download-link">
                    <el-button type="success" :icon="Download">
                        {{ $t('fileEncryption.downloadDecryptedFile') }}
                    </el-button>
                </a>
            </div>
        </el-card>
    </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import CryptoJS from 'crypto-js'
import { sm4 } from 'sm-crypto'
import { ElMessage } from 'element-plus'
import { Lock, Unlock, Key, UploadFilled, Document, Download, CircleCheckFilled } from '@element-plus/icons-vue'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()

const CHUNK_SIZE = 1024 * 1024
const SM4_MAGIC = 'SM4CBC1'
const SM4_HEADER_LEN = SM4_MAGIC.length + 32
const SM4_FULL_CHUNK_HEX_LEN = CHUNK_SIZE * 2

const form = ref({
    key: '',
    algorithm: 'aes'
})
const file = ref(null)
const fileName = ref('')
const fileSize = ref(0)
const fileList = ref([])
const encryptedData = ref(false)
const decryptedBlob = ref(false)
const downloadEncryptedLink = ref('')
const downloadDecryptedLink = ref('')
const encryptedFileName = ref('')
const decryptedFileName = ref('')
const isProcessing = ref(false)
const currentAction = ref('')
const formRef = ref(null)

const rules = computed(() => ({
    key: [
        { required: true, message: t('fileEncryption.keyRequired'), trigger: 'blur' }
    ]
}))

const algoTip = computed(() =>
    form.value.algorithm === 'sm4'
        ? t('fileEncryption.algoTipSm4')
        : t('fileEncryption.algoTipAes')
)

const formatSize = (bytes) => {
    if (!bytes && bytes !== 0) return ''
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

const handleFileChange = (fileChange) => {
    const files = fileChange.raw
    file.value = files
    fileName.value = files.name
    fileSize.value = files.size
    encryptedData.value = false
    decryptedBlob.value = false
}

const clearFile = () => {
    file.value = null
    fileName.value = ''
    fileSize.value = 0
    fileList.value = []
    encryptedData.value = false
    decryptedBlob.value = false
    downloadEncryptedLink.value = ''
    downloadDecryptedLink.value = ''
}

const getFileBaseName = (name) => {
    const i = name.lastIndexOf('.')
    return i > 0 ? name.substring(0, i) : name
}
const getFileExtension = (name) => {
    const i = name.lastIndexOf('.')
    return i > 0 ? name.substring(i) : ''
}

const generateIV = () => CryptoJS.lib.WordArray.random(16)
const formatKey = (keyValue) => CryptoJS.SHA256(keyValue)
const formatSm4Key = (keyValue) => CryptoJS.SHA256(keyValue).toString(CryptoJS.enc.Hex).slice(0, 32)
const generateSm4IV = () => CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex)

const finishDecrypt = (decryptedChunks) => {
    const decryptedBlobObject = new Blob(decryptedChunks, { type: file.value.type })
    const baseName = getFileBaseName(fileName.value.replace('.enc', ''))
    const extension = getFileExtension(fileName.value)
    decryptedFileName.value = `${baseName}.dec${extension}`
    downloadDecryptedLink.value = URL.createObjectURL(decryptedBlobObject)
    ElMessage.success(t('fileEncryption.decryptSuccess'))
    isProcessing.value = false
    currentAction.value = ''
    decryptedBlob.value = true
}

const submitForm = (action) => {
    formRef.value.validate((valid) => {
        if (!valid) {
            ElMessage.error(t('fileEncryption.fillRequired'))
            return
        }
        if (!file.value) {
            ElMessage.warning(t('fileEncryption.selectFileFirst'))
            return
        }
        currentAction.value = action
        if (action === 'encrypt') {
            if (form.value.algorithm === 'sm4') encryptSm4File()
            else encryptFile()
        } else {
            decryptFile()
        }
    })
}

const encryptFile = () => {
    if (!form.value.key) {
        ElMessage.error(t('fileEncryption.keyRequired'))
        return
    }

    encryptedData.value = false
    isProcessing.value = true

    const iv = generateIV()
    const formattedKey = formatKey(form.value.key)
    const reader = new FileReader()
    const totalSize = file.value.size
    let offset = 0
    const encryptedChunks = []

    const readNextChunk = () => {
        const chunk = file.value.slice(offset, offset + CHUNK_SIZE)
        reader.readAsArrayBuffer(chunk)
    }

    reader.onload = function (event) {
        const wordArray = CryptoJS.lib.WordArray.create(new Uint8Array(event.target.result))
        const encryptedChunk = CryptoJS.AES.encrypt(wordArray, formattedKey, { iv }).toString()
        encryptedChunks.push(encryptedChunk)

        offset += CHUNK_SIZE
        if (offset < totalSize) {
            readNextChunk()
        } else {
            const ivHex = iv.toString(CryptoJS.enc.Hex)
            const encryptedBlob = new Blob([ivHex, ...encryptedChunks], { type: 'application/octet-stream' })
            const baseName = getFileBaseName(fileName.value)
            const extension = getFileExtension(fileName.value)
            encryptedFileName.value = `${baseName}.enc${extension}`
            downloadEncryptedLink.value = URL.createObjectURL(encryptedBlob)
            ElMessage.success(t('fileEncryption.encryptSuccess'))
            isProcessing.value = false
            currentAction.value = ''
            encryptedData.value = true
        }
    }

    reader.onerror = function () {
        ElMessage.error(t('fileEncryption.encryptError'))
        isProcessing.value = false
        currentAction.value = ''
    }

    readNextChunk()
}

const encryptSm4File = () => {
    if (!form.value.key) {
        ElMessage.error(t('fileEncryption.keyRequired'))
        return
    }

    encryptedData.value = false
    isProcessing.value = true

    const ivHex = generateSm4IV()
    const keyHex = formatSm4Key(form.value.key)
    const reader = new FileReader()
    const totalSize = file.value.size
    let offset = 0
    const encryptedChunks = []

    const readNextChunk = () => {
        const chunk = file.value.slice(offset, offset + CHUNK_SIZE)
        reader.readAsArrayBuffer(chunk)
    }

    reader.onload = function (event) {
        const bytes = Array.from(new Uint8Array(event.target.result))
        const encryptedHex = sm4.encrypt(bytes, keyHex, {
            mode: 'cbc',
            iv: ivHex,
            padding: 'pkcs#7',
        })
        encryptedChunks.push(encryptedHex)

        offset += CHUNK_SIZE
        if (offset < totalSize) {
            readNextChunk()
        } else {
            const encryptedBlob = new Blob([SM4_MAGIC + ivHex, ...encryptedChunks], { type: 'application/octet-stream' })
            const baseName = getFileBaseName(fileName.value)
            const extension = getFileExtension(fileName.value)
            encryptedFileName.value = `${baseName}.enc${extension}`
            downloadEncryptedLink.value = URL.createObjectURL(encryptedBlob)
            ElMessage.success(t('fileEncryption.encryptSuccess'))
            isProcessing.value = false
            currentAction.value = ''
            encryptedData.value = true
        }
    }

    reader.onerror = function () {
        ElMessage.error(t('fileEncryption.encryptError'))
        isProcessing.value = false
        currentAction.value = ''
    }

    readNextChunk()
}

const decryptAesFile = () => {
    if (!form.value.key) {
        ElMessage.error(t('fileEncryption.keyRequired'))
        return
    }

    isProcessing.value = true

    const reader = new FileReader()
    const fileSizeLimit = file.value.size - 32
    let offset = 0
    const decryptedChunks = []
    let iv
    let actualEncryptedChunk

    const readNextChunk = () => {
        const chunk = file.value.slice(offset, offset + CHUNK_SIZE)
        reader.readAsText(chunk)
    }

    reader.onload = function (event) {
        const encryptedChunk = event.target.result
        if (offset === 0) {
            const ivHex = encryptedChunk.slice(0, 32)
            iv = CryptoJS.enc.Hex.parse(ivHex)
            actualEncryptedChunk = encryptedChunk.slice(32)
        }
        offset += CHUNK_SIZE
        try {
            const formattedKey = formatKey(form.value.key)
            const decryptedChunk = CryptoJS.AES.decrypt(actualEncryptedChunk, formattedKey, { iv })

            const uint8Array = new Uint8Array(decryptedChunk.sigBytes)
            for (let i = 0; i < decryptedChunk.sigBytes; i++) {
                uint8Array[i] = decryptedChunk.words[i >>> 2] >>> (24 - (i % 4) * 8) & 0xff
            }

            decryptedChunks.push(uint8Array)

            if (offset < fileSizeLimit) {
                readNextChunk()
            } else {
                finishDecrypt(decryptedChunks)
            }
        } catch (error) {
            ElMessage.error(t('fileEncryption.decryptError'))
            isProcessing.value = false
            currentAction.value = ''
        }
    }

    reader.onerror = function () {
        ElMessage.error(t('fileEncryption.decryptError'))
        isProcessing.value = false
        currentAction.value = ''
    }

    readNextChunk()
}

const decryptSm4File = () => {
    if (!form.value.key) {
        ElMessage.error(t('fileEncryption.keyRequired'))
        return
    }

    isProcessing.value = true

    const headerReader = new FileReader()
    headerReader.readAsText(file.value.slice(0, SM4_HEADER_LEN))

    headerReader.onload = function () {
        const ivHex = headerReader.result.slice(SM4_MAGIC.length)
        const keyHex = formatSm4Key(form.value.key)
        let offset = SM4_HEADER_LEN
        const decryptedChunks = []
        let hexBuffer = ''

        const decryptOneChunk = (hexChunk) => {
            const decrypted = sm4.decrypt(hexChunk, keyHex, {
                mode: 'cbc',
                iv: ivHex,
                padding: 'pkcs#7',
                output: 'array',
            })
            decryptedChunks.push(new Uint8Array(decrypted))
        }

        const readNextSlice = () => {
            if (offset >= file.value.size) {
                if (hexBuffer.length > 0) {
                    decryptOneChunk(hexBuffer)
                    hexBuffer = ''
                }
                finishDecrypt(decryptedChunks)
                return
            }

            const readSize = Math.min(CHUNK_SIZE, file.value.size - offset)
            const reader = new FileReader()
            reader.readAsText(file.value.slice(offset, offset + readSize))

            reader.onload = function (event) {
                hexBuffer += event.target.result
                offset += readSize

                while (hexBuffer.length >= SM4_FULL_CHUNK_HEX_LEN) {
                    decryptOneChunk(hexBuffer.slice(0, SM4_FULL_CHUNK_HEX_LEN))
                    hexBuffer = hexBuffer.slice(SM4_FULL_CHUNK_HEX_LEN)
                }

                readNextSlice()
            }

            reader.onerror = function () {
                ElMessage.error(t('fileEncryption.decryptError'))
                isProcessing.value = false
                currentAction.value = ''
            }
        }

        try {
            readNextSlice()
        } catch (error) {
            ElMessage.error(t('fileEncryption.decryptError'))
            isProcessing.value = false
            currentAction.value = ''
        }
    }

    headerReader.onerror = function () {
        ElMessage.error(t('fileEncryption.decryptError'))
        isProcessing.value = false
        currentAction.value = ''
    }
}

const decryptFile = () => {
    if (!form.value.key) {
        ElMessage.error(t('fileEncryption.keyRequired'))
        return
    }

    const probeReader = new FileReader()
    probeReader.readAsText(file.value.slice(0, SM4_MAGIC.length))

    probeReader.onload = function () {
        if (probeReader.result === SM4_MAGIC) {
            decryptSm4File()
        } else {
            decryptAesFile()
        }
    }

    probeReader.onerror = function () {
        ElMessage.error(t('fileEncryption.decryptError'))
    }
}
</script>

<style scoped>
.algo-tip {
    margin-bottom: 20px;
    border-radius: 10px;
}

.upload-area {
    width: 100%;
}

.upload-area :deep(.el-upload) {
    width: 100%;
}

.upload-area :deep(.el-upload-dragger) {
    width: 100%;
    padding: 36px 20px;
    border-radius: 12px;
    border: 2px dashed #dde1e6;
    background: #fafbfc;
    transition: all 0.2s;
}

.upload-area :deep(.el-upload-dragger:hover) {
    border-color: #007aff;
    background: rgba(0, 122, 255, 0.03);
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
    margin-bottom: 6px;
}

.upload-hint {
    font-size: 12px;
    color: #909399;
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

.key-hint {
    margin-top: 6px;
    font-size: 12px;
    color: #909399;
    line-height: 1.4;
}

.result-card {
    margin-top: 4px;
}

.result-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 14px 16px;
    border-radius: 10px;
    background: #f6ffed;
    border: 1px solid #b7eb8f;
    flex-wrap: wrap;
}

.result-item + .result-item {
    margin-top: 12px;
}

.result-left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
}

.result-icon {
    font-size: 22px;
    color: #52c41a;
    flex-shrink: 0;
}

.result-title {
    font-size: 14px;
    font-weight: 600;
    color: #1a1a2e;
}

.result-name {
    margin-top: 2px;
    font-size: 12px;
    color: #606266;
    word-break: break-all;
}

.download-link {
    text-decoration: none;
}

@media (max-width: 768px) {
    .result-item {
        flex-direction: column;
        align-items: flex-start;
    }
}
</style>
