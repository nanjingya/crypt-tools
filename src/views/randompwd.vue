<template>
    <div class="container">
        <div class="title">{{ $t('random_password.title') }}</div>
        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>{{ $t('random_password.passwordLengthSettings') }}</span>
                </div>
            </template>
            <div class="settings">
                <el-slider v-model="passwordLength"  :mix="4" :max="128" show-input />
            </div>
        </el-card>

        <div class="buttons-wrapper">
            <el-button class="encode-btn" size="large" @click="generatePassword">{{ $t('random_password.generate') }}</el-button>
        </div>
        <div class="content">
            <el-card class="output-card">
                <el-radio-group v-model="selectedMethod" @change="handleChange">
                    <el-radio value="hex">Hex</el-radio>
                    <el-radio value="base64">Base64</el-radio>
                    <el-radio value="utf8">UTF-8</el-radio>
                </el-radio-group>
                <template #header>
                    <div class="card-header">
                        <span>{{ $t('random_password.generatedPassword') }}</span>
                    </div>
                </template>
                <CopyTextarea v-model="generatedPassword" :rows="4" readonly
                    :placeholder="$t('random_password.generatedPasswordPlaceholder')" />
            </el-card>
        </div>

        <!-- 密码强度分析 -->
        <el-card class="settings-card" style="margin-top: 20px;">
            <template #header>
                <div class="card-header">
                    <span>密码强度分析</span>
                </div>
            </template>
            <el-form label-position="top">
                <el-form-item label="输入密码进行分析">
                    <el-input
                        v-model="analyzeInput"
                        placeholder="输入任意密码分析其强度"
                        show-password
                        clearable
                        @input="analyzePassword"
                    />
                </el-form-item>
            </el-form>
            <div v-if="analyzeInput" class="strength-result">
                <div class="strength-bar-wrapper">
                    <el-progress
                        :percentage="strengthScore"
                        :color="strengthColor"
                        :stroke-width="12"
                        :show-text="false"
                    />
                    <el-tag :type="strengthTagType" style="margin-left: 12px; font-size: 14px;">
                        {{ strengthLabel }}
                    </el-tag>
                </div>
                <el-descriptions :column="2" border style="margin-top: 16px;">
                    <el-descriptions-item label="信息熵">
                        {{ entropyBits }} bits
                    </el-descriptions-item>
                    <el-descriptions-item label="字符空间">
                        {{ charsetSize }} 种字符
                    </el-descriptions-item>
                    <el-descriptions-item label="密码长度">
                        {{ analyzeInput.length }} 字符
                    </el-descriptions-item>
                    <el-descriptions-item label="预计破解时间">
                        <el-tag :type="crackTimeTagType" size="small">{{ crackTimeDisplay }}</el-tag>
                    </el-descriptions-item>
                    <el-descriptions-item label="字符组成" :span="2">
                        <el-space wrap>
                            <el-tag v-if="hasLower" type="success" size="small">小写字母</el-tag>
                            <el-tag v-if="hasUpper" type="success" size="small">大写字母</el-tag>
                            <el-tag v-if="hasDigit" type="success" size="small">数字</el-tag>
                            <el-tag v-if="hasSymbol" type="success" size="small">符号</el-tag>
                            <el-tag v-if="hasChinese" type="warning" size="small">中文字符</el-tag>
                            <el-tag v-if="!hasLower && !hasUpper && !hasDigit && !hasSymbol && !hasChinese" type="info" size="small">未检测到字符类型</el-tag>
                        </el-space>
                    </el-descriptions-item>
                </el-descriptions>
                <el-alert v-if="strengthScore < 40" type="warning" :closable="false" style="margin-top: 12px;"
                    title="密码强度不足，建议使用更长的密码并混合大小写字母、数字和特殊符号。" show-icon />
            </div>
        </el-card>
    </div>
</template>


<script setup>
import { ref } from 'vue';
import { trackEvent } from '@/utils/use-analytics';
import CopyTextarea from '@/views/component/copy_textarea.vue';
const generatedRandom = ref(new Uint8Array());
const generatedPassword = ref('');
const passwordLength = ref(16);
const selectedMethod = ref('hex');

function generatePassword() {

    if (passwordLength.value < 4 || passwordLength.value > 128) {
        return
    }
    selectedMethod.value = 'hex';
    let uint8Arr = new Uint8Array(passwordLength.value);
    let random = crypto.getRandomValues(uint8Arr);
    generatedRandom.value = random;
    generatedPassword.value = bytesToHex(random);
}

const handleChange = () => {
    //console.log(generatedRandom.value);
    switch (selectedMethod.value) {
        case 'hex':
            generatedPassword.value = bytesToHex(generatedRandom.value);
            break;
        case 'base64':
            generatedPassword.value = bytesToBase64(generatedRandom.value);
            break;
        case 'utf8':
            const decoder = new TextDecoder('utf-8');
            generatedPassword.value = decoder.decode(generatedRandom.value);
            break;
        default:
            generatedPassword.value = 'Please select the decoding method';
    }
    trackEvent('Buttons', 'ToggleClick', selectedMethod.value + ' decode');
};

/**
 * Decode the bytes to hex string
 */
function bytesToHex(bytes) {
    let hex = [];
    for (let i = 0; i < bytes.length; i++) {
    hex.push((bytes[i] >>> 0).toString(16).padStart(2, '0'));
    }
    return hex.join('');
}

/**
 * Decode byte array to base64 string
 */
function bytesToBase64(bytes) {
    const binary = bytes.reduce((acc, byte) => acc + String.fromCharCode(byte), '');
    return btoa(binary);
}

// ---- 密码强度分析 ----
const analyzeInput = ref('')
const entropyBits = ref(0)
const charsetSize = ref(0)
const strengthScore = ref(0)
const strengthLabel = ref('')
const strengthColor = ref('#909399')
const strengthTagType = ref('info')
const crackTimeDisplay = ref('')
const crackTimeTagType = ref('info')
const hasLower = ref(false)
const hasUpper = ref(false)
const hasDigit = ref(false)
const hasSymbol = ref(false)
const hasChinese = ref(false)

const analyzePassword = () => {
    const pwd = analyzeInput.value
    if (!pwd) return

    hasLower.value = /[a-z]/.test(pwd)
    hasUpper.value = /[A-Z]/.test(pwd)
    hasDigit.value = /[0-9]/.test(pwd)
    hasSymbol.value = /[^a-zA-Z0-9\u4e00-\u9fa5]/.test(pwd)
    hasChinese.value = /[\u4e00-\u9fa5]/.test(pwd)

    let pool = 0
    if (hasLower.value) pool += 26
    if (hasUpper.value) pool += 26
    if (hasDigit.value) pool += 10
    if (hasSymbol.value) pool += 32
    if (hasChinese.value) pool += 20902
    if (pool === 0) pool = 26

    charsetSize.value = pool
    const entropy = Math.log2(pool) * pwd.length
    entropyBits.value = Math.round(entropy * 10) / 10

    // Score 0-100
    let score = Math.min(100, Math.round(entropy / 128 * 100))
    // Bonus for mixing types
    const typesUsed = [hasLower.value, hasUpper.value, hasDigit.value, hasSymbol.value].filter(Boolean).length
    if (typesUsed >= 3 && pwd.length >= 12) score = Math.min(100, score + 10)
    strengthScore.value = score

    if (score < 25) {
        strengthLabel.value = '极弱'
        strengthColor.value = '#F56C6C'
        strengthTagType.value = 'danger'
    } else if (score < 50) {
        strengthLabel.value = '弱'
        strengthColor.value = '#E6A23C'
        strengthTagType.value = 'warning'
    } else if (score < 75) {
        strengthLabel.value = '中等'
        strengthColor.value = '#409EFF'
        strengthTagType.value = ''
    } else if (score < 90) {
        strengthLabel.value = '强'
        strengthColor.value = '#67C23A'
        strengthTagType.value = 'success'
    } else {
        strengthLabel.value = '极强'
        strengthColor.value = '#67C23A'
        strengthTagType.value = 'success'
    }

    // Crack time: assume 10 billion guesses/sec (GPU brute force)
    const guessesPerSec = 1e10
    const combinations = Math.pow(pool, pwd.length)
    const seconds = combinations / guessesPerSec / 2  // average half the space

    if (seconds < 1) { crackTimeDisplay.value = '瞬间破解'; crackTimeTagType.value = 'danger' }
    else if (seconds < 60) { crackTimeDisplay.value = `约 ${Math.round(seconds)} 秒`; crackTimeTagType.value = 'danger' }
    else if (seconds < 3600) { crackTimeDisplay.value = `约 ${Math.round(seconds/60)} 分钟`; crackTimeTagType.value = 'warning' }
    else if (seconds < 86400) { crackTimeDisplay.value = `约 ${Math.round(seconds/3600)} 小时`; crackTimeTagType.value = 'warning' }
    else if (seconds < 365*86400) { crackTimeDisplay.value = `约 ${Math.round(seconds/86400)} 天`; crackTimeTagType.value = '' }
    else if (seconds < 100*365*86400) { crackTimeDisplay.value = `约 ${Math.round(seconds/365/86400)} 年`; crackTimeTagType.value = 'success' }
    else if (seconds < 1e9*365*86400) { crackTimeDisplay.value = `约 ${(seconds/365/86400/1e6).toFixed(1)} 百万年`; crackTimeTagType.value = 'success' }
    else { crackTimeDisplay.value = '理论上无法破解'; crackTimeTagType.value = 'success' }
}
</script>

<style scoped>
/* Container for the entire layout */

/* Select dropdown wrapper */
.settings-card,
.output-card {
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
    border-radius: 12px;
    background-color: #F7F8FA;
}

/* Buttons wrapper */
.buttons-wrapper {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 10px;
    margin-bottom: 20px;
}

/* Primary encode button */
.encode-btn {
    margin-top: 20px;
    width: 120px;
    background-color: #007aff;
    color: #fff;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 16px;
    transition: background-color 0.3s ease;
}

.encode-btn:hover {
    background-color: #005bb5;
}

/* Success decode button */

.strength-result {
    margin-top: 8px;
}
.strength-bar-wrapper {
    display: flex;
    align-items: center;
}
.strength-bar-wrapper .el-progress {
    flex: 1;
}

/* Responsive styling for smaller screens */
@media (max-width: 600px) {
    .buttons-wrapper {
        flex-direction: column;
    }

    .encode-btn,
    .decode-btn {
        width: 100%;
    }
}
</style>
