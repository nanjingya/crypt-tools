<template>
  <div class="tool-container">
    <el-card class="settings-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('sy_en.encryptionSettings') }}</span>
        </div>
      </template>
      <div class="settings">

        <el-select v-model="keyGenMethod" placeholder="Select method" class="settings-item method-select">
          <el-option label="AES-128" value="AES-128"></el-option>
          <el-option label="AES-256" value="AES-256"></el-option>
          <el-option label="SM4-128" value="SM4-128"></el-option>
          <el-option label="3DES-192" value="3DES-192"></el-option>
          <el-option label="XChaCha20-Poly1305" value="XCHACHA20"></el-option>
          <el-option label="ChaCha20-Poly1305" value="CHACHA20"></el-option>
          <el-option label="ZUC-128" value="ZUC-128"></el-option>
        </el-select>
        <el-select
          v-if="!isStreamCipher"
          v-model="selectedMode"
          placeholder="Select AES mode"
          class="settings-item mode-select"
        >
          <el-option v-for="mode in filteredEncryptionModes" :key="mode.value" :label="mode.label" :value="mode.value" />
        </el-select>
        <el-tag v-else type="info" class="settings-item mode-select" style="justify-content:center;height:40px;line-height:40px;">
          {{ keyGenMethod === 'ZUC-128' ? 'Stream' : 'AEAD' }}
        </el-tag>

        <el-input v-model="secretKey" :placeholder="keyPlaceholder" :maxlength="maxKeyLength" show-word-limit
          class="settings-item key-input">
          <template #prefix>
            <el-icon>
              <Key />
            </el-icon>
          </template>
          <template #append>
            <el-button class="random-key-btn" :icon="Refresh" @click="generateRandomKey">
              {{ $t('sy_en.randomKeyBtn') }}
            </el-button>
          </template>
        </el-input>

      </div>
      <p class="key-format-note">{{ $t('sy_en.keyFormatNote') }}</p>
      <el-alert
        v-if="showsKeyPadTip"
        type="info"
        :closable="false"
        show-icon
        :title="$t('sy_en.keyPadTip')"
        class="key-pad-tip"
      />
    </el-card>
    <div class="content">
      <el-card class="input-card">
        <template #header>
          <div class="card-header">
            <span>{{ $t('sy_en.input') }}</span>
          </div>
        </template>
        <CopyTextarea v-model="inputText" :rows="4" :placeholder="$t('sy_en.input_placeholer')" />
      </el-card>
      <div class="buttons-wrapper">
        <el-button type="primary" class="encode-btn" @click="encrypt" :icon="Lock">{{ $t('encrypt') }}</el-button>
        <el-button type="success" class="decode-btn" @click="decrypt" :icon="Unlock">{{ $t('decrypt') }}</el-button>
      </div>
      <el-card class="output-card">
        <template #header>
          <div class="card-header">
            <span>{{ $t('sy_en.output') }}</span>
          </div>
        </template>
        <CopyTextarea v-model="outputText" :rows="4" readonly :placeholder="$t('sy_en.output_placeholder')" />
      </el-card>
    </div>
  </div>
</template>


<script setup>
import { ref, computed, watch } from 'vue';
// import CryptoJS from 'crypto-js';
// import { sm4 } from 'sm-crypto';
import { Key, Lock, Unlock, Refresh } from '@element-plus/icons-vue'
import AES_GCM from '@/utils/aes-gcm.js';
import AES from '@/utils/cryptojs-aes.js';
import SM4 from '@/utils/sm-crypto-sm4.js';
import { sm4CtrEncrypt, sm4CtrDecrypt, sm4GcmEncrypt, sm4GcmDecrypt } from '@/utils/sm4Modes.js';
import { tdesEncrypt, tdesDecrypt } from '@/utils/tdes.js';
import { encryptXChaCha20Poly1305, decryptXChaCha20Poly1305, encryptChaCha20Poly1305, decryptChaCha20Poly1305 } from '@/utils/chacha20.js';
import CopyTextarea from './component/copy_textarea.vue';
import { trackEvent } from '@/utils/use-analytics';
import { useI18n } from 'vue-i18n'; // Add this import
const inputText = ref('');
const outputText = ref('');
const secretKey = ref('');
const { t } = useI18n();
const selectedMode = ref('GCM');
const keyGenMethod = ref('AES-128')
const encryptionModes = [
  // GCM CBC CFB OFB CTR ECB
  { label: 'GCM', value: 'GCM' },
  { label: 'CBC', value: 'CBC' },
  { label: 'CFB', value: 'CFB' },
  { label: 'OFB', value: 'OFB' },
  { label: 'CTR', value: 'CTR' },
  { label: 'ECB', value: 'ECB' },
];

const isStreamCipher = computed(() =>
  ['XCHACHA20', 'CHACHA20', 'ZUC-128'].includes(keyGenMethod.value)
)

const showsKeyPadTip = computed(() =>
  ['AES-128', 'AES-256', 'SM4-128', '3DES-192'].includes(keyGenMethod.value)
)

// 各算法允许的模式：SM4 支持 ECB/CBC/CTR/GCM；3DES 支持 ECB/CBC/CFB/OFB/CTR
const allowedModesFor = (method) => {
  if (method === '3DES-192') return ['ECB', 'CBC', 'CFB', 'OFB', 'CTR']
  if (method.includes('SM4')) return ['ECB', 'CBC', 'CTR', 'GCM']
  return encryptionModes.map(mode => mode.value)
}

const filteredEncryptionModes = computed(() => {
  const allowed = allowedModesFor(keyGenMethod.value)
  return encryptionModes.filter(mode => allowed.includes(mode.value))
});

watch(keyGenMethod, (method) => {
  if (!allowedModesFor(method).includes(selectedMode.value)) {
    selectedMode.value = 'CBC'
  }
})


function hexToString(hex) {
  // 确保hex字符串长度为32（16字节 * 2字符/字节）
  hex = hex.padEnd(32, '0').slice(0, 32);

  return hex.match(/.{1,2}/g)
    .map(byte => String.fromCharCode(parseInt(byte, 16)))
    .join('');
}

function stringToHexStr(str) {
  // Initialize an empty hex string
  let hex = '';

  // Process up to 16 characters from the input string
  for (let i = 0; i < 16; i++) {
    if (i < str.length) {
      // If the character exists in the input, convert it to hex
      const charCode = str.charCodeAt(i);
      const hexValue = charCode.toString(16);
      hex += hexValue.padStart(2, '0');
    } else {
      // If we've run out of input characters, pad with '00'
      hex += '00';
    }
  }

  // Ensure the hex string is exactly 32 characters long
  hex = hex.padEnd(32, '0').slice(0, 32);

  return hex;
}


const keyPlaceholder = computed(() => {
  if(keyGenMethod.value === 'AES-128'){
    return t('sy_en.aesSecretKey128');
  }else if(keyGenMethod.value === 'AES-256'){
    return t('sy_en.aesSecretKey256');
  }else if(keyGenMethod.value === 'XCHACHA20' || keyGenMethod.value === 'CHACHA20'){
    return t('sy_en.chachaSecretKey');
  }else if(keyGenMethod.value === 'ZUC-128'){
    return t('sy_en.zucSecretKey');
  }else if(keyGenMethod.value === '3DES-192'){
    return t('sy_en.tdesSecretKey');
  }else{
    return t('sy_en.sm4SecretKey');
  }
})

const maxKeyLength = computed(() => {
  if (keyGenMethod.value === 'XCHACHA20' || keyGenMethod.value === 'CHACHA20') return 128
  if (keyGenMethod.value === '3DES-192') return 48
  return keyGenMethod.value === 'AES-256' ? 64 : 32;
})

const generateRandomKey = () => {
  const byteLen = keyGenMethod.value === '3DES-192'
    ? 24
    : (keyGenMethod.value === 'AES-256' || keyGenMethod.value === 'XCHACHA20' || keyGenMethod.value === 'CHACHA20') ? 32 : 16
  const bytes = crypto.getRandomValues(new Uint8Array(byteLen))
  secretKey.value = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('')
}



const encrypt = async () => {
  if (!inputText.value || !secretKey.value) {
    outputText.value = 'Please enter both text and secret key';
    return;
  }

  try {
    let encrypted;
    if (keyGenMethod.value.includes('AES') && selectedMode.value === 'GCM') {
      encrypted = await AES_GCM.encrypt(keyGenMethod.value, inputText.value, secretKey.value);
    } else if (keyGenMethod.value.includes('AES')) {
      // encrypted = CryptoJS.AES.encrypt(inputText.value, secretKey.value, {
      //   mode: CryptoJS.mode[selectedMode.value],
      //   padding: CryptoJS.pad.Pkcs7
      // }).toString();
      let keyLen = keyGenMethod.value.split("-")[1];
      encrypted = AES.encrypt(keyLen, inputText.value, secretKey.value, {
        mode: selectedMode.value,
        padding: 'PKCS7'
      })

    } else if (keyGenMethod.value === 'SM4-128' && selectedMode.value === 'GCM') {
      encrypted = sm4GcmEncrypt(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'SM4-128' && selectedMode.value === 'CTR') {
      encrypted = sm4CtrEncrypt(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'SM4-128') {
      encrypted = SM4.encrypt(inputText.value, secretKey.value, {
        mode: selectedMode.value,
        padding: 'PKCS7'
      })
    } else if (keyGenMethod.value === '3DES-192') {
      encrypted = tdesEncrypt(inputText.value, secretKey.value, { mode: selectedMode.value })
    } else if (keyGenMethod.value === 'XCHACHA20') {
      encrypted = await encryptXChaCha20Poly1305(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'CHACHA20') {
      encrypted = await encryptChaCha20Poly1305(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'ZUC-128') {
      const { zucEncrypt } = await import('@/utils/zuc.js')
      encrypted = zucEncrypt(inputText.value, secretKey.value)
    }
    outputText.value = encrypted;
  } catch (error) {
    console.error('Encryption error:', error);
    // outputText.value = 'Error: Unable to encrypt. Please check your input and key.';
    outputText.value = `Error: Unable to encrypt. ${error} Please check your input, key, and selected method.`;
  }
  trackEvent('Buttons', 'ToggleClick', keyGenMethod.value + ' encrypt');
};

const decrypt = async () => {
  if (!inputText.value || !secretKey.value) {
    outputText.value = 'Please enter both text and secret key';
    return;
  }

  try {
    let decrypted;
    if (keyGenMethod.value.includes('AES') && selectedMode.value === 'GCM') {
      decrypted = await AES_GCM.decrypt(keyGenMethod.value, inputText.value, secretKey.value);
    } else if (keyGenMethod.value.includes('AES')) {
      // decrypted = CryptoJS.AES.decrypt(inputText.value, secretKey.value, {
      //   mode: CryptoJS.mode[selectedMode.value],
      //   padding: CryptoJS.pad.Pkcs7
      // }).toString(CryptoJS.enc.Utf8);
      let keyLen = keyGenMethod.value.split("-")[1];
      decrypted = AES.decrypt(keyLen, inputText.value, secretKey.value, {
        mode: selectedMode.value,
        padding: 'PKCS7'
      })


    } else if (keyGenMethod.value === 'SM4-128' && selectedMode.value === 'GCM') {
      decrypted = sm4GcmDecrypt(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'SM4-128' && selectedMode.value === 'CTR') {
      decrypted = sm4CtrDecrypt(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'SM4-128') {
      decrypted = SM4.decrypt(inputText.value, secretKey.value, { mode: selectedMode.value, padding: 'PKCS7' })
    } else if (keyGenMethod.value === '3DES-192') {
      decrypted = tdesDecrypt(inputText.value, secretKey.value, { mode: selectedMode.value })
    } else if (keyGenMethod.value === 'XCHACHA20') {
      decrypted = await decryptXChaCha20Poly1305(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'CHACHA20') {
      decrypted = await decryptChaCha20Poly1305(inputText.value, secretKey.value)
    } else if (keyGenMethod.value === 'ZUC-128') {
      const { zucDecrypt } = await import('@/utils/zuc.js')
      decrypted = zucDecrypt(inputText.value, secretKey.value)
    }

    // if (!decrypted) {
    //   throw new Error('Decryption failed');
    // }
    outputText.value = decrypted;
  } catch (error) {
    console.error('Decryption error:', error);
    outputText.value = `Error: Unable to decrypt. ${error} Please check your input, key, and selected method.`;
  }
  trackEvent('Buttons', 'ToggleClick', keyGenMethod.value + ' decrypted');
};
</script>

<style scoped>
.settings-card {
  margin-bottom: 20px;
}

.settings {
  display: flex;
  gap: 20px;
  align-items: center;
}

.settings-item {
  min-width: 0;
}

.method-select,
.mode-select {
  flex: 0 0 calc(16.67% - 13.33px);
}

.key-input {
  flex: 0 0 calc(66.67% - 13.33px);
}

.key-format-note {
  margin: 12px 0 0;
  font-size: 12px;
  color: #909399;
  line-height: 1.4;
}

.key-pad-tip {
  margin-top: 10px;
}

:deep(.key-input .el-input-group__append) {
  padding: 0;
  overflow: hidden;
  background: transparent;
  border: none;
  box-shadow: none;
}

:deep(.key-input .el-input__wrapper) {
  border-radius: 12px 0 0 12px;
}

.random-key-btn {
  height: 100%;
  margin: 0 !important;
  padding: 0 16px !important;
  border: none !important;
  border-radius: 0 12px 12px 0 !important;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: #fff !important;
  background: linear-gradient(145deg, #22d3ee, #0891b2) !important;
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.35),
    0 4px 14px rgba(6, 182, 212, 0.28);
  transition: background 0.2s ease, box-shadow 0.2s ease, filter 0.2s ease;
}

.random-key-btn:hover,
.random-key-btn:focus {
  background: linear-gradient(145deg, #67e8f9, #06b6d4) !important;
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.45),
    0 6px 18px rgba(6, 182, 212, 0.4);
  filter: brightness(1.03);
}

.random-key-btn:active {
  filter: brightness(0.96);
}

.content {
  display: flex;
  flex-wrap: wrap;
  gap: 20px;
}

.input-card,
.output-card {
  flex: 1 1 calc(50% - 10px);
  min-width: 300px;
}

:deep(.el-textarea__inner) {
  font-family: 'Courier New', Courier, monospace;
}

@media (max-width: 768px) {
  .settings {
    flex-direction: column;
  }
  .mode-select {
    width: 100%;
  }
  .settings-item {
    width: 100%;
  }
  .input-card,
  .output-card {
    flex: 1 1 100%;
  }
}
</style>
