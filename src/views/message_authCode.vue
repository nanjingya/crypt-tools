<template>
    <div class="tool-container">
      <el-card class="settings-card">
        <template #header>
          <div class="card-header">
            <span>{{ $t('msg_auCode.encryptionSettings') }}</span>
          </div>
        </template>
        <div class="settings">
          <el-select v-model="keyGenMethod" placeholder="Select method" class="settings-item method-select">
            <el-option label="HMAC" value="HMAC"></el-option>
            <el-option label="CMAC (AES)" value="CMAC"></el-option>
          </el-select>
          <el-select v-model="selectedMode" placeholder="Select mode" class="settings-item mode-select">
            <el-option v-for="mode in filteredEncryptionModes" :key="mode.value" :label="mode.label" :value="mode.value" />
          </el-select>
          <el-input v-model="secretKey" :placeholder="keyPlaceholder" show-word-limit
            class="settings-item key-input">
            <template #prefix>
              <el-icon><Key /></el-icon>
            </template>
          </el-input>
        </div>
      </el-card>
      <div class="content">
        <el-card class="input-card">
          <template #header>
            <div class="card-header">
              <span>{{ $t('msg_auCode.input') }}</span>
            </div>
          </template>
          <el-radio-group v-model="inputType">
            <el-radio value="string" size="large">String</el-radio>
            <el-radio value="base64" size="large">Base64</el-radio>
            <el-radio value="hex" size="large">HEX</el-radio>
          </el-radio-group>
          <CopyTextarea v-model="inputText" :rows="4" :placeholder="$t('msg_auCode.input_placeholer')" />
        </el-card>
        <div class="buttons">
          <el-button type="primary" class="encode-btn" @click="encrypt" :icon="Lock">{{ $t('encrypt') }}</el-button>
        </div>
        <el-card class="output-card">
          <template #header>
            <div class="card-header">
              <span>{{ $t('msg_auCode.output') }}</span>
            </div>
          </template>
          <CopyTextarea v-model="outputText" :rows="4" readonly :placeholder="$t('msg_auCode.output_placeholder')" />
        </el-card>
      </div>
    </div>
  </template>

  <script setup>
  import { ref, computed, watch } from 'vue'
  import { Key, Lock } from '@element-plus/icons-vue'
  import CopyTextarea from './component/copy_textarea.vue'
  import { trackEvent } from '@/utils/use-analytics'
  import { useI18n } from 'vue-i18n'
  import { useCrypto } from '@/utils/crypto.js'
  import encodeTool from '@/utils/encode-tool'
  import { aesCmac } from '@/utils/aesCmac.js'

  const inputText = ref('')
  const outputText = ref('')
  const secretKey = ref('daac25c1512fe50f79b0e4526b93f5c0e1460cef40b6dd44af13caec62e8c60e0d885f3c6d6fb51e530889e6fd4ac743a6d332e68a0f2a3923f42585dceb93e9')
  const { t } = useI18n()
  const inputType = ref('string')
  const selectedMode = ref('HmacSM3')
  const keyGenMethod = ref('HMAC')

  const hmacModes = [
    { label: 'HMAC-SM3', value: 'HmacSM3' },
    { label: 'HMAC-MD5', value: 'HmacMD5' },
    { label: 'HMAC-SHA1', value: 'HmacSHA1' },
    { label: 'HMAC-SHA256', value: 'HmacSHA256' },
    { label: 'HMAC-SHA224', value: 'HmacSHA224' },
    { label: 'HMAC-SHA512', value: 'HmacSHA512' },
    { label: 'HMAC-SHA384', value: 'HmacSHA384' },
    { label: 'HMAC-SHA3', value: 'HmacSHA3' },
    { label: 'HMAC-ripemd160', value: 'HmacRIPEMD160' },
  ]

  const cmacModes = [
    { label: 'AES-CMAC', value: 'AesCmac' },
  ]

  const filteredEncryptionModes = computed(() =>
    keyGenMethod.value === 'CMAC' ? cmacModes : hmacModes
  )

  watch(keyGenMethod, (method) => {
    if (method === 'HMAC') selectedMode.value = 'HmacSM3'
    else if (method === 'CMAC') selectedMode.value = 'AesCmac'
  })

  const keyPlaceholder = computed(() => {
    if (keyGenMethod.value === 'CMAC') return t('msg_auCode.cmacKeyHint')
    return t('msg_auCode.secretKey16')
  })

  const encrypt = async () => {
    if (!inputText.value || !secretKey.value) {
      outputText.value = 'Please enter both text and secret key'
      return
    }
    try {
      let text =
        inputType.value === 'base64'
          ? encodeTool.base64ToUtf8(inputText.value)
          : inputType.value === 'hex'
            ? encodeTool.hexToString(inputText.value)
            : inputText.value

      if (keyGenMethod.value === 'HMAC') {
        const cryptoApi = useCrypto()
        outputText.value = await cryptoApi[selectedMode.value](text, secretKey.value)
      } else if (keyGenMethod.value === 'CMAC') {
        const keyHex = /^[0-9a-fA-F]+$/.test(secretKey.value.replace(/\s/g, ''))
        outputText.value = aesCmac(secretKey.value, text, keyHex ? 'hex' : 'utf8')
      }
    } catch (error) {
      console.error('MAC error:', error)
      outputText.value = `Error: ${error}`
    }
    trackEvent('Buttons', 'ToggleClick', keyGenMethod.value + ' encrypt')
  }
  </script>

  <style scoped>
.settings {
    display: flex;
    gap: 20px;
    align-items: center;
}
.settings-item { min-width: 0; }
.method-select,
.mode-select { flex: 0 0 calc(16.67% - 13.33px); }
.key-input { flex: 0 0 calc(66.67% - 13.33px); }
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
.buttons {
    display: flex;
    justify-content: center;
    gap: 20px;
    width: 100%;
    margin: 5px 0;
}
:deep(.el-textarea__inner) {
    font-family: 'Courier New', Courier, monospace;
}
@media (max-width: 768px) {
    .settings { flex-direction: column; }
    .mode-select, .settings-item { width: 100%; }
    .input-card, .output-card { flex: 1 1 100%; }
}
</style>
