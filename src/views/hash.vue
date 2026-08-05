<template>
  <div class="tool-container">
    <el-card class="settings-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('hash.algorithm') }}</span>
        </div>
      </template>
      <el-radio-group v-model="selectedHash" size="large">
        <el-radio value="md5">MD5</el-radio>
        <el-radio value="sha1">SHA1</el-radio>
        <el-radio value="sha224">SHA224</el-radio>
        <el-radio value="sha256">SHA256</el-radio>
        <el-radio value="sha3">SHA3</el-radio>
        <el-radio value="sha512">SHA512</el-radio>
        <el-radio value="sm3">SM3</el-radio>
      </el-radio-group>
    </el-card>

    <el-card class="input-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('hash.input') }}</span>
        </div>
      </template>
      <el-input
        v-model="inputText"
        type="textarea"
        :rows="6"
        :placeholder="$t('hash.placeholder.input')"
        class="mono-textarea"
      />
    </el-card>

    <div class="buttons-wrapper">
      <el-button type="primary" class="encode-btn" size="large" @click="calculateHash">
        {{ $t('hash.button.calculate') }}
      </el-button>
    </div>

    <el-card class="output-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('hash.output') }}</span>
        </div>
      </template>
      <CopyTextarea
        v-model="hashValue"
        :rows="4"
        :placeholder="$t('hash.placeholder.output')"
        readonly
      />
    </el-card>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import { useI18n } from 'vue-i18n'
import { trackEvent } from '@/utils/use-analytics'
import { useCrypto } from '@/utils/crypto.js'
import CopyTextarea from '@/views/component/copy_textarea.vue'

const { t } = useI18n()
const selectedHash = ref('md5')
const inputText = ref('')
const hashValue = ref('')
const inputKeyText = ref('')

const calculateHash = async () => {
  if (!selectedHash.value || !inputText.value) {
    ElMessage.warning(t('hash.message.needInput'))
    return
  }
  trackEvent('Buttons', 'ToggleClick', 'calculateHash')
  try {
    const crypto = useCrypto()
    hashValue.value = await crypto[selectedHash.value](inputText.value, inputKeyText.value)
  } catch (error) {
    console.error('Error calculating hash:', error)
    ElMessage.error(t('hash.message.calcFailed'))
  }
}
</script>
