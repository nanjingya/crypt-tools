<template>
  <div class="tool-container">
    <el-alert class="tool-tips" type="info" :closable="false" show-icon>
      <template #title>{{ $t('key_protect.tips_title') }}</template>
      <ul class="tool-tips-list">
        <li>{{ $t('key_protect.tips_1') }}</li>
        <li>{{ $t('key_protect.tips_2') }}</li>
        <li>{{ $t('key_protect.tips_3') }}</li>
      </ul>
    </el-alert>

    <el-card class="settings-card">
      <template #header>
        <div class="card-header">
          <span>{{ $t('key_protect.config_title') }}</span>
        </div>
      </template>

      <el-form label-width="150px" class="key-form">
        <el-form-item :label="$t('key_protect.mode')">
          <el-radio-group v-model="mode" @change="onModeChange">
            <el-radio value="encrypt">{{ $t('key_protect.mode_encrypt') }}</el-radio>
            <el-radio value="decrypt">{{ $t('key_protect.mode_decrypt') }}</el-radio>
          </el-radio-group>
        </el-form-item>

        <el-form-item :label="mode === 'encrypt' ? $t('key_protect.input_plain') : $t('key_protect.input_encrypted')">
          <el-input
            v-model="input"
            type="textarea"
            :rows="8"
            class="mono-input"
            :placeholder="mode === 'encrypt' ? '-----BEGIN PRIVATE KEY-----' : '-----BEGIN ENCRYPTED PRIVATE KEY-----'"
          />
        </el-form-item>

        <el-form-item :label="$t('key_protect.password')">
          <el-input
            v-model="password"
            type="password"
            show-password
            autocomplete="new-password"
            style="width: 360px"
          />
        </el-form-item>

        <template v-if="mode === 'encrypt'">
          <el-form-item :label="$t('key_protect.prf')">
            <el-select v-model="prf" style="width: 260px">
              <el-option v-for="p in PRF_OPTIONS" :key="p" :label="PRF_LABEL[p]" :value="p" />
            </el-select>
          </el-form-item>

          <el-form-item :label="$t('key_protect.cipher')">
            <el-select v-model="cipherBits" style="width: 260px">
              <el-option v-for="b in CIPHER_OPTIONS" :key="b" :label="`AES-${b}-CBC`" :value="b" />
            </el-select>
          </el-form-item>

          <el-form-item :label="$t('key_protect.iterations')">
            <el-input-number v-model="iterations" :min="MIN_ITERATIONS" :max="MAX_ITERATIONS" :step="10000" />
            <span class="field-hint">{{ $t('key_protect.iterations_hint') }}</span>
          </el-form-item>
        </template>

        <el-form-item>
          <el-button type="primary" :loading="busy" @click="onRun">
            {{ mode === 'encrypt' ? $t('key_protect.btn_encrypt') : $t('key_protect.btn_decrypt') }}
          </el-button>
          <el-button @click="onClear">{{ $t('key_protect.btn_clear') }}</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <el-card v-if="output" class="result-card">
      <template #header>
        <div class="card-header">
          <span>{{ mode === 'encrypt' ? $t('key_protect.result_encrypted') : $t('key_protect.result_plain') }}</span>
        </div>
      </template>

      <el-descriptions v-if="info" :column="2" border size="small" class="info-desc">
        <el-descriptions-item :label="$t('key_protect.info_kdf')">PBKDF2</el-descriptions-item>
        <el-descriptions-item :label="$t('key_protect.info_prf')">{{ info.prfLabel }}</el-descriptions-item>
        <el-descriptions-item :label="$t('key_protect.info_cipher')">{{ info.cipherLabel }}</el-descriptions-item>
        <el-descriptions-item :label="$t('key_protect.info_iterations')">{{ info.iterations }}</el-descriptions-item>
        <el-descriptions-item :label="$t('key_protect.info_salt')" :span="2">
          <code class="mono">{{ toHex(info.salt) }}</code>
        </el-descriptions-item>
        <el-descriptions-item :label="$t('key_protect.info_iv')" :span="2">
          <code class="mono">{{ toHex(info.iv) }}</code>
        </el-descriptions-item>
      </el-descriptions>

      <el-input type="textarea" :rows="10" :model-value="output" readonly class="mono-input output-box" />

      <div class="btn-row">
        <el-button size="small" @click="copyText(output)">{{ $t('key_protect.btn_copy') }}</el-button>
        <el-button size="small" type="primary" plain @click="downloadText(downloadName, output)">
          {{ $t('key_protect.btn_download') }}
        </el-button>
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import {
  encryptPrivateKeyPem,
  decryptPrivateKeyPem,
  PRF_LABEL,
  MIN_ITERATIONS,
  MAX_ITERATIONS,
  DEFAULT_ITERATIONS
} from '@/utils/pkcs8Pbes2'
import { downloadText as saveText } from '@/utils/certParseHelpers'

const { t } = useI18n()

const PRF_OPTIONS = ['SHA-256', 'SHA-384', 'SHA-512', 'SHA-1']
const CIPHER_OPTIONS = [128, 192, 256]

const mode = ref('encrypt')
const input = ref('')
const password = ref('')
const prf = ref('SHA-256')
const cipherBits = ref(256)
const iterations = ref(DEFAULT_ITERATIONS)
const busy = ref(false)
const output = ref('')
const info = ref(null)
const downloadName = ref('private-key.pem')

const toHex = (bytes) => (bytes ? Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('') : '')

const resetOutput = () => {
  output.value = ''
  info.value = null
}

const onModeChange = () => {
  resetOutput()
}

const onRun = async () => {
  if (!input.value.trim()) {
    ElMessage.warning(t('key_protect.msg_input_required'))
    return
  }
  if (!password.value) {
    ElMessage.warning(t('key_protect.msg_password_required'))
    return
  }
  busy.value = true
  resetOutput()
  try {
    if (mode.value === 'encrypt') {
      const r = await encryptPrivateKeyPem(input.value, password.value, {
        prf: prf.value,
        cipherBits: cipherBits.value,
        iterations: iterations.value
      })
      output.value = r.pem
      info.value = r.info
      downloadName.value = 'private-key.enc.pem'
      ElMessage.success(t('key_protect.msg_encrypted'))
    } else {
      const r = await decryptPrivateKeyPem(input.value, password.value)
      output.value = r.pem
      info.value = r.info
      downloadName.value = 'private-key.pem'
      ElMessage.success(t('key_protect.msg_decrypted'))
    }
  } catch (err) {
    ElMessage.error(err?.message || String(err))
  } finally {
    busy.value = false
  }
}

const onClear = () => {
  input.value = ''
  password.value = ''
  resetOutput()
}

const copyText = async (text) => {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('key_protect.msg_copied'))
  } catch {
    ElMessage.error(t('key_protect.msg_copy_fail'))
  }
}

const downloadText = (name, text) => saveText(name, text)
</script>

<style scoped>
.settings-card,
.result-card {
  margin-bottom: 16px;
}

.mono-input :deep(textarea) {
  font-family: Menlo, Consolas, monospace;
  font-size: 12px;
}

.field-hint {
  margin-left: 12px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}

.info-desc {
  margin-bottom: 16px;
}

.output-box {
  margin-bottom: 12px;
}

.btn-row {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
}

.mono {
  font-family: Menlo, Consolas, monospace;
  font-size: 12px;
  word-break: break-all;
}
</style>
