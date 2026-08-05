<template>
  <div class="tool-container">
    <el-tabs v-model="activeTab" type="border-card" class="ssh-tabs">

      <!-- ========== Tab 1: Generate ========== -->
      <el-tab-pane :label="$t('ssh.tabs.generate')" name="generate">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header"><span>{{ $t('ssh.genHeader') }}</span></div>
          </template>
          <el-form label-position="top">
            <el-form-item :label="$t('ssh.algoLabel')">
              <el-select v-model="gen.algo" style="width: 100%">
                <el-option label="RSA 2048" value="rsa2048" />
                <el-option label="RSA 3072" value="rsa3072" />
                <el-option label="RSA 4096" value="rsa4096" />
                <el-option label="Ed25519" value="ed25519" />
              </el-select>
            </el-form-item>
            <el-form-item :label="$t('ssh.commentLabel')">
              <el-input
                v-model="gen.comment"
                :placeholder="$t('ssh.commentPlaceholder')"
                clearable
              />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" size="large" :loading="gen.loading" @click="doGenerate">
                {{ $t('ssh.generateBtn') }}
              </el-button>
              <el-button @click="clearGenerate">{{ $t('common.button.clear') }}</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <el-card v-if="genResult.publicKey" class="result-card">
          <template #header>
            <div class="card-header"><span>{{ $t('ssh.resultHeader') }}</span></div>
          </template>
          <el-descriptions :column="1" border>
            <el-descriptions-item :label="$t('ssh.typeLabel')">{{ genResult.type }}</el-descriptions-item>
            <el-descriptions-item :label="$t('ssh.bitsLabel')">{{ genResult.bits }}</el-descriptions-item>
            <el-descriptions-item :label="$t('ssh.fingerprintLabel')">
              <span class="mono-text">{{ genResult.fingerprint }}</span>
            </el-descriptions-item>
          </el-descriptions>

          <el-form label-position="top" style="margin-top: 16px;">
            <el-form-item :label="$t('ssh.publicKeyLabel')">
              <el-input
                v-model="genResult.publicKey"
                type="textarea"
                :rows="3"
                readonly
                class="mono-textarea"
              />
              <el-button type="primary" size="small" style="margin-top: 8px;" @click="copyText(genResult.publicKey, $t('ssh.publicKeyLabel'))">
                {{ $t('common.button.copy') }}
              </el-button>
            </el-form-item>
            <el-form-item :label="privateKeyTitle">
              <el-input
                v-model="genResult.privateKey"
                type="textarea"
                :rows="8"
                readonly
                class="mono-textarea"
              />
              <el-button type="primary" size="small" style="margin-top: 8px;" @click="copyText(genResult.privateKey, $t('ssh.privateKeyLabel'))">
                {{ $t('common.button.copy') }}
              </el-button>
            </el-form-item>
            <el-form-item v-if="genResult.privateKeyExtra" :label="$t('ssh.ed25519SeedLabel')">
              <el-input
                v-model="genResult.privateKeyExtra"
                type="textarea"
                :rows="2"
                readonly
                class="mono-textarea"
              />
              <el-button size="small" style="margin-top: 8px;" @click="copyText(genResult.privateKeyExtra, $t('ssh.ed25519SeedLabel'))">
                {{ $t('common.button.copy') }}
              </el-button>
            </el-form-item>
          </el-form>
          <el-alert type="warning" :closable="false" show-icon :title="$t('ssh.privateKeyWarn')" />
        </el-card>
      </el-tab-pane>

      <!-- ========== Tab 2: Parse ========== -->
      <el-tab-pane :label="$t('ssh.tabs.parse')" name="parse">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header"><span>{{ $t('ssh.parseHeader') }}</span></div>
          </template>
          <el-form label-position="top">
            <el-form-item :label="$t('ssh.publicKeyInputLabel')">
              <el-input
                v-model="parse.input"
                type="textarea"
                :rows="4"
                :placeholder="$t('ssh.publicKeyPlaceholder')"
                class="mono-textarea"
              />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" @click="doParse">{{ $t('ssh.parseBtn') }}</el-button>
              <el-button @click="clearParse">{{ $t('common.button.clear') }}</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <el-card v-if="parseResult.show" class="result-card">
          <template #header>
            <div class="card-header"><span>{{ $t('ssh.parseResultHeader') }}</span></div>
          </template>
          <el-descriptions :column="1" border>
            <el-descriptions-item :label="$t('ssh.typeLabel')">{{ parseResult.type }}</el-descriptions-item>
            <el-descriptions-item v-if="parseResult.bits != null" :label="$t('ssh.bitsLabel')">
              {{ parseResult.bits }}
            </el-descriptions-item>
            <el-descriptions-item :label="$t('ssh.commentLabel')">
              {{ parseResult.comment || $t('ssh.noComment') }}
            </el-descriptions-item>
            <el-descriptions-item :label="$t('ssh.fingerprintLabel')">
              <span class="mono-text">{{ parseResult.fingerprint }}</span>
            </el-descriptions-item>
          </el-descriptions>
        </el-card>
      </el-tab-pane>

    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { generateSshKeyPair, parseOpenSshPublicKey } from '@/utils/sshKey.js'

const { t } = useI18n()

const activeTab = ref('generate')

const gen = reactive({
  algo: 'ed25519',
  comment: '',
  loading: false,
})

const genResult = reactive({
  type: '',
  bits: null,
  publicKey: '',
  privateKey: '',
  privateKeyLabel: '',
  privateKeyExtra: '',
  fingerprint: '',
})

const privateKeyTitle = computed(() => {
  if (genResult.privateKeyLabel === 'base64') return t('ssh.ed25519PrivateLabel')
  return t('ssh.privateKeyPemLabel')
})

const doGenerate = async () => {
  gen.loading = true
  try {
    // RSA generation can block UI briefly; yield one frame
    await new Promise((r) => setTimeout(r, 20))
    const result = await generateSshKeyPair(gen.algo, gen.comment.trim())
    Object.assign(genResult, {
      type: result.type,
      bits: result.bits,
      publicKey: result.publicKey,
      privateKey: result.privateKey,
      privateKeyLabel: result.privateKeyLabel,
      privateKeyExtra: result.privateKeyExtra || '',
      fingerprint: result.fingerprint,
    })
    ElMessage.success(t('ssh.message.genSuccess'))
  } catch (e) {
    console.error(e)
    ElMessage.error(t('ssh.message.genFailed', { error: e.message || String(e) }))
  } finally {
    gen.loading = false
  }
}

const clearGenerate = () => {
  gen.algo = 'ed25519'
  gen.comment = ''
  Object.assign(genResult, {
    type: '',
    bits: null,
    publicKey: '',
    privateKey: '',
    privateKeyLabel: '',
    privateKeyExtra: '',
    fingerprint: '',
  })
}

const parse = reactive({ input: '' })
const parseResult = reactive({
  show: false,
  type: '',
  bits: null,
  comment: '',
  fingerprint: '',
})

const doParse = async () => {
  try {
    const result = await parseOpenSshPublicKey(parse.input)
    Object.assign(parseResult, {
      show: true,
      type: result.type,
      bits: result.bits,
      comment: result.comment,
      fingerprint: result.fingerprint,
    })
  } catch (e) {
    parseResult.show = false
    const map = {
      empty: 'ssh.message.emptyInput',
      invalid_format: 'ssh.message.invalidFormat',
      unsupported_type: 'ssh.message.unsupportedType',
      invalid_base64: 'ssh.message.invalidBase64',
      type_mismatch: 'ssh.message.typeMismatch',
      truncated: 'ssh.message.truncated',
      invalid_ed25519: 'ssh.message.invalidEd25519',
    }
    ElMessage.error(t(map[e.message] || 'ssh.message.parseFailed', { error: e.message }))
  }
}

const clearParse = () => {
  parse.input = ''
  Object.assign(parseResult, {
    show: false,
    type: '',
    bits: null,
    comment: '',
    fingerprint: '',
  })
}

const copyText = async (text, label) => {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('common.message.copied', { label }))
  } catch {
    ElMessage.error(t('common.message.copyFailed'))
  }
}
</script>

<style scoped>
.ssh-tabs {
  border-radius: 8px;
}

.mono-textarea :deep(.el-textarea__inner) {
  font-family: 'Consolas', 'Courier New', monospace;
  font-size: 13px;
}

.mono-text {
  font-family: 'Consolas', 'Courier New', monospace;
  font-size: 13px;
  word-break: break-all;
}
</style>
