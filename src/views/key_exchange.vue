<template>
  <div class="tool-container">
    <el-alert class="tool-tips" type="info" :closable="false" show-icon :title="$t('keyExchange.tip')" />

    <el-card class="settings-card">
      <template #header>
        <div class="card-header"><span>{{ $t('keyExchange.algorithm') }}</span></div>
      </template>
      <div class="algo-group">
        <span class="algo-group-label">{{ $t('keyExchange.group_ecdh') }}</span>
        <el-radio-group v-model="algo" size="large">
          <el-radio value="P-256">ECDH P-256</el-radio>
          <el-radio value="P-384">ECDH P-384</el-radio>
          <el-radio value="P-521">ECDH P-521</el-radio>
          <el-radio value="secp256k1">ECDH secp256k1</el-radio>
          <el-radio value="X25519">X25519</el-radio>
          <el-radio value="SM2">SM2 ECDH</el-radio>
        </el-radio-group>
      </div>
      <div class="algo-group">
        <span class="algo-group-label">{{ $t('keyExchange.group_dh') }}</span>
        <el-radio-group v-model="algo" size="large">
          <el-radio value="ffdhe2048">DH ffdhe2048</el-radio>
          <el-radio value="ffdhe3072">DH ffdhe3072</el-radio>
          <el-radio value="ffdhe4096">DH ffdhe4096</el-radio>
        </el-radio-group>
      </div>
      <el-alert
        v-if="isDh"
        class="dh-note"
        type="warning"
        :closable="false"
        show-icon
        :title="$t('keyExchange.dh_note')"
      />
    </el-card>

    <el-row :gutter="16">
      <el-col :xs="24" :md="12">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header"><span>{{ $t('keyExchange.localParty') }} (A)</span></div>
          </template>
          <el-form label-position="top">
            <el-form-item>
              <el-button type="primary" @click="genLocal">{{ $t('keyExchange.generate') }}</el-button>
            </el-form-item>
            <el-form-item :label="$t('keyExchange.publicKey')">
              <el-input v-model="local.publicKey" type="textarea" :rows="3" class="mono-textarea" readonly />
            </el-form-item>
            <el-form-item :label="$t('keyExchange.privateKey')">
              <el-input v-model="local.privateKey" type="textarea" :rows="3" class="mono-textarea" show-password />
            </el-form-item>
          </el-form>
        </el-card>
      </el-col>
      <el-col :xs="24" :md="12">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header"><span>{{ $t('keyExchange.peerParty') }} (B)</span></div>
          </template>
          <el-form label-position="top">
            <el-form-item>
              <el-button @click="genPeer">{{ $t('keyExchange.generatePeer') }}</el-button>
            </el-form-item>
            <el-form-item :label="$t('keyExchange.peerPublicKey')">
              <el-input v-model="peer.publicKey" type="textarea" :rows="3" class="mono-textarea"
                :placeholder="$t('keyExchange.peerPublicPlaceholder')" />
            </el-form-item>
            <el-form-item :label="$t('keyExchange.peerPrivateHint')">
              <el-input v-model="peer.privateKey" type="textarea" :rows="3" class="mono-textarea" show-password
                :placeholder="$t('keyExchange.peerPrivatePlaceholder')" />
            </el-form-item>
          </el-form>
        </el-card>
      </el-col>
    </el-row>

    <div class="buttons-wrapper">
      <el-button type="primary" class="encode-btn" size="large" :loading="loading" @click="deriveBoth">
        {{ $t('keyExchange.derive') }}
      </el-button>
      <el-button size="large" @click="clearAll">{{ $t('common.button.clear') }}</el-button>
    </div>

    <el-card v-if="sharedA || sharedB" class="output-card">
      <template #header>
        <div class="card-header"><span>{{ $t('keyExchange.sharedSecret') }}</span></div>
      </template>
      <el-descriptions :column="1" border>
        <el-descriptions-item :label="$t('keyExchange.sharedA')">
          <div class="result-row">
            <span class="mono-text">{{ sharedA }}</span>
            <el-button size="small" @click="copy(sharedA)">{{ $t('common.button.copy') }}</el-button>
          </div>
        </el-descriptions-item>
        <el-descriptions-item v-if="sharedB" :label="$t('keyExchange.sharedB')">
          <div class="result-row">
            <span class="mono-text">{{ sharedB }}</span>
            <el-button size="small" @click="copy(sharedB)">{{ $t('common.button.copy') }}</el-button>
          </div>
        </el-descriptions-item>
        <el-descriptions-item v-if="sharedB" :label="$t('keyExchange.match')">
          <el-tag :type="sharedA === sharedB ? 'success' : 'danger'">
            {{ sharedA === sharedB ? $t('keyExchange.matchOk') : $t('keyExchange.matchFail') }}
          </el-tag>
        </el-descriptions-item>
      </el-descriptions>
    </el-card>
  </div>
</template>

<script setup>
import { ref, reactive, watch, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { generateKeyPair, deriveSharedSecret, isFfdheAlgo } from '@/utils/keyExchange.js'

const { t } = useI18n()
const algo = ref('P-256')
const isDh = computed(() => isFfdheAlgo(algo.value))
const loading = ref(false)
const local = reactive({ publicKey: '', privateKey: '' })
const peer = reactive({ publicKey: '', privateKey: '' })
const sharedA = ref('')
const sharedB = ref('')

watch(algo, () => clearAll())

const genPair = () => generateKeyPair(algo.value)

const derive = (priv, pub) => deriveSharedSecret(algo.value, priv, pub)

const genLocal = async () => {
  try {
    const kp = await genPair()
    local.publicKey = kp.publicKeyHex
    local.privateKey = kp.privateKeyHex
    sharedA.value = ''
    sharedB.value = ''
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const genPeer = async () => {
  try {
    const kp = await genPair()
    peer.publicKey = kp.publicKeyHex
    peer.privateKey = kp.privateKeyHex
    sharedA.value = ''
    sharedB.value = ''
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const deriveBoth = async () => {
  if (!local.privateKey || !peer.publicKey) {
    ElMessage.warning(t('keyExchange.needKeys'))
    return
  }
  loading.value = true
  sharedA.value = ''
  sharedB.value = ''
  try {
    sharedA.value = await derive(local.privateKey, peer.publicKey)
    if (peer.privateKey && local.publicKey) {
      sharedB.value = await derive(peer.privateKey, local.publicKey)
    }
    ElMessage.success(t('keyExchange.deriveOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  } finally {
    loading.value = false
  }
}

const clearAll = () => {
  local.publicKey = ''
  local.privateKey = ''
  peer.publicKey = ''
  peer.privateKey = ''
  sharedA.value = ''
  sharedB.value = ''
}

const copy = async (text) => {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('common.message.copySuccess') || '已复制')
  } catch {
    ElMessage.error('复制失败')
  }
}
</script>

<style scoped>
.algo-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}

.algo-group-label {
  min-width: 220px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
}

.dh-note {
  margin-top: 8px;
}
.result-row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  width: 100%;
}
.mono-text {
  font-family: 'SF Mono', Consolas, monospace;
  font-size: 12px;
  word-break: break-all;
  flex: 1;
}
</style>
