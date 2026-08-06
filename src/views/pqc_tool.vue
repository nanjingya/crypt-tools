<template>
  <div class="tool-container">
    <el-alert type="warning" :closable="false" show-icon :title="$t('pqc.disclaimer')" style="margin-bottom: 16px;" />

    <el-tabs v-model="activeTab" type="border-card">
      <!-- ML-KEM -->
      <el-tab-pane :label="$t('pqc.tabs.kem')" name="kem">
        <el-card class="settings-card">
          <template #header><div class="card-header"><span>{{ $t('pqc.kem.header') }}</span></div></template>
          <el-form label-position="top">
            <el-form-item>
              <el-button type="primary" @click="genKem">{{ $t('pqc.kem.genBtn') }}</el-button>
              <el-button @click="doEncapsulate">{{ $t('pqc.kem.encBtn') }}</el-button>
              <el-button type="success" @click="doDecapsulate">{{ $t('pqc.kem.decBtn') }}</el-button>
              <el-button @click="clearKem">{{ $t('common.button.clear') }}</el-button>
            </el-form-item>
            <el-form-item :label="$t('pqc.publicKey')">
              <el-input v-model="kem.publicKeyHex" type="textarea" :rows="3" class="mono-textarea" />
            </el-form-item>
            <el-form-item :label="$t('pqc.secretKey')">
              <el-input v-model="kem.secretKeyHex" type="textarea" :rows="3" class="mono-textarea" show-password />
            </el-form-item>
            <el-form-item :label="$t('pqc.kem.cipherText')">
              <el-input v-model="kem.cipherTextHex" type="textarea" :rows="3" class="mono-textarea" />
            </el-form-item>
            <el-form-item v-if="kem.sharedEnc" :label="$t('pqc.kem.sharedEnc')">
              <span class="mono-text">{{ kem.sharedEnc }}</span>
            </el-form-item>
            <el-form-item v-if="kem.sharedDec" :label="$t('pqc.kem.sharedDec')">
              <span class="mono-text">{{ kem.sharedDec }}</span>
              <el-tag :type="kem.sharedEnc === kem.sharedDec ? 'success' : 'danger'" style="margin-left: 8px;">
                {{ kem.sharedEnc === kem.sharedDec ? $t('pqc.matchOk') : $t('pqc.matchFail') }}
              </el-tag>
            </el-form-item>
          </el-form>
        </el-card>
      </el-tab-pane>

      <!-- ML-DSA -->
      <el-tab-pane :label="$t('pqc.tabs.dsa')" name="dsa">
        <el-card class="settings-card">
          <template #header><div class="card-header"><span>{{ $t('pqc.dsa.header') }}</span></div></template>
          <el-form label-position="top">
            <el-form-item>
              <el-button type="primary" @click="genDsa">{{ $t('pqc.dsa.genBtn') }}</el-button>
              <el-button @click="doSign">{{ $t('pqc.dsa.signBtn') }}</el-button>
              <el-button type="success" @click="doVerify">{{ $t('pqc.dsa.verifyBtn') }}</el-button>
              <el-button @click="clearDsa">{{ $t('common.button.clear') }}</el-button>
            </el-form-item>
            <el-form-item :label="$t('pqc.message')">
              <el-input v-model="dsa.message" type="textarea" :rows="3" />
            </el-form-item>
            <el-form-item :label="$t('pqc.publicKey')">
              <el-input v-model="dsa.publicKeyHex" type="textarea" :rows="3" class="mono-textarea" />
            </el-form-item>
            <el-form-item :label="$t('pqc.secretKey')">
              <el-input v-model="dsa.secretKeyHex" type="textarea" :rows="3" class="mono-textarea" show-password />
            </el-form-item>
            <el-form-item :label="$t('pqc.dsa.signature')">
              <el-input v-model="dsa.signatureHex" type="textarea" :rows="4" class="mono-textarea" />
            </el-form-item>
            <el-alert v-if="dsa.verifyResult !== null" :type="dsa.verifyResult ? 'success' : 'error'"
              :title="dsa.verifyResult ? $t('pqc.dsa.verifyOk') : $t('pqc.dsa.verifyFail')" :closable="false" show-icon />
          </el-form>
        </el-card>
      </el-tab-pane>

      <!-- Hybrid -->
      <el-tab-pane :label="$t('pqc.tabs.hybrid')" name="hybrid">
        <el-card class="settings-card">
          <template #header><div class="card-header"><span>{{ $t('pqc.hybrid.header') }}</span></div></template>
          <el-alert type="info" :closable="false" show-icon :title="$t('pqc.hybrid.tip')" style="margin-bottom: 12px;" />
          <el-button type="primary" :loading="hybrid.loadingX" @click="runHybridX">{{ $t('pqc.hybrid.runX25519') }}</el-button>
          <el-button type="success" :loading="hybrid.loadingSm2" @click="runHybridSm2">{{ $t('pqc.hybrid.runSm2') }}</el-button>
          <el-descriptions v-if="hybrid.result" :column="1" border style="margin-top: 16px;">
            <el-descriptions-item :label="$t('pqc.hybrid.mode')">{{ hybrid.result.mode }}</el-descriptions-item>
            <el-descriptions-item :label="$t('pqc.match')">
              <el-tag :type="hybrid.result.match ? 'success' : 'danger'">
                {{ hybrid.result.match ? $t('pqc.matchOk') : $t('pqc.matchFail') }}
              </el-tag>
            </el-descriptions-item>
            <el-descriptions-item :label="$t('pqc.hybrid.session')">
              <span class="mono-text">{{ hybrid.result.sessionHex }}</span>
            </el-descriptions-item>
          </el-descriptions>
        </el-card>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import {
  mlKemKeygen,
  mlKemEncapsulate,
  mlKemDecapsulate,
  mlDsaKeygen,
  mlDsaSign,
  mlDsaVerify,
  hybridX25519MlKemDemo,
  hybridSm2MlKemDemo,
} from '@/utils/pqc.js'

const { t } = useI18n()
const activeTab = ref('kem')

const kem = reactive({
  publicKeyHex: '',
  secretKeyHex: '',
  cipherTextHex: '',
  sharedEnc: '',
  sharedDec: '',
})

const dsa = reactive({
  message: 'hello ML-DSA',
  publicKeyHex: '',
  secretKeyHex: '',
  signatureHex: '',
  verifyResult: null,
})

const hybrid = reactive({
  loadingX: false,
  loadingSm2: false,
  result: null,
})

const genKem = () => {
  try {
    const k = mlKemKeygen()
    kem.publicKeyHex = k.publicKeyHex
    kem.secretKeyHex = k.secretKeyHex
    kem.cipherTextHex = ''
    kem.sharedEnc = ''
    kem.sharedDec = ''
    ElMessage.success(t('pqc.kem.genOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doEncapsulate = () => {
  try {
    if (!kem.publicKeyHex) throw new Error(t('pqc.needPublic'))
    const r = mlKemEncapsulate(kem.publicKeyHex)
    kem.cipherTextHex = r.cipherTextHex
    kem.sharedEnc = r.sharedSecretHex
    kem.sharedDec = ''
    ElMessage.success(t('pqc.kem.encOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doDecapsulate = () => {
  try {
    if (!kem.cipherTextHex || !kem.secretKeyHex) throw new Error(t('pqc.needKeys'))
    kem.sharedDec = mlKemDecapsulate(kem.cipherTextHex, kem.secretKeyHex)
    ElMessage.success(t('pqc.kem.decOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const clearKem = () => {
  Object.assign(kem, { publicKeyHex: '', secretKeyHex: '', cipherTextHex: '', sharedEnc: '', sharedDec: '' })
}

const genDsa = () => {
  try {
    const k = mlDsaKeygen()
    dsa.publicKeyHex = k.publicKeyHex
    dsa.secretKeyHex = k.secretKeyHex
    dsa.signatureHex = ''
    dsa.verifyResult = null
    ElMessage.success(t('pqc.dsa.genOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doSign = () => {
  try {
    if (!dsa.secretKeyHex) throw new Error(t('pqc.needSecret'))
    dsa.signatureHex = mlDsaSign(dsa.message, dsa.secretKeyHex)
    dsa.verifyResult = null
    ElMessage.success(t('pqc.dsa.signOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doVerify = () => {
  try {
    if (!dsa.publicKeyHex || !dsa.signatureHex) throw new Error(t('pqc.needKeys'))
    dsa.verifyResult = mlDsaVerify(dsa.message, dsa.signatureHex, dsa.publicKeyHex)
  } catch (e) {
    dsa.verifyResult = false
    ElMessage.error(e.message || String(e))
  }
}

const clearDsa = () => {
  Object.assign(dsa, { message: 'hello ML-DSA', publicKeyHex: '', secretKeyHex: '', signatureHex: '', verifyResult: null })
}

const runHybridX = async () => {
  hybrid.loadingX = true
  try {
    const r = await hybridX25519MlKemDemo()
    hybrid.result = { ...r, mode: 'X25519 + ML-KEM-768' }
    ElMessage.success(t('pqc.hybrid.ok'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  } finally {
    hybrid.loadingX = false
  }
}

const runHybridSm2 = async () => {
  hybrid.loadingSm2 = true
  try {
    const r = await hybridSm2MlKemDemo()
    hybrid.result = { ...r, mode: 'SM2 ECDH + ML-KEM-768' }
    ElMessage.success(t('pqc.hybrid.ok'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  } finally {
    hybrid.loadingSm2 = false
  }
}
</script>

<style scoped>
.settings-card { margin-top: 8px; }
.mono-textarea :deep(textarea),
.mono-text {
  font-family: 'Courier New', Courier, monospace;
  font-size: 12px;
  word-break: break-all;
}
</style>
