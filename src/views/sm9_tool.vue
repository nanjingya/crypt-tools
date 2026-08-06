<template>
  <div class="tool-container">
    <el-alert type="warning" :closable="false" show-icon :title="$t('sm9.disclaimer')" style="margin-bottom: 16px;" />

    <el-tabs v-model="tab" type="border-card">
      <el-tab-pane :label="$t('sm9.tabs.master')" name="master">
        <el-form label-position="top">
          <el-form-item :label="$t('sm9.masterSecret')">
            <el-input v-model="master.secret" class="mono-textarea" />
          </el-form-item>
          <el-form-item>
            <el-button @click="genMasterSecret">{{ $t('sm9.randomMaster') }}</el-button>
            <el-button type="primary" @click="buildMaster">{{ $t('sm9.buildMaster') }}</el-button>
          </el-form-item>
          <el-form-item :label="$t('sm9.masterPublic')">
            <el-input v-model="master.public" type="textarea" :rows="2" class="mono-textarea" readonly />
          </el-form-item>
          <el-form-item :label="$t('sm9.masterEncryptPublic')">
            <el-input v-model="master.encryptPublic" type="textarea" :rows="2" class="mono-textarea" readonly />
          </el-form-item>
        </el-form>
      </el-tab-pane>

      <el-tab-pane :label="$t('sm9.tabs.sign')" name="sign">
        <el-form label-position="top">
          <el-form-item :label="$t('sm9.userId')">
            <el-input v-model="sign.userId" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" @click="deriveSign">{{ $t('sm9.deriveSignKey') }}</el-button>
            <el-button @click="doSign">{{ $t('sm9.signBtn') }}</el-button>
            <el-button type="success" @click="doVerify">{{ $t('sm9.verifyBtn') }}</el-button>
          </el-form-item>
          <el-form-item :label="$t('sm9.userSignKey')">
            <el-input v-model="sign.privateKey" type="textarea" :rows="2" class="mono-textarea" show-password />
          </el-form-item>
          <el-form-item :label="$t('sm9.message')">
            <el-input v-model="sign.message" type="textarea" :rows="2" />
          </el-form-item>
          <el-form-item :label="$t('sm9.signature')">
            <el-input v-model="sign.signatureJson" type="textarea" :rows="4" class="mono-textarea" />
          </el-form-item>
          <el-alert v-if="sign.verifyResult !== null" :type="sign.verifyResult ? 'success' : 'error'"
            :title="sign.verifyResult ? $t('sm9.verifyOk') : $t('sm9.verifyFail')" :closable="false" show-icon />
        </el-form>
      </el-tab-pane>

      <el-tab-pane :label="$t('sm9.tabs.encrypt')" name="encrypt">
        <el-form label-position="top">
          <el-form-item :label="$t('sm9.userId')">
            <el-input v-model="enc.userId" />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" @click="deriveEnc">{{ $t('sm9.deriveEncKey') }}</el-button>
            <el-button @click="doEncrypt">{{ $t('sm9.encryptBtn') }}</el-button>
            <el-button type="success" @click="doDecrypt">{{ $t('sm9.decryptBtn') }}</el-button>
          </el-form-item>
          <el-form-item :label="$t('sm9.userEncKey')">
            <el-input v-model="enc.privateKey" type="textarea" :rows="2" class="mono-textarea" show-password />
          </el-form-item>
          <el-form-item :label="$t('sm9.plaintext')">
            <el-input v-model="enc.plaintext" type="textarea" :rows="2" />
          </el-form-item>
          <el-form-item :label="$t('sm9.ciphertext')">
            <el-input v-model="enc.ciphertext" type="textarea" :rows="4" class="mono-textarea" />
          </el-form-item>
          <el-form-item v-if="enc.decrypted" :label="$t('sm9.decrypted')">
            <el-input v-model="enc.decrypted" type="textarea" :rows="2" readonly />
          </el-form-item>
        </el-form>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import sm9 from '@/utils/sm9.js'

const { t } = useI18n()
const tab = ref('master')

const master = reactive({
  secret: '0130e78459d78545cb54c587e02cf480ce0b66340f319f348a1d5b1f2dc5f401',
  public: '',
  encryptPublic: '',
})

const sign = reactive({
  userId: 'Alice',
  privateKey: '',
  message: 'hello sm9',
  signatureJson: '',
  verifyResult: null,
})

const enc = reactive({
  userId: 'Alice',
  privateKey: '',
  plaintext: 'hello sm9 enc',
  ciphertext: '',
  decrypted: '',
})

const genMasterSecret = () => {
  master.secret = sm9.randomMasterSecretHex()
}

const buildMaster = () => {
  try {
    const m = sm9.createMasterKeyPair(master.secret)
    master.secret = m.masterSecret
    master.public = m.masterPublic
    master.encryptPublic = m.masterEncryptPublic
    ElMessage.success(t('sm9.masterOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const deriveSign = () => {
  try {
    if (!master.secret) throw new Error(t('sm9.needMaster'))
    sign.privateKey = sm9.deriveSignKey(sign.userId, master.secret)
    ElMessage.success(t('sm9.deriveOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doSign = () => {
  try {
    if (!sign.privateKey) deriveSign()
    const sig = sm9.sign(sign.message, sign.userId, sign.privateKey)
    sign.signatureJson = JSON.stringify(sig)
    sign.verifyResult = null
    ElMessage.success(t('sm9.signOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doVerify = () => {
  try {
    if (!master.public) buildMaster()
    const sig = JSON.parse(sign.signatureJson)
    sign.verifyResult = sm9.verify(sign.message, sign.userId, sig, master.public)
  } catch (e) {
    sign.verifyResult = false
    ElMessage.error(e.message || String(e))
  }
}

const deriveEnc = () => {
  try {
    if (!master.secret) throw new Error(t('sm9.needMaster'))
    enc.privateKey = sm9.deriveEncryptKey(enc.userId, master.secret)
    ElMessage.success(t('sm9.deriveOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doEncrypt = () => {
  try {
    if (!master.encryptPublic) buildMaster()
    enc.ciphertext = sm9.encrypt(enc.plaintext, enc.userId, master.encryptPublic)
    enc.decrypted = ''
    ElMessage.success(t('sm9.encryptOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

const doDecrypt = () => {
  try {
    if (!enc.privateKey) deriveEnc()
    enc.decrypted = sm9.decrypt(enc.ciphertext, enc.userId, enc.privateKey)
    ElMessage.success(t('sm9.decryptOk'))
  } catch (e) {
    ElMessage.error(e.message || String(e))
  }
}

buildMaster()
</script>

<style scoped>
.mono-textarea :deep(textarea),
.mono-textarea :deep(input) {
  font-family: 'Courier New', Courier, monospace;
  font-size: 12px;
}
</style>
