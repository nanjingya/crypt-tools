<template>
  <div class="tool-container">
    <el-alert class="tool-tips" type="info" :closable="false" show-icon>
      <template #title>{{ $t('pqc_cert.tips_title') }}</template>
      <ul class="tool-tips-list">
        <li>{{ $t('pqc_cert.tips_1') }}</li>
        <li>{{ $t('pqc_cert.tips_2') }}</li>
        <li>{{ $t('pqc_cert.tips_3') }}</li>
      </ul>
    </el-alert>

    <el-tabs v-model="activeTab" type="border-card">
      <!-- ====== Tab 1: 抗量子证书 / CSR 生成 ====== -->
      <el-tab-pane :label="$t('pqc_cert.tab_generate')" name="generate">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header">
              <span>{{ $t('pqc_cert.config_title') }}</span>
            </div>
          </template>

          <el-form :model="form" label-width="150px" class="cert-form">
            <el-form-item :label="$t('pqc_cert.output_mode')">
              <el-radio-group v-model="form.outputMode">
                <el-radio value="both">{{ $t('pqc_cert.output_both') }}</el-radio>
                <el-radio value="cert">{{ $t('pqc_cert.output_cert') }}</el-radio>
                <el-radio value="csr">{{ $t('pqc_cert.output_csr') }}</el-radio>
              </el-radio-group>
            </el-form-item>

            <el-divider content-position="left">
              <span class="section-label">{{ $t('pqc_cert.section_algo') }}</span>
            </el-divider>

            <el-form-item :label="$t('pqc_cert.shape')">
              <el-radio-group v-model="form.shape">
                <el-radio value="pure">{{ $t('pqc_cert.shape_pure') }}</el-radio>
                <el-radio value="hybrid">{{ $t('pqc_cert.shape_hybrid') }}</el-radio>
              </el-radio-group>
            </el-form-item>

            <el-form-item :label="$t('pqc_cert.pqc_sig_family')">
              <el-radio-group v-model="form.signatureFamily" @change="onFamilyChange">
                <el-radio v-for="(cfg, key) in PQC_SIGN_PROFILES" :key="key" :value="key">
                  {{ cfg.label }}
                </el-radio>
              </el-radio-group>
            </el-form-item>

            <el-form-item :label="$t('pqc_cert.pqc_sig_param')">
              <el-select v-model="form.signatureParam" style="width: 320px">
                <el-option
                  v-for="opt in currentSignParams"
                  :key="opt.value"
                  :label="`${opt.label} (${opt.oid})`"
                  :value="opt.value"
                />
              </el-select>
            </el-form-item>

            <template v-if="form.shape === 'hybrid'">
              <el-form-item :label="$t('pqc_cert.traditional_algo')">
                <el-radio-group v-model="form.traditional">
                  <el-radio value="sm2">SM2-256 (SM2withSM3)</el-radio>
                  <el-radio value="rsa">RSA-2048</el-radio>
                </el-radio-group>
              </el-form-item>

              <el-form-item v-if="form.traditional === 'rsa'" :label="$t('pqc_cert.rsa_sig')">
                <el-radio-group v-model="form.rsaSignature">
                  <el-radio value="SHA256WithRSA">SHA256WithRSA</el-radio>
                  <el-radio value="SHA1WithRSA">SHA1WithRSA</el-radio>
                </el-radio-group>
              </el-form-item>
            </template>

            <el-form-item :label="$t('pqc_cert.cert_mode')">
              <el-radio-group v-model="form.certificate">
                <el-radio value="single">{{ $t('pqc_cert.cert_single') }}</el-radio>
                <el-radio value="double">{{ $t('pqc_cert.cert_double') }}</el-radio>
              </el-radio-group>
            </el-form-item>

            <el-form-item v-if="form.certificate === 'double'" :label="$t('pqc_cert.mlkem_param')">
              <el-select v-model="form.mlkem" style="width: 320px">
                <el-option
                  v-for="opt in PQC_KEM_PROFILES"
                  :key="opt.value"
                  :label="`${opt.label} (${opt.oid})`"
                  :value="opt.value"
                />
              </el-select>
            </el-form-item>

            <el-divider content-position="left">
              <span class="section-label">{{ $t('pqc_cert.section_subject') }}</span>
            </el-divider>

            <div class="dn-grid">
              <el-form-item label="CN">
                <el-input v-model="form.subject.CN" placeholder="pqc.example.com" />
              </el-form-item>
              <el-form-item label="C">
                <el-input v-model="form.subject.C" placeholder="CN" maxlength="2" />
              </el-form-item>
              <el-form-item label="O">
                <el-input v-model="form.subject.O" placeholder="Organization" />
              </el-form-item>
              <el-form-item label="OU">
                <el-input v-model="form.subject.OU" placeholder="Unit" />
              </el-form-item>
              <el-form-item label="ST">
                <el-input v-model="form.subject.ST" placeholder="Province / State" />
              </el-form-item>
              <el-form-item label="L">
                <el-input v-model="form.subject.L" placeholder="City / Locality" />
              </el-form-item>
            </div>

            <template v-if="form.outputMode !== 'csr'">
              <el-divider content-position="left">
                <span class="section-label">{{ $t('pqc_cert.section_cert_opts') }}</span>
              </el-divider>

              <el-form-item :label="$t('pqc_cert.validity_days')">
                <el-radio-group v-model="form.days">
                  <el-radio :value="30">30</el-radio>
                  <el-radio :value="90">90</el-radio>
                  <el-radio :value="365">365</el-radio>
                  <el-radio :value="3650">3650</el-radio>
                </el-radio-group>
              </el-form-item>

              <el-form-item :label="$t('pqc_cert.is_ca')">
                <el-switch v-model="form.isCA" />
              </el-form-item>
            </template>

            <el-form-item :label="$t('pqc_cert.san')">
              <el-input
                v-model="form.san"
                placeholder="example.com, *.example.com, 127.0.0.1"
              />
            </el-form-item>

            <el-form-item>
              <el-button type="primary" :loading="generating" @click="onGenerate">
                {{ $t('pqc_cert.btn_generate') }}
              </el-button>
              <el-button @click="onReset">{{ $t('pqc_cert.btn_reset') }}</el-button>
            </el-form-item>
          </el-form>
        </el-card>

        <!-- ====== 生成结果 ====== -->
        <template v-if="result">
          <el-alert
            :type="result.verification.allValid ? 'success' : 'error'"
            :closable="false"
            show-icon
            class="result-banner"
          >
            <template #title>
              {{ result.verification.allValid ? $t('pqc_cert.verify_ok') : $t('pqc_cert.verify_fail') }}
              （{{ result.summary.elapsedMs }} ms）
            </template>
            <div class="verify-summary">
              <span>{{ $t('pqc_cert.summary_shape') }}: {{ result.summary.shape === 'hybrid' ? $t('pqc_cert.shape_hybrid') : $t('pqc_cert.shape_pure') }}</span>
              <span>{{ $t('pqc_cert.summary_pqc') }}: {{ result.summary.pqcAlgorithm }}</span>
              <span v-if="result.summary.traditionalAlgorithm">{{ $t('pqc_cert.summary_trad') }}: {{ result.summary.traditionalAlgorithm }}</span>
              <span v-if="result.summary.mlkemAlgorithm">{{ $t('pqc_cert.summary_kem') }}: {{ result.summary.mlkemAlgorithm }}</span>
            </div>
          </el-alert>

          <!-- X.509 证书 -->
          <el-card v-if="result.certPem" class="result-card">
            <template #header>
              <div class="card-header">
                <span>{{ $t('pqc_cert.cert_pem_title') }}</span>
                <div class="card-actions">
                  <el-button size="small" @click="copyText(result.certPem)">{{ $t('pqc_cert.copy') }}</el-button>
                  <el-button size="small" @click="downloadText('pqc-cert.crt', result.certPem)">{{ $t('pqc_cert.download') }}</el-button>
                  <el-button size="small" type="primary" plain @click="openInParse(result.certPem)">
                    {{ $t('pqc_cert.open_in_parse') }}
                  </el-button>
                </div>
              </div>
            </template>
            <el-input :model-value="result.certPem" type="textarea" :rows="8" readonly class="mono-area" />
          </el-card>

          <!-- PKCS#10 CSR -->
          <el-card v-if="result.csrPem" class="result-card">
            <template #header>
              <div class="card-header">
                <span>{{ $t('pqc_cert.csr_pem_title') }}</span>
                <div class="card-actions">
                  <el-button size="small" @click="copyText(result.csrPem)">{{ $t('pqc_cert.copy') }}</el-button>
                  <el-button size="small" @click="downloadText('pqc-request.csr', result.csrPem)">{{ $t('pqc_cert.download') }}</el-button>
                  <el-button size="small" type="primary" plain @click="openInParse(result.csrPem)">
                    {{ $t('pqc_cert.open_in_parse') }}
                  </el-button>
                </div>
              </div>
            </template>
            <el-input :model-value="result.csrPem" type="textarea" :rows="8" readonly class="mono-area" />
          </el-card>

          <!-- 密钥详情（默认折叠，防止私钥泄露） -->
          <el-card class="result-card">
            <el-collapse v-model="openKeyPanels">
              <el-collapse-item :title="`${$t('pqc_cert.key_pqc_sign')} — ${result.keys.pqcSign.algorithm} (PK ${result.keys.pqcSign.publicKeyBytes}B / SK ${result.keys.pqcSign.privateKeyBytes}B)`" name="pqc">
                <div class="key-pair-block">
                  <div class="key-row-head">
                    <span>{{ $t('pqc_cert.public_key_pem') }}</span>
                    <div>
                      <el-button size="small" @click="copyText(result.keys.pqcSign.publicKeyPem)">{{ $t('pqc_cert.copy') }}</el-button>
                      <el-button size="small" @click="downloadText('pqc-sign-pub.pem', result.keys.pqcSign.publicKeyPem)">{{ $t('pqc_cert.download') }}</el-button>
                    </div>
                  </div>
                  <el-input :model-value="result.keys.pqcSign.publicKeyPem" type="textarea" :rows="5" readonly class="mono-area" />

                  <div class="key-row-head" style="margin-top: 12px">
                    <span>{{ $t('pqc_cert.private_key_pem') }}</span>
                    <div>
                      <el-button size="small" @click="copyText(result.keys.pqcSign.privateKeyPem)">{{ $t('pqc_cert.copy') }}</el-button>
                      <el-button size="small" @click="downloadText('pqc-sign-priv.pem', result.keys.pqcSign.privateKeyPem)">{{ $t('pqc_cert.download') }}</el-button>
                    </div>
                  </div>
                  <el-input :model-value="result.keys.pqcSign.privateKeyPem" type="textarea" :rows="5" readonly class="mono-area" />
                </div>
              </el-collapse-item>

              <el-collapse-item
                v-if="result.keys.traditional"
                :title="`${$t('pqc_cert.key_traditional')} — ${result.keys.traditional.algorithm}`"
                name="trad"
              >
                <div class="key-pair-block">
                  <div class="key-row-head">
                    <span>{{ $t('pqc_cert.public_key_pem') }}</span>
                    <div>
                      <el-button size="small" @click="copyText(result.keys.traditional.publicKeyPem)">{{ $t('pqc_cert.copy') }}</el-button>
                      <el-button size="small" @click="downloadText('trad-pub.pem', result.keys.traditional.publicKeyPem)">{{ $t('pqc_cert.download') }}</el-button>
                    </div>
                  </div>
                  <el-input :model-value="result.keys.traditional.publicKeyPem" type="textarea" :rows="4" readonly class="mono-area" />

                  <div class="key-row-head" style="margin-top: 12px">
                    <span>{{ $t('pqc_cert.private_key_pem') }}</span>
                    <div>
                      <el-button size="small" @click="copyText(result.keys.traditional.privateKeyPem)">{{ $t('pqc_cert.copy') }}</el-button>
                      <el-button size="small" @click="downloadText('trad-priv.pem', result.keys.traditional.privateKeyPem)">{{ $t('pqc_cert.download') }}</el-button>
                    </div>
                  </div>
                  <el-input :model-value="result.keys.traditional.privateKeyPem" type="textarea" :rows="5" readonly class="mono-area" />
                </div>
              </el-collapse-item>

              <el-collapse-item
                v-if="result.keys.mlkem"
                :title="`${$t('pqc_cert.key_mlkem')} — ${result.keys.mlkem.algorithm} (PK ${result.keys.mlkem.publicKeyBytes}B / SK ${result.keys.mlkem.privateKeyBytes}B)`"
                name="kem"
              >
                <div class="key-pair-block">
                  <div class="key-row-head">
                    <span>{{ $t('pqc_cert.public_key_pem') }}</span>
                    <div>
                      <el-button size="small" @click="copyText(result.keys.mlkem.publicKeyPem)">{{ $t('pqc_cert.copy') }}</el-button>
                      <el-button size="small" @click="downloadText('mlkem-pub.pem', result.keys.mlkem.publicKeyPem)">{{ $t('pqc_cert.download') }}</el-button>
                    </div>
                  </div>
                  <el-input :model-value="result.keys.mlkem.publicKeyPem" type="textarea" :rows="5" readonly class="mono-area" />

                  <div class="key-row-head" style="margin-top: 12px">
                    <span>{{ $t('pqc_cert.private_key_pem') }}</span>
                    <div>
                      <el-button size="small" @click="copyText(result.keys.mlkem.privateKeyPem)">{{ $t('pqc_cert.copy') }}</el-button>
                      <el-button size="small" @click="downloadText('mlkem-priv.pem', result.keys.mlkem.privateKeyPem)">{{ $t('pqc_cert.download') }}</el-button>
                    </div>
                  </div>
                  <el-input :model-value="result.keys.mlkem.privateKeyPem" type="textarea" :rows="5" readonly class="mono-area" />
                </div>
              </el-collapse-item>
            </el-collapse>
          </el-card>
        </template>
      </el-tab-pane>

      <!-- ====== Tab 2: 抗量子证书 / CSR 验签 ====== -->
      <el-tab-pane :label="$t('pqc_cert.tab_verify')" name="verify">
        <el-card class="settings-card">
          <template #header>
            <div class="card-header">
              <span>{{ $t('pqc_cert.verify_title') }}</span>
            </div>
          </template>
          <el-input
            v-model="verifyPemInput"
            type="textarea"
            :rows="10"
            :placeholder="$t('pqc_cert.verify_placeholder')"
            class="mono-area"
          />
          <div style="margin-top: 14px; display: flex; gap: 10px;">
            <el-button type="primary" @click="onVerifyPem">{{ $t('pqc_cert.btn_verify') }}</el-button>
            <el-button @click="verifyPemInput = ''; verifyOutput = null">{{ $t('pqc_cert.btn_clear') }}</el-button>
          </div>

          <el-alert
            v-if="verifyOutput"
            :type="verifyOutput.valid ? 'success' : 'error'"
            :closable="false"
            show-icon
            style="margin-top: 16px"
          >
            <template #title>
              {{ verifyOutput.valid ? $t('pqc_cert.verify_ok') : $t('pqc_cert.verify_fail') }}
              ({{ verifyOutput.kind }})
            </template>
            <div class="verify-summary">
              <span>{{ $t('pqc_cert.verify_outer') }}: {{ verifyOutput.outer.algorithm }} — {{ verifyOutput.outer.valid ? 'PASS' : 'FAIL' }}</span>
              <span v-if="verifyOutput.pqc">{{ $t('pqc_cert.verify_inner_pqc') }}: {{ verifyOutput.pqc.algorithm }} — {{ verifyOutput.pqc.valid ? 'PASS' : 'FAIL' }}</span>
              <span v-if="verifyOutput.hasProtectionKey">{{ $t('pqc_cert.verify_has_kem') }}</span>
            </div>
          </el-alert>
        </el-card>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import {
  PQC_SIGN_PROFILES,
  PQC_KEM_PROFILES,
  generatePqcCertBundle,
  verifyPqcCsrPem,
  verifyPqcCertPem
} from '@/utils/pqcCert'
import { downloadText } from '@/utils/certParseHelpers'

const router = useRouter()
const { t } = useI18n()

const activeTab = ref('generate')
const generating = ref(false)
const result = ref(null)
const openKeyPanels = ref([])

const defaultForm = () => ({
  outputMode: 'both',
  shape: 'hybrid',
  signatureFamily: 'mldsa',
  signatureParam: '65',
  traditional: 'sm2',
  rsaSignature: 'SHA256WithRSA',
  certificate: 'single',
  mlkem: '768',
  subject: {
    CN: 'pqc.example.com',
    O: 'Crypt Tools Lab',
    OU: 'PQC',
    C: 'CN',
    ST: '',
    L: ''
  },
  days: 365,
  isCA: false,
  san: ''
})

const form = ref(defaultForm())

const currentSignParams = computed(() => {
  return PQC_SIGN_PROFILES[form.value.signatureFamily]?.params || []
})

const onFamilyChange = (family) => {
  const cfg = PQC_SIGN_PROFILES[family]
  if (cfg) form.value.signatureParam = cfg.defaultParam
}

const onReset = () => {
  form.value = defaultForm()
  result.value = null
}

const onGenerate = () => {
  generating.value = true
  // 让出一次渲染帧，避免 RSA-2048 或 SLH-DSA 生成时按钮加载态来不及显示
  setTimeout(async () => {
    try {
      const res = await generatePqcCertBundle({
        outputMode: form.value.outputMode,
        shape: form.value.shape,
        signatureFamily: form.value.signatureFamily,
        signatureParam: form.value.signatureParam,
        traditional: form.value.traditional,
        rsaSignature: form.value.rsaSignature,
        certificate: form.value.certificate,
        mlkem: form.value.mlkem,
        subject: { ...form.value.subject },
        days: form.value.days,
        isCA: form.value.isCA,
        san: form.value.san
      })
      result.value = res
      openKeyPanels.value = []
      ElMessage.success(t('pqc_cert.msg_generated'))
    } catch (err) {
      ElMessage.error(err?.message || String(err))
    } finally {
      generating.value = false
    }
  }, 30)
}

const copyText = async (text) => {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('pqc_cert.msg_copied'))
  } catch {
    ElMessage.error(t('pqc_cert.msg_copy_fail'))
  }
}

const openInParse = (pem) => {
  if (!pem) return
  sessionStorage.setItem('cert-parse-input', pem)
  router.push('/cert_parse')
}

// ====== Tab 2: 验签 ======
const verifyPemInput = ref('')
const verifyOutput = ref(null)

const onVerifyPem = async () => {
  const raw = verifyPemInput.value.trim()
  if (!raw) {
    ElMessage.warning(t('pqc_cert.msg_input_pem'))
    return
  }
  try {
    if (raw.includes('CERTIFICATE REQUEST')) {
      const r = await verifyPqcCsrPem(raw)
      verifyOutput.value = { ...r, kind: 'PKCS#10 CSR' }
    } else if (raw.includes('BEGIN CERTIFICATE')) {
      const r = await verifyPqcCertPem(raw)
      verifyOutput.value = { ...r, kind: 'X.509 v3 Certificate' }
    } else {
      // 尝试按 CSR 解析，失败则按 Cert 解析
      try {
        const r = await verifyPqcCsrPem(raw)
        verifyOutput.value = { ...r, kind: 'PKCS#10 CSR' }
      } catch {
        const r = await verifyPqcCertPem(raw)
        verifyOutput.value = { ...r, kind: 'X.509 v3 Certificate' }
      }
    }
  } catch (err) {
    verifyOutput.value = null
    ElMessage.error(err?.message || String(err))
  }
}
</script>

<style scoped>
.settings-card,
.result-card {
  margin-bottom: 16px;
}

.result-banner {
  margin-bottom: 16px;
}

.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.card-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.dn-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 0 16px;
}

.verify-summary {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  font-size: 13px;
  margin-top: 4px;
}

.key-row-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 6px;
  font-size: 13px;
  font-weight: 500;
}

.mono-area :deep(textarea) {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.5;
}
</style>
