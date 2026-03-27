
<template>
    <div class="container">
        <div class="title">{{ $t("cert_tool.title") }}</div>
        <el-tabs type="border-card">
            <el-tab-pane :label='$t("cert_tool.sm2SelfSign.title")'>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.sm2SelfSign.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="sm2Form" label-width="auto" style="max-width: 780px">
                        <el-form-item label="CommonName：" style="position: relative;">
                            <el-input v-model="sm2Form.commonName" />
                            <el-button type='primary' link @click="sm2OptionsFlag = !sm2OptionsFlag" class="moreOptions">More Subject Options</el-button>
                        </el-form-item>
                        <div v-if="sm2OptionsFlag">
                            <el-form-item label="Organization：">
                                <el-input v-model="sm2Form.organization"  />
                            </el-form-item>
                            <el-form-item label="OrganizationUnit：">
                                <el-input v-model="sm2Form.organizationUnit"  />
                            </el-form-item>
                            <el-form-item label="Country：">
                                <el-input v-model="sm2Form.country"  />
                            </el-form-item>
                            <el-form-item label="State：">
                                <el-input v-model="sm2Form.state"  />
                            </el-form-item>
                            <el-form-item label="Locality：">
                                <el-input v-model="sm2Form.locality"  />
                            </el-form-item>
                            <el-form-item label="Street：">
                                <el-input v-model="sm2Form.street"  />
                            </el-form-item>
                        </div>
                        <el-form-item label="Days：">
                            <el-radio-group v-model="sm2Form.days">
                                <el-radio :value="30">30</el-radio>
                                <el-radio :value="90">90</el-radio>
                                <el-radio :value="180">180</el-radio>
                                <el-radio :value="365">365</el-radio>
                                <el-radio :value="3650">3650</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item label="KeyUsage：">
                            <el-checkbox-group v-model="sm2Form.keyUsage">
                                <el-checkbox value="digitalSignature" name="digitalSignature">DigitalSignature</el-checkbox>
                                <el-checkbox value="keyEncipherment" name="keyEncipherment">KeyEncipherment</el-checkbox>
                                <el-checkbox value="dataEncipherment" name="dataEncipherment">DataEncipherment</el-checkbox>
                                <el-checkbox value="keyAgreement" name="keyAgreement">KeyAgreement</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="ExtendedKeyUsage：">
                            <el-checkbox-group v-model="sm2Form.extendedKeyUsage">
                                <el-checkbox value="1.3.6.1.5.5.7.3.1" name="ServerAuth">ServerAuth</el-checkbox>
                                <el-checkbox value="1.3.6.1.5.5.7.3.2" name="ClientAuth">ClientAuth</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="SignAsCA：">
                            <el-checkbox v-model="sm2Form.isCA" label="SignAsCA" size="large" />
                        </el-form-item>
                        <el-form-item label="SubjectAltNames">
                            <el-input v-model="sm2Form.subjectAltNames" type="textarea" placeholder="your-domain.com*.your-domain.com" />
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="generateSM2SelfSignCert" >{{ $t("cert_tool.sm2SelfSign.generateButton") }}</el-button>
                            </div>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.sm2SelfSign.generatedResult") }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label='$t("cert_tool.generateKeyPair.certificate")'>
                            <CopyTextarea v-model="sm2Certificate"  placeholder=""  type="textarea" :rows="8" readonly>
                            </CopyTextarea>
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.publicKey")'>
                            <CopyTextarea v-model="sm2PublicKey" placeholder="" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.privateKey")'>
                            <CopyTextarea v-model="sm2PrivateKey"  placeholder=""  type="textarea" :rows="5" readonly>
                            </CopyTextarea>
                        </el-form-item>
                        <el-form-item label="Certificate Info">
                            <el-descriptions :column="2" border>
                                <el-descriptions-item label="Serial Number">{{ sm2CertInfo.serialNumber }}</el-descriptions-item>
                                <el-descriptions-item label="Algorithm">SM2withSM3</el-descriptions-item>
                                <el-descriptions-item label="Not Before">{{ sm2CertInfo.notBefore }}</el-descriptions-item>
                                <el-descriptions-item label="Not After">{{ sm2CertInfo.notAfter }}</el-descriptions-item>
                                <el-descriptions-item label="Public Key (Hex)" :span="2">
                                    <el-input v-model="sm2CertInfo.publicKeyHex" readonly size="small" />
                                </el-descriptions-item>
                            </el-descriptions>
                        </el-form-item>
                    </el-form>
                </el-card>
            </el-tab-pane>
            <el-tab-pane :label="$t('cert_tool.generateKeyPair.title')">
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="form" label-width="auto" style="max-width: 780px">
                        <el-form-item label="Algorithm：">                        
                            <el-select v-model="form.alg" placeholder="Select" size="large">
                                <el-option v-for="item in algList" :key="item.value" :label="item.label" :value="item.value" />
                            </el-select>
                        </el-form-item>
                        <el-form-item label="CommonName：" style="position: relative;">
                            <el-input v-model="form.commonName" />
                            <el-button type='primary' link @click="optionsFlag = !optionsFlag" class="moreOptions">More Subject Options</el-button>
                        </el-form-item>
                        <div v-if="optionsFlag">
                            <el-form-item label="Organization：">
                                <el-input v-model="form.organization"  />
                            </el-form-item>
                            <el-form-item label="OrganizationUint：">
                                <el-input v-model="form.organizationUint"  />
                            </el-form-item>
                            <el-form-item label="Country：">
                                <el-input v-model="form.country"  />
                            </el-form-item>
                            <el-form-item label="State：">
                                <el-input v-model="form.state"  />
                            </el-form-item>
                            <el-form-item label="Locality：">
                                <el-input v-model="form.locality"  />
                            </el-form-item>
                            <el-form-item label="Street：">
                                <el-input v-model="form.street"  />
                            </el-form-item>
                        </div>
                        <el-form-item label="Days：">
                            <el-radio-group v-model="form.days">
                                <el-radio value="30">30</el-radio>
                                <el-radio value="90">90</el-radio>
                                <el-radio value="180">180</el-radio>
                                <el-radio value="365">365</el-radio>
                                <el-radio value="3650">3650</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item label="KeyUsage：">
                            <el-checkbox-group v-model="form.keyUsage">
                                <el-checkbox v-for="item in KeyUsageList" :value="item.value" :name="item.label" name="KeyUsage">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="ExtendedKeyUsage：">
                            <el-checkbox-group v-model="form.extendedKeyUsage">
                                <el-checkbox v-for="item in extendedKeyUsageList" :value="item.value" :name="item.label">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="SignAsCA：">
                            <el-checkbox v-model="form.signAsCA" label="SignAsCA" size="large" />
                        </el-form-item>
                        <el-form-item label="SubjectAltNames">
                            <el-input v-model="form.subjectAltNames" type="textarea" placeholder="your-domain.com*.your-domain.com" />
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="generateKeyPair" >{{ $t("cert_tool.generateKeyPair.GeneratekeyPairs") }}</el-button>
                                <el-button type="primary" class="generate-btn" @click="generateCsr" >{{ $t("cert_tool.generateKeyPair.GenerateCSR") }}</el-button>
                                <el-button type="primary" class="generate-btn" @click="generateSelfSign" >{{ $t("cert_tool.generateKeyPair.SelfSignedCertificate") }}</el-button>
                                <el-button type="primary" class="generate-btn" @click="generateSelfSignCsr" >{{ $t("cert_tool.generateKeyPair.SelfSignedCertificateCSR") }}</el-button>
                            </div>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.Generatedkey") }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label='$t("cert_tool.generateKeyPair.certificate")' v-if="certFlag">
                            <CopyTextarea v-model="cert"  placeholder=""  type="textarea" :rows="5" readonly>
                            </CopyTextarea>
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.certificateSigningRequest")' v-if="certSignFlag">
                            <CopyTextarea v-model="certificateSigning" placeholder="" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.publicKey")' v-if="publicKeyFlag">
                            <CopyTextarea v-model="generatedPublicKey" placeholder="" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.privateKey")'>
                            <CopyTextarea v-model="generatedPrivateKey"  placeholder=""  type="textarea" :rows="5" readonly>
                            </CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>
            </el-tab-pane>
            <el-tab-pane :label='$t("cert_tool.issueCert.CSRissueCert")'>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="csrForm" label-width="auto" style="max-width: 780px">
                        <el-form-item label="Days：">
                            <el-radio-group v-model="csrForm.days">
                                <el-radio value="30">30</el-radio>
                                <el-radio value="90">90</el-radio>
                                <el-radio value="180">180</el-radio>
                                <el-radio value="365">365</el-radio>
                                <el-radio value="3650">3650</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item label="KeyUsage：">
                            <el-checkbox-group v-model="csrForm.keyUsage">
                                <el-checkbox v-for="item in KeyUsageList" :value="item.value" :name="item.label" name="KeyUsage">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="ExtendedKeyUsage：">
                            <el-checkbox-group v-model="csrForm.extendedKeyUsage">
                                <el-checkbox v-for="item in extendedKeyUsageList" :value="item.value" :name="item.label">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="SignAsCA：">
                            <el-checkbox v-model="csrForm.signAsCA" label="SignAsCA" size="large" />
                        </el-form-item>
                        <el-form-item label="SubjectAltNames">
                            <el-input v-model="csrForm.subjectAltNames" type="textarea" placeholder="your-domain.com*.your-domain.com" />
                        </el-form-item>
                        <el-form-item label="CSR：">
                            <el-input v-model="csrForm.csr" type="textarea" />
                        </el-form-item>
                        <el-form-item label="CA Certificate：">
                            <el-input v-model="csrForm.certCA" type="textarea" />
                        </el-form-item>
                        <el-form-item label="CA PrivateKey：">
                            <el-input v-model="csrForm.privateKeyCA" type="textarea" />
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="sign">{{ $t("cert_tool.issueCert.issueCert") }}</el-button>
                            </div>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.issueCert.issueCert") }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item label="CERTIFICATE:">
                            <CopyTextarea v-model="issueCert"  placeholder=""  type="textarea" :rows="5" readonly>
                            </CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>
            </el-tab-pane>
            <el-tab-pane :label='$t("cert_tool.pulicKeyCSR.pulicKey")'>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="publicForm" label-width="auto" style="max-width: 780px">
                        <el-form-item label="CommonName：" style="position: relative;">
                            <el-input v-model="publicForm.commonName" />
                            <el-button type='primary' link @click="optionsFlag = !optionsFlag" class="moreOptions">More Subject Options</el-button>
                        </el-form-item>
                        <div v-if="optionsFlag">
                            <el-form-item label="Organization：">
                                <el-input v-model="publicForm.organization"  />
                            </el-form-item>
                            <el-form-item label="OrganizationUint：">
                                <el-input v-model="publicForm.organizationUint"  />
                            </el-form-item>
                            <el-form-item label="Country：">
                                <el-input v-model="publicForm.country"  />
                            </el-form-item>
                            <el-form-item label="State：">
                                <el-input v-model="publicForm.state"  />
                            </el-form-item>
                            <el-form-item label="Locality：">
                                <el-input v-model="publicForm.locality"  />
                            </el-form-item>
                            <el-form-item label="Street：">
                                <el-input v-model="publicForm.street"  />
                            </el-form-item>
                        </div>
                        <el-form-item label="Days：">
                            <el-radio-group v-model="publicForm.days">
                                <el-radio value="30">30</el-radio>
                                <el-radio value="90">90</el-radio>
                                <el-radio value="180">180</el-radio>
                                <el-radio value="365">365</el-radio>
                                <el-radio value="3650">3650</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item label="KeyUsage：">
                            <el-checkbox-group v-model="publicForm.keyUsage">
                                <el-checkbox v-for="item in KeyUsageList" :value="item.value" :name="item.label" name="KeyUsage">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="ExtendedKeyUsage：">
                            <el-checkbox-group v-model="publicForm.extendedKeyUsage">
                                <el-checkbox v-for="item in extendedKeyUsageList" :value="item.value" :name="item.label">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="SignAsCA：">
                            <el-checkbox v-model="publicForm.signAsCA" label="SignAsCA" size="large" />
                        </el-form-item>
                        <el-form-item label="SubjectAltNames">
                            <el-input v-model="publicForm.subjectAltNames" type="textarea" placeholder="your-domain.com*.your-domain.com" />
                        </el-form-item>
                        <el-form-item label="PublicKey：">
                            <el-input v-model="publicForm.publicKey" type="textarea" />
                        </el-form-item>
                        <el-form-item label="CA Certificate：">
                            <el-input v-model="publicForm.certCA" type="textarea" />
                        </el-form-item>
                        <el-form-item label="CA PrivateKey：">
                            <el-input v-model="publicForm.privateKeyCA" type="textarea" />
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="publicSign" >{{ $t("cert_tool.issueCert.issueCert") }}</el-button>
                            </div>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.Generatedkey") }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label='$t("cert_tool.generateKeyPair.certificate")'>
                            <CopyTextarea v-model="publicCert"  placeholder=""  type="textarea" :rows="5" readonly>
                            </CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>
            </el-tab-pane>
        </el-tabs>

    </div>
</template>

<script setup>
import { ref,reactive,computed} from 'vue'
import { ElMessage } from 'element-plus'
import CopyTextarea from './component/copy_textarea.vue';
import { trackEvent } from '@/utils/use-analytics';
import { useI18n } from 'vue-i18n'; // Add this import
import certTool from '@/utils/certTool.js'
import sm2SelfSignCert from '@/utils/sm2SelfSignCert.js'
const {t} = useI18n();

const form = reactive({
    alg:'ECC-P-256',
    commonName:'your-domain.com',
    organization:'',
    organizationUint:'',
    country:'',
    state:'',
    locality:'',
    street:'',
    days:'365',
    keyUsage:['DigitalSignature','KeyEncipherment','DataEncipherment'],
    extendedKeyUsage:['ServerAuth','ClientAuth'],
    signAsCA:false,
    subjectAltNames:''
})

const csrForm = reactive({
    days:'365',
    keyUsage:['DigitalSignature','KeyEncipherment','DataEncipherment'],
    extendedKeyUsage:['ServerAuth','ClientAuth'],
    signAsCA:false,
    subjectAltNames:'',
    csr:`·-----BEGIN CERTIFICATE REQUEST-----
MIIBkDCCARYCAQAwWTEXMBUGA1UEAwwOc3ViLWRvbWFpbi5jb20xFTATBgNVBAoM
DG9yZ2FuaXphdGlvbjEaMBgGA1UECwwRb3JnYW5pemF0aW9uX3VuaXQxCzAJBgNV
BAYTAkNOMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEKpgSXwZmT9e+h6J6cBAFJBFt
HSCatCBY4jkA+VNYonDInzo4n+RbqE89oueuX/nlcni0ORRXcdZ8u2uQDBfuse3T
1UCF6Khjh8w9E+RoYOMXXPuxaItpj4XBVtbsSXE2oD4wPAYJKoZIhvcNAQkOMS8w
LTArBgNVHREEJDAigg5zdWItZG9tYWluLmNvbYIQKi5zdWItZG9tYWluLmNvbTAK
BggqhkjOPQQDAgNoADBlAjBqQg+S2suJfBcA2qI5A9i0ZQHxry5aHSxJxVexytZk
W+xLFJl4luwEcSnD2SycnxACMQDrYa8t7NQ2oMU+b9lDB5SPIG83nFVbAhXfu/Ll
WjICtSw3rdeh4mAwxwwqxSmd9Vc=
-----END CERTIFICATE REQUEST-----`,
    certCA:`-----BEGIN CERTIFICATE-----
MIICqDCCAi+gAwIBAgIUALJO5uSg1pYj5L3CuyTK+0FA8nQwCgYIKoZIzj0EAwIw
WjEYMBYGA1UEAwwPeW91ci1kb21haW4uY29tMRUwEwYDVQQKDAxvcmdhbml6YXRp
b24xGjAYBgNVBAsMEW9yZ2FuaXphdGlvbl91bml0MQswCQYDVQQGEwJDTjAeFw0y
NDA5MDQwNzM0MDdaFw0yNTA5MDQwNzM1MDdaMFoxGDAWBgNVBAMMD3lvdXItZG9t
YWluLmNvbTEVMBMGA1UECgwMb3JnYW5pemF0aW9uMRowGAYDVQQLDBFvcmdhbml6
YXRpb25fdW5pdDELMAkGA1UEBhMCQ04wdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQq
68SPdr9D9BJYCaE7TRSszHwuz9S4NtQ1zaN9XyIgowwfhYNsQ0B8RpkuNRvVTEpz
cMkalJx7WuNGu2x3MhB1lH4sJO4cizB71ge+aDU07V+nYSnrhYTPeW79cf1pg8Sj
gbUwgbIwLQYDVR0RBCYwJIIPeW91ci1kb21haW4uY29tghEqLnlvdXItZG9tYWlu
LmNvbTAdBgNVHQ4EFgQUoZ1B4wjKTaxyQoK41NrO2j+I6jwwDgYDVR0PAQEBBAQD
AgK0MA8GA1UdEwEBAQQFMAMBAQEwIAYDVR0lAQEBBBYwFAYIKwYBBQUHAwEGCCsG
AQUFBwMCMB8GA1UdIwQYMBaAFKGdQeMIyk2sckKCuNTazto/iOo8MAoGCCqGSM49
BAMCA2cAMGQCMECte0ZesGkEiNGaF3ErqTKXQ+Kh8k8f08nKQFlNrtbSgMyLgp/m
CUMx6yxGB/t0IwIwCtJW1f7Fo47SZ7j8nz6wQbS251IatndtUM+7AiPcL63DSYEx
iN+8VfQU5OvT8nAo
-----END CERTIFICATE-----`,
    privateKeyCA:`-----BEGIN PRIVATE KEY-----
MIG/AgEAMBAGByqGSM49AgEGBSuBBAAiBIGnMIGkAgEBBDA5yaS353B1kRmfswWJ
4iGUavuXeGLsGIEFaiRno1ZCkMp38nXxqZiYaZyNtGhI5UugBwYFK4EEACKhZANi
AAQq68SPdr9D9BJYCaE7TRSszHwuz9S4NtQ1zaN9XyIgowwfhYNsQ0B8RpkuNRvV
TEpzcMkalJx7WuNGu2x3MhB1lH4sJO4cizB71ge+aDU07V+nYSnrhYTPeW79cf1p
g8Q=
-----END PRIVATE KEY-----`
})

const publicForm = reactive({
    commonName:'your-domain.com',
    organization:'',
    organizationUint:'',
    country:'',
    state:'',
    locality:'',
    street:'',
    days:'365',
    keyUsage:['DigitalSignature','KeyEncipherment','DataEncipherment'],
    extendedKeyUsage:['ServerAuth','ClientAuth'],
    signAsCA:false,
    subjectAltNames:'',
    publicKey:`-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEKpgSXwZmT9e+h6J6cBAFJBFtHSCatCBY
4jkA+VNYonDInzo4n+RbqE89oueuX/nlcni0ORRXcdZ8u2uQDBfuse3T1UCF6Khj
h8w9E+RoYOMXXPuxaItpj4XBVtbsSXE2
-----END PUBLIC KEY-----`,
    certCA:`-----BEGIN CERTIFICATE-----
MIICqDCCAi+gAwIBAgIUALJO5uSg1pYj5L3CuyTK+0FA8nQwCgYIKoZIzj0EAwIw
WjEYMBYGA1UEAwwPeW91ci1kb21haW4uY29tMRUwEwYDVQQKDAxvcmdhbml6YXRp
b24xGjAYBgNVBAsMEW9yZ2FuaXphdGlvbl91bml0MQswCQYDVQQGEwJDTjAeFw0y
NDA5MDQwNzM0MDdaFw0yNTA5MDQwNzM1MDdaMFoxGDAWBgNVBAMMD3lvdXItZG9t
YWluLmNvbTEVMBMGA1UECgwMb3JnYW5pemF0aW9uMRowGAYDVQQLDBFvcmdhbml6
YXRpb25fdW5pdDELMAkGA1UEBhMCQ04wdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQq
68SPdr9D9BJYCaE7TRSszHwuz9S4NtQ1zaN9XyIgowwfhYNsQ0B8RpkuNRvVTEpz
cMkalJx7WuNGu2x3MhB1lH4sJO4cizB71ge+aDU07V+nYSnrhYTPeW79cf1pg8Sj
gbUwgbIwLQYDVR0RBCYwJIIPeW91ci1kb21haW4uY29tghEqLnlvdXItZG9tYWlu
LmNvbTAdBgNVHQ4EFgQUoZ1B4wjKTaxyQoK41NrO2j+I6jwwDgYDVR0PAQEBBAQD
AgK0MA8GA1UdEwEBAQQFMAMBAQEwIAYDVR0lAQEBBBYwFAYIKwYBBQUHAwEGCCsG
AQUFBwMCMB8GA1UdIwQYMBaAFKGdQeMIyk2sckKCuNTazto/iOo8MAoGCCqGSM49
BAMCA2cAMGQCMECte0ZesGkEiNGaF3ErqTKXQ+Kh8k8f08nKQFlNrtbSgMyLgp/m
CUMx6yxGB/t0IwIwCtJW1f7Fo47SZ7j8nz6wQbS251IatndtUM+7AiPcL63DSYEx
iN+8VfQU5OvT8nAo
-----END CERTIFICATE-----
    `,
    privateKeyCA:`-----BEGIN PRIVATE KEY-----
MIG/AgEAMBAGByqGSM49AgEGBSuBBAAiBIGnMIGkAgEBBDA5yaS353B1kRmfswWJ
4iGUavuXeGLsGIEFaiRno1ZCkMp38nXxqZiYaZyNtGhI5UugBwYFK4EEACKhZANi
AAQq68SPdr9D9BJYCaE7TRSszHwuz9S4NtQ1zaN9XyIgowwfhYNsQ0B8RpkuNRvV
TEpzcMkalJx7WuNGu2x3MhB1lH4sJO4cizB71ge+aDU07V+nYSnrhYTPeW79cf1p
g8Q=
-----END PRIVATE KEY-----
    `
})


const optionsFlag = ref(false)
const certFlag = ref(false)
const certSignFlag = ref(false)
const publicKeyFlag = ref(false)
const cert = ref('')
const certificateSigning = ref('');
const generatedPublicKey = ref('');
const generatedPrivateKey = ref('');


const issueCert = ref('');

const publicCert = ref('')

// alg select data
const algList = [
    { value:"ECC-P-256",label:'ECC(P-256) - recommend'},
    { value:"ECC-P-384",label:'ECC(P-384)'},
    { value:"ECC-P-521",label:'ECC(P-521)'},
    { value:"RSA-2048",label:'RSA(2048)'},
    { value:"RSA-4096",label:'RSA(4096)'}
]

// KeyUsage select data 
const KeyUsageList = [
    { value:'DigitalSignature', label:'DigitalSignature' },
    { value:'NonRepudiation', label:'NonRepudiation' },
    { value:'KeyEncipherment', label:'KeyEncipherment' },
    { value:'DataEncipherment', label:'DataEncipherment' },
    { value:'KeyAgreement', label:'KeyAgreement' },
    { value:'KeyCertSign', label:'KeyCertSign(CA Required)' },
    { value:'CrlSign', label:'CrlSign' },
    { value:'EncipherOnly', label:'EncipherOnly' },
    { value:'DecipherOnly', label:'DecipherOnly' }
]

// extendedKeyUsage select List 
const extendedKeyUsageList = [
    { value:'ServerAuth', label:'ServerAuth' },
    { value:'ClientAuth', label:'ClientAuth' },
    { value:'CodeSigning', label:'CodeSigning' },
    { value:'EmailProtection', label:'EmailProtection' },
    { value:'IpsecEndSystem', label:'IpsecEndSystem' },
    { value:'IpsecTunnel', label:'IpsecTunnel' },
    { value:'IpsecUser', label:'IpsecUser' },
    { value:'TimeStamping', label:'TimeStamping' },
    { value:'OCSPSigning', label:'OCSPSigning' },
    { value:'Wireless', label:'Wireless' }
]

const clearOutput = () => {
    certificateSigning.value = '';
    generatedPublicKey.value = '';
    generatedPrivateKey.value = '';
    cert.value = '';
}

const generateKeyPair = async () =>{
    certSignFlag.value = false;
    certFlag.value = false;
    publicKeyFlag.value = true;
    clearOutput();
    const data = await certTool.generateKeyPair(form)
    generatedPublicKey.value = data.public_key;
    generatedPrivateKey.value = data.private_key;
}

const generateCsr = async () => {
    certSignFlag.value = true;
    certFlag.value = false;
    publicKeyFlag.value = true;
    clearOutput();
    const data = await certTool.generateCsr(form)
    certificateSigning.value = data.csr;
    generatedPublicKey.value = data.public_key;
    generatedPrivateKey.value = data.private_key;
}

const generateSelfSign = async () => {
    certSignFlag.value = false;
    certFlag.value = true;
    publicKeyFlag.value = true;
    clearOutput();
    const data = await certTool.generateSelfSign(form)
    cert.value = data.cer;
    generatedPublicKey.value = data.public_key;
    generatedPrivateKey.value = data.private_key;
}

const generateSelfSignCsr = async () => {
    certSignFlag.value = true;
    certFlag.value = true;
    publicKeyFlag.value = false;
    const data = await certTool.generateSelfSignCsr(form,certificateSigning.value,generatedPrivateKey.value)
    cert.value = data.cer;
}

const sign = async () => {
    const data = await certTool.sign(csrForm)
    issueCert.value = data.cer;
}

const publicSign = async () => {
    const data = await certTool.publicSign(publicForm)
    publicCert.value = data.cer;
}

// SM2自签名证书相关数据和方法
const sm2OptionsFlag = ref(false)
const sm2Form = reactive({
    commonName: 'sm2-test.example.com',
    organization: '',
    organizationUnit: '',
    country: '',
    state: '',
    locality: '',
    street: '',
    days: 365,
    keyUsage: ['digitalSignature', 'keyEncipherment', 'dataEncipherment'],
    extendedKeyUsage: ['1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2'],
    isCA: false,
    subjectAltNames: ''
})

const sm2Certificate = ref('')
const sm2PublicKey = ref('')
const sm2PrivateKey = ref('')
const sm2CertInfo = ref({
    serialNumber: '',
    notBefore: '',
    notAfter: '',
    publicKeyHex: ''
})

const generateSM2SelfSignCert = async () => {
    try {
        // 解析SubjectAltNames
        const subjectAltName = sm2Form.subjectAltNames
            .split('\n')
            .map(line => line.trim())
            .filter(line => line.length > 0)

        // 构建keyUsage对象
        const keyUsage = {}
        sm2Form.keyUsage.forEach(usage => {
            keyUsage[usage] = true
        })

        // 调用SM2自签名证书生成工具
        const result = sm2SelfSignCert.generateSelfSignedCertificate({
            commonName: sm2Form.commonName,
            organization: sm2Form.organization,
            organizationUnit: sm2Form.organizationUnit,
            country: sm2Form.country,
            state: sm2Form.state,
            locality: sm2Form.locality,
            street: sm2Form.street,
            days: sm2Form.days,
            keyUsage: keyUsage,
            extendedKeyUsage: sm2Form.extendedKeyUsage,
            isCA: sm2Form.isCA,
            subjectAltName: subjectAltName
        })

        // 填充结果
        sm2Certificate.value = result.certificate
        sm2PublicKey.value = result.publicKey
        sm2PrivateKey.value = result.privateKey
        sm2CertInfo.value = {
            serialNumber: result.serialNumber,
            notBefore: result.notBefore,
            notAfter: result.notAfter,
            publicKeyHex: result.publicKeyHex
        }

        ElMessage({
            message: '✓ SM2自签名证书生成成功！',
            type: 'success',
        })

        trackEvent('Buttons', 'SM2SelfSignCert', 'generate')
    } catch (error) {
        console.error('SM2证书生成失败:', error)
        ElMessage({
            message: 'SM2证书生成失败: ' + error.message,
            type: 'error',
        })
    }
}

</script>

<style scoped>

.el-header {
    background-color: #ffffff;
    color: #1d1d1f;
    text-align: center;
    line-height: 60px;
    box-shadow: 0 1px 0 rgba(0, 0, 0, 0.1);
}

.el-header h1 {
    font-weight: 600;
    font-size: 24px;
    margin: 0;
}

.el-main {
    padding: 40px;
}

.el-card {
    border-radius: 12px;
    box-shadow: 0 4px 8px rgba(0, 0, 0, 0.05);
    transition: box-shadow 0.3s ease;
    margin-bottom: 20px;
}

.el-card:hover {
    box-shadow: 0 8px 16px rgba(0, 0, 0, 0.1);
}

.card-header {
    font-weight: 600;
    font-size: 18px;
    color: #1d1d1f;
}


/* Primary encode button */
.encode-btn {
    width: 120px;
    background-color: #007aff;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 16px;
    transition: background-color 0.3s ease;
}

.encode-btn:hover {
    background-color: #005bb5;
}

/* Success decode button */
.decode-btn {
    width: 120px;
    background-color: #34c759;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 16px;
    transition: background-color 0.3s ease;
}


.decode-btn:hover {
    background-color: #28a745;
}

.el-input__inner,
.el-textarea__inner {
    border-radius: 8px;
}

.el-select .el-input__inner {
    border-radius: 8px;
}

.el-tabs--border-card {
    border-radius: 12px;
    overflow: hidden;
}

.moreOptions{
    position: absolute;
    right:-180px;
    padding: 0px 20px;
}

.form-item-btns{
    margin-top:20px;
}

.generate-btn{
    background:#007AFF;
}
</style>