<template>
    <div class="tool-container">
        <el-alert class="tool-tips" type="info" :closable="false" show-icon>
            <template #title>使用提示</template>
            <ul class="tool-tips-list">
                <li>按需求选择上方 Tab：国密自签用「SM2 自签名」；RSA/ECC 密钥、CSR、自签用「密钥对生成」；已有 CSR/公钥需 CA 签发时用后两个 Tab；吊销列表用「CRL 生成」。</li>
                <li>如需生成抗量子 / 混合证书与 CSR（ML-DSA / Falcon / SLH-DSA / 双证书 ML-KEM），请前往 <router-link to="/pqc-cert" style="color: var(--el-color-primary); font-weight: 500;">抗量子证书生成</router-link>。</li>
                <li>先选「使用场景」会自动填入推荐的密钥用法；TLS 服务器务必填写 SAN（域名）。</li>
                <li>生成结果可点「在证书解析中打开」核对；证书+私钥可「打包下载 PKCS#12」（RSA / ECC / SM2）；私钥默认折叠，请勿泄露。</li>
            </ul>
        </el-alert>

        <el-tabs type="border-card">
            <!-- ====== SM2 自签名证书 ====== -->
            <el-tab-pane :label='$t("cert_tool.sm2SelfSign.title")'>
                <el-alert
                    type="success"
                    :closable="false"
                    show-icon
                    class="tab-tip-alert"
                >
                    <template #title>本页做什么</template>
                    <ul class="tool-tips-list">
                        <li>一键生成 SM2 密钥对 + 自签名证书（SM2withSM3），适合国密测试与演示。</li>
                        <li>支持任意自定义 DN OID；可选序列号、有效期起止时间、SAN、CA 标志。</li>
                        <li>操作：填主题 → 选场景/参数 → 点生成 → 复制证书/公钥，私钥妥善保存。</li>
                    </ul>
                </el-alert>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.sm2SelfSign.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="sm2Form" label-width="140px" class="cert-form">
                        <el-form-item label="使用场景">
                            <el-radio-group v-model="sm2Scenario" @change="applyScenario(sm2Form, sm2Scenario)">
                                <el-radio v-for="opt in SCENARIO_OPTIONS" :key="opt.value" :value="opt.value">{{ opt.label }}</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-divider content-position="left">
                            <span class="section-label">证书主题 (Subject DN)</span>
                        </el-divider>
                        <el-form-item label="通用名称 CN">
                            <el-input v-model="sm2Form.commonName" placeholder="例如：example.com" />
                        </el-form-item>
                        <el-form-item label="组织 O">
                            <el-input v-model="sm2Form.organization" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="组织单位 OU">
                            <el-input v-model="sm2Form.organizationUnit" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="国家 C">
                            <el-input v-model="sm2Form.country" placeholder="CN" maxlength="2" style="max-width: 120px" />
                        </el-form-item>
                        <el-form-item label="省/州 ST">
                            <el-input v-model="sm2Form.state" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="城市 L">
                            <el-input v-model="sm2Form.locality" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="街道 Street">
                            <el-input v-model="sm2Form.street" placeholder="可选" />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" link @click="addSm2CustomDN">
                                <el-icon><Plus /></el-icon> 添加自定义 DN
                            </el-button>
                        </el-form-item>
                        <div v-for="(item, idx) in sm2Form.customDN" :key="idx" class="custom-dn-row">
                            <el-input v-model="item.oid" placeholder="OID，如 2.5.4.42" class="dn-oid" />
                            <el-input v-model="item.value" placeholder="值" class="dn-val" />
                            <el-button type="danger" :icon="Delete" circle size="small" @click="removeSm2CustomDN(idx)" />
                        </div>

                        <el-divider content-position="left">
                            <span class="section-label">证书参数</span>
                        </el-divider>
                        <el-form-item label="有效期">
                            <el-radio-group v-model="sm2Form.validityMode">
                                <el-radio value="days">按天数</el-radio>
                                <el-radio value="range">起止时间</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item v-if="sm2Form.validityMode === 'days'" label="有效天数">
                            <el-radio-group v-model="sm2Form.days">
                                <el-radio :value="30">30 天</el-radio>
                                <el-radio :value="90">90 天</el-radio>
                                <el-radio :value="180">180 天</el-radio>
                                <el-radio :value="365">365 天</el-radio>
                                <el-radio :value="3650">3650 天</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <template v-if="sm2Form.validityMode === 'range'">
                            <el-form-item label="生效时间">
                                <el-date-picker v-model="sm2Form.notBefore" type="datetime" placeholder="选择生效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                            <el-form-item label="失效时间">
                                <el-date-picker v-model="sm2Form.notAfter" type="datetime" placeholder="选择失效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                        </template>
                        <el-form-item label="序列号（十六进制）">
                            <el-input v-model="sm2Form.serialNumber" placeholder="可选，如 A1B2C3D4" clearable />
                        </el-form-item>
                        <el-form-item label="密钥用法">
                            <el-checkbox-group v-model="sm2Form.keyUsage">
                                <el-checkbox v-for="item in Sm2KeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="扩展密钥用法">
                            <el-checkbox-group v-model="sm2Form.extendedKeyUsage">
                                <el-checkbox v-for="item in Sm2EkuList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="作为 CA 签发">
                            <el-checkbox v-model="sm2Form.isCA" size="large">启用（BasicConstraints: CA=true）</el-checkbox>
                        </el-form-item>
                        <el-form-item label="备用名称 SAN">
                            <el-input v-model="sm2Form.subjectAltNames" type="textarea" :rows="2" placeholder="每行一个域名，例如：&#10;your-domain.com&#10;*.your-domain.com" />
                            <p v-if="sm2Scenario === 'tlsServer'" class="form-hint">TLS 服务器场景建议填写域名或通配符 SAN。</p>
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="generateSM2SelfSignCert">
                                    {{ $t("cert_tool.sm2SelfSign.generateButton") }}
                                </el-button>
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
                            <CopyTextarea v-model="sm2Certificate" type="textarea" :rows="8" readonly />
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.publicKey")'>
                            <CopyTextarea v-model="sm2PublicKey" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-collapse class="private-key-collapse">
                            <el-collapse-item title="私钥 — 敏感，请妥善保管" name="sm2PrivateKey">
                                <CopyTextarea v-model="sm2PrivateKey" type="textarea" :rows="5" readonly />
                            </el-collapse-item>
                        </el-collapse>
                        <el-form-item label="证书信息">
                            <el-descriptions :column="2" border>
                                <el-descriptions-item label="序列号">{{ sm2CertInfo.serialNumber }}</el-descriptions-item>
                                <el-descriptions-item label="算法">SM2withSM3</el-descriptions-item>
                                <el-descriptions-item label="生效时间">{{ sm2CertInfo.notBefore }}</el-descriptions-item>
                                <el-descriptions-item label="失效时间">{{ sm2CertInfo.notAfter }}</el-descriptions-item>
                                <el-descriptions-item label="公钥 (Hex)" :span="2">
                                    <el-input v-model="sm2CertInfo.publicKeyHex" readonly size="small" />
                                </el-descriptions-item>
                            </el-descriptions>
                        </el-form-item>
                        <div v-if="sm2Certificate" class="result-actions">
                            <el-button type="primary" plain @click="openInParse(sm2Certificate)">在证书解析中打开</el-button>
                            <el-button plain @click="downloadP12Bundle(sm2Certificate, sm2PrivateKey, 'sm2-cert')">打包下载 PKCS#12</el-button>
                        </div>
                    </el-form>
                </el-card>
            </el-tab-pane>

            <!-- ====== 密钥对生成 / 自签名证书 ====== -->
            <el-tab-pane :label="$t('cert_tool.generateKeyPair.title')">
                <el-alert
                    type="info"
                    :closable="false"
                    show-icon
                    class="tab-tip-alert"
                >
                    <template #title>本页做什么</template>
                    <ul class="tool-tips-list">
                        <li>可生成密钥对、CSR、自签名证书；也可「用已有 CSR + 私钥」再签一张自签证书。</li>
                        <li>推荐流程：选算法与场景 → 填 CN/SAN → 先「生成 CSR」或「自签名证书」→ 需要时再「CSR 自签名」。</li>
                        <li>国密若需任意自定义 DN OID，请改用「SM2 自签名」页；本页 SM2 的自定义 OID 能力有限。</li>
                    </ul>
                </el-alert>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="form" label-width="auto" style="max-width: 780px">
                        <el-form-item label="使用场景">
                            <el-radio-group v-model="formScenario" @change="applyScenario(form, formScenario)">
                                <el-radio v-for="opt in SCENARIO_OPTIONS" :key="opt.value" :value="opt.value">{{ opt.label }}</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item label="算法">
                            <el-select v-model="form.alg" placeholder="请选择算法" size="large">
                                <el-option v-for="item in algList" :key="item.value" :label="item.label" :value="item.value" />
                            </el-select>
                        </el-form-item>

                        <el-divider content-position="left">
                            <span class="section-label">证书主题 (Subject DN)</span>
                        </el-divider>
                        <el-form-item label="通用名称 CN">
                            <el-input v-model="form.commonName" placeholder="例如：your-domain.com" />
                        </el-form-item>
                        <el-form-item label="组织 O">
                            <el-input v-model="form.organization" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="组织单位 OU">
                            <el-input v-model="form.organizationUnit" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="国家 C">
                            <el-input v-model="form.country" placeholder="CN" maxlength="2" />
                        </el-form-item>
                        <el-form-item label="省/州 ST">
                            <el-input v-model="form.state" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="城市 L">
                            <el-input v-model="form.locality" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="街道 Street">
                            <el-input v-model="form.street" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="电子邮箱 E">
                            <el-input v-model="form.email" placeholder="可选" />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" link @click="addCustomDN">
                                <el-icon><Plus /></el-icon> 添加自定义 DN
                            </el-button>
                        </el-form-item>
                        <div v-for="(item, idx) in form.customDN" :key="idx" class="custom-dn-row-inline">
                            <el-input v-model="item.oid" placeholder="OID，如 2.5.4.42" class="dn-oid" />
                            <el-input v-model="item.value" placeholder="值" class="dn-val" />
                            <el-button type="danger" :icon="Delete" circle size="small" @click="removeCustomDN(idx)" />
                        </div>

                        <el-divider content-position="left">
                            <span class="section-label">证书参数</span>
                        </el-divider>
                        <el-form-item label="有效期">
                            <el-radio-group v-model="form.validityMode">
                                <el-radio value="days">按天数</el-radio>
                                <el-radio value="range">起止时间</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item v-if="form.validityMode === 'days'" label="有效天数">
                            <el-radio-group v-model="form.days">
                                <el-radio :value="30">30 天</el-radio>
                                <el-radio :value="90">90 天</el-radio>
                                <el-radio :value="180">180 天</el-radio>
                                <el-radio :value="365">365 天</el-radio>
                                <el-radio :value="3650">3650 天</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <template v-if="form.validityMode === 'range'">
                            <el-form-item label="生效时间">
                                <el-date-picker v-model="form.notBefore" type="datetime" placeholder="选择生效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                            <el-form-item label="失效时间">
                                <el-date-picker v-model="form.notAfter" type="datetime" placeholder="选择失效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                        </template>
                        <el-form-item label="序列号（十六进制）">
                            <el-input v-model="form.serialNumber" placeholder="可选，如 A1B2C3D4" clearable />
                        </el-form-item>
                        <el-form-item label="密钥用法">
                            <el-checkbox-group v-model="form.keyUsage">
                                <el-checkbox v-for="item in KeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="扩展密钥用法">
                            <el-checkbox-group v-model="form.extendedKeyUsage">
                                <el-checkbox v-for="item in extendedKeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="作为 CA 签发">
                            <el-checkbox v-model="form.signAsCA" size="large">启用（BasicConstraints: CA=true）</el-checkbox>
                        </el-form-item>
                        <el-form-item label="备用名称 SAN">
                            <el-input v-model="form.subjectAltNames" type="textarea" :rows="2" placeholder="每行一个域名，例如：&#10;your-domain.com&#10;*.your-domain.com" />
                            <p v-if="formScenario === 'tlsServer'" class="form-hint">TLS 服务器场景建议填写域名或通配符 SAN。</p>
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="generateKeyPair">{{ $t("cert_tool.generateKeyPair.GeneratekeyPairs") }}</el-button>
                                <el-button type="primary" class="generate-btn" @click="generateCsr">{{ $t("cert_tool.generateKeyPair.GenerateCSR") }}</el-button>
                                <el-button type="primary" class="generate-btn" @click="generateSelfSign">{{ $t("cert_tool.generateKeyPair.SelfSignedCertificate") }}</el-button>
                                <el-button type="primary" class="generate-btn" @click="generateSelfSignCsr">{{ $t("cert_tool.generateKeyPair.SelfSignedCertificateCSR") }}</el-button>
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
                            <CopyTextarea v-model="cert" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.certificateSigningRequest")' v-if="certSignFlag">
                            <CopyTextarea v-model="certificateSigning" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-form-item :label='$t("cert_tool.generateKeyPair.publicKey")' v-if="publicKeyFlag">
                            <CopyTextarea v-model="generatedPublicKey" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-collapse v-if="generatedPrivateKey" class="private-key-collapse">
                            <el-collapse-item title="私钥 — 敏感，请妥善保管" name="keypairPrivateKey">
                                <CopyTextarea v-model="generatedPrivateKey" type="textarea" :rows="5" readonly />
                            </el-collapse-item>
                        </el-collapse>
                        <div v-if="cert || certificateSigning" class="result-actions">
                            <el-button v-if="cert" type="primary" plain @click="openInParse(cert)">解析证书</el-button>
                            <el-button v-if="certificateSigning" type="primary" plain @click="openInParse(certificateSigning)">解析 CSR</el-button>
                            <el-button v-if="cert" type="success" plain @click="openInParse(cert)">在证书解析中打开</el-button>
                            <el-button v-if="cert && generatedPrivateKey" plain @click="downloadP12Bundle(cert, generatedPrivateKey, 'self-signed')">打包下载 PKCS#12</el-button>
                        </div>
                    </el-form>
                </el-card>
            </el-tab-pane>

            <!-- ====== CSR签发证书 ====== -->
            <el-tab-pane :label='$t("cert_tool.issueCert.CSRissueCert")'>
                <el-alert
                    type="warning"
                    :closable="false"
                    show-icon
                    class="tab-tip-alert"
                >
                    <template #title>本页做什么</template>
                    <ul class="tool-tips-list">
                        <li>用 CA 证书 + CA 私钥，为申请人的 CSR 签发正式证书（模拟企业 CA 签发）。</li>
                        <li>准备材料：申请人 CSR、CA 证书 PEM、CA 私钥 PEM；三者算法需匹配（如均为 ECC 或均为 SM2）。</li>
                        <li>SAN 策略可选：保留 CSR 里的、改用下方表单、或合并两者。签发后可用「在证书解析中打开」核对。</li>
                    </ul>
                </el-alert>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="csrForm" label-width="auto" style="max-width: 780px">
                        <el-form-item label="使用场景">
                            <el-radio-group v-model="csrScenario" @change="applyScenario(csrForm, csrScenario)">
                                <el-radio v-for="opt in SCENARIO_OPTIONS" :key="opt.value" :value="opt.value">{{ opt.label }}</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-divider content-position="left">
                            <span class="section-label">证书参数</span>
                        </el-divider>
                        <el-form-item label="有效期">
                            <el-radio-group v-model="csrForm.validityMode">
                                <el-radio value="days">按天数</el-radio>
                                <el-radio value="range">起止时间</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item v-if="csrForm.validityMode === 'days'" label="有效天数">
                            <el-radio-group v-model="csrForm.days">
                                <el-radio :value="30">30 天</el-radio>
                                <el-radio :value="90">90 天</el-radio>
                                <el-radio :value="180">180 天</el-radio>
                                <el-radio :value="365">365 天</el-radio>
                                <el-radio :value="3650">3650 天</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <template v-if="csrForm.validityMode === 'range'">
                            <el-form-item label="生效时间">
                                <el-date-picker v-model="csrForm.notBefore" type="datetime" placeholder="选择生效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                            <el-form-item label="失效时间">
                                <el-date-picker v-model="csrForm.notAfter" type="datetime" placeholder="选择失效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                        </template>
                        <el-form-item label="序列号（十六进制）">
                            <el-input v-model="csrForm.serialNumber" placeholder="可选，如 A1B2C3D4" clearable />
                        </el-form-item>
                        <el-form-item label="密钥用法">
                            <el-checkbox-group v-model="csrForm.keyUsage">
                                <el-checkbox v-for="item in KeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="扩展密钥用法">
                            <el-checkbox-group v-model="csrForm.extendedKeyUsage">
                                <el-checkbox v-for="item in extendedKeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="作为 CA 签发">
                            <el-checkbox v-model="csrForm.signAsCA" size="large">启用（BasicConstraints: CA=true）</el-checkbox>
                        </el-form-item>
                        <el-form-item label="SAN 策略">
                            <el-radio-group v-model="csrForm.sanMode">
                                <el-radio value="csr">保留 CSR 中的 SAN</el-radio>
                                <el-radio value="form">使用下方表单 SAN</el-radio>
                                <el-radio value="merge">合并</el-radio>
                            </el-radio-group>
                            <p class="form-hint">
                                「保留 CSR 中的 SAN」：签发结果沿用 CSR 内扩展；「使用下方表单 SAN」：仅采用表单填写项；「合并」：CSR 与表单 SAN 取并集。
                            </p>
                        </el-form-item>
                        <el-form-item label="备用名称 SAN">
                            <el-input v-model="csrForm.subjectAltNames" type="textarea" :rows="2" placeholder="每行一个域名；策略为「保留 CSR」时可留空" />
                        </el-form-item>
                        <el-form-item label="CSR">
                            <el-input v-model="csrForm.csr" type="textarea" :rows="4" placeholder="粘贴 PEM 格式证书签名请求（-----BEGIN CERTIFICATE REQUEST-----）" />
                        </el-form-item>
                        <el-form-item label="CA 证书">
                            <el-input v-model="csrForm.certCA" type="textarea" :rows="4" placeholder="粘贴 PEM 格式 CA 证书（-----BEGIN CERTIFICATE-----）" />
                        </el-form-item>
                        <el-form-item label="CA 私钥">
                            <el-input v-model="csrForm.privateKeyCA" type="textarea" :rows="4" placeholder="粘贴 PEM 格式 CA 私钥（-----BEGIN PRIVATE KEY-----）" />
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" :loading="csrIssuing" @click="issueFromCsr">{{ $t("cert_tool.issueCert.issueCert") }}</el-button>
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
                        <el-form-item label="证书">
                            <CopyTextarea v-model="issueCert" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <div v-if="issueCert" class="result-actions">
                            <el-button type="primary" plain @click="openInParse(issueCert)">在证书解析中打开</el-button>
                            <el-tooltip content="PKCS#12 需要终端实体私钥；本页仅有签发后的证书，请到密钥对页用「证书+私钥」打包" placement="top">
                                <el-button plain disabled>打包下载 PKCS#12</el-button>
                            </el-tooltip>
                        </div>
                    </el-form>
                </el-card>
            </el-tab-pane>

            <!-- ====== 公钥签发证书 ====== -->
            <el-tab-pane :label='$t("cert_tool.pulicKeyCSR.pulicKey")'>
                <el-alert
                    type="warning"
                    :closable="false"
                    show-icon
                    class="tab-tip-alert"
                >
                    <template #title>本页做什么</template>
                    <ul class="tool-tips-list">
                        <li>没有 CSR、只有公钥时：由你填写主体 DN / SAN，再用 CA 签发证书。</li>
                        <li>需要：用户公钥（SPKI PEM）、CA 证书、CA 私钥；并完整填写 CN 等主题信息。</li>
                        <li>与「CSR 签发」的区别：CSR 自带主体与签名证明；公钥签发则完全由本页指定主体字段。</li>
                    </ul>
                </el-alert>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t("cert_tool.generateKeyPair.buildSettings") }}</span>
                        </div>
                    </template>
                    <el-form :model="publicForm" label-width="auto" style="max-width: 780px">
                        <el-form-item label="使用场景">
                            <el-radio-group v-model="publicScenario" @change="applyScenario(publicForm, publicScenario)">
                                <el-radio v-for="opt in SCENARIO_OPTIONS" :key="opt.value" :value="opt.value">{{ opt.label }}</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-divider content-position="left">
                            <span class="section-label">证书主题 (Subject DN)</span>
                        </el-divider>
                        <el-form-item label="通用名称 CN">
                            <el-input v-model="publicForm.commonName" placeholder="例如：your-domain.com" />
                        </el-form-item>
                        <el-form-item label="组织 O">
                            <el-input v-model="publicForm.organization" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="组织单位 OU">
                            <el-input v-model="publicForm.organizationUnit" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="国家 C">
                            <el-input v-model="publicForm.country" placeholder="CN" maxlength="2" />
                        </el-form-item>
                        <el-form-item label="省/州 ST">
                            <el-input v-model="publicForm.state" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="城市 L">
                            <el-input v-model="publicForm.locality" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="街道 Street">
                            <el-input v-model="publicForm.street" placeholder="可选" />
                        </el-form-item>
                        <el-form-item label="电子邮箱 E">
                            <el-input v-model="publicForm.email" placeholder="可选" />
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" link @click="addPublicCustomDN">
                                <el-icon><Plus /></el-icon> 添加自定义 DN
                            </el-button>
                        </el-form-item>
                        <div v-for="(item, idx) in publicForm.customDN" :key="idx" class="custom-dn-row-inline">
                            <el-input v-model="item.oid" placeholder="OID，如 2.5.4.42" class="dn-oid" />
                            <el-input v-model="item.value" placeholder="值" class="dn-val" />
                            <el-button type="danger" :icon="Delete" circle size="small" @click="removePublicCustomDN(idx)" />
                        </div>

                        <el-divider content-position="left">
                            <span class="section-label">证书参数</span>
                        </el-divider>
                        <el-form-item label="有效期">
                            <el-radio-group v-model="publicForm.validityMode">
                                <el-radio value="days">按天数</el-radio>
                                <el-radio value="range">起止时间</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item v-if="publicForm.validityMode === 'days'" label="有效天数">
                            <el-radio-group v-model="publicForm.days">
                                <el-radio :value="30">30 天</el-radio>
                                <el-radio :value="90">90 天</el-radio>
                                <el-radio :value="180">180 天</el-radio>
                                <el-radio :value="365">365 天</el-radio>
                                <el-radio :value="3650">3650 天</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <template v-if="publicForm.validityMode === 'range'">
                            <el-form-item label="生效时间">
                                <el-date-picker v-model="publicForm.notBefore" type="datetime" placeholder="选择生效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                            <el-form-item label="失效时间">
                                <el-date-picker v-model="publicForm.notAfter" type="datetime" placeholder="选择失效时间" value-format="YYYY-MM-DDTHH:mm:ss" style="width: 100%" />
                            </el-form-item>
                        </template>
                        <el-form-item label="序列号（十六进制）">
                            <el-input v-model="publicForm.serialNumber" placeholder="可选，如 A1B2C3D4" clearable />
                        </el-form-item>
                        <el-form-item label="密钥用法">
                            <el-checkbox-group v-model="publicForm.keyUsage">
                                <el-checkbox v-for="item in KeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="扩展密钥用法">
                            <el-checkbox-group v-model="publicForm.extendedKeyUsage">
                                <el-checkbox v-for="item in extendedKeyUsageList" :key="item.value" :value="item.value">{{ item.label }}</el-checkbox>
                            </el-checkbox-group>
                        </el-form-item>
                        <el-form-item label="作为 CA 签发">
                            <el-checkbox v-model="publicForm.signAsCA" size="large">启用（BasicConstraints: CA=true）</el-checkbox>
                        </el-form-item>
                        <el-form-item label="备用名称 SAN">
                            <el-input v-model="publicForm.subjectAltNames" type="textarea" :rows="2" placeholder="每行一个域名，例如：&#10;your-domain.com&#10;*.your-domain.com" />
                            <p v-if="publicScenario === 'tlsServer'" class="form-hint">TLS 服务器场景建议填写域名或通配符 SAN。</p>
                        </el-form-item>
                        <el-form-item label="公钥">
                            <el-input v-model="publicForm.publicKey" type="textarea" :rows="4" placeholder="粘贴 PEM 格式公钥（-----BEGIN PUBLIC KEY-----）" />
                        </el-form-item>
                        <el-form-item label="CA 证书">
                            <el-input v-model="publicForm.certCA" type="textarea" :rows="4" placeholder="粘贴 PEM 格式 CA 证书（-----BEGIN CERTIFICATE-----）" />
                        </el-form-item>
                        <el-form-item label="CA 私钥">
                            <el-input v-model="publicForm.privateKeyCA" type="textarea" :rows="4" placeholder="粘贴 PEM 格式 CA 私钥（-----BEGIN PRIVATE KEY-----）" />
                        </el-form-item>
                        <el-form-item>
                            <div class="form-item-btns">
                                <el-button type="primary" class="generate-btn" @click="publicSign">{{ $t("cert_tool.issueCert.issueCert") }}</el-button>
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
                            <CopyTextarea v-model="publicCert" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <div v-if="publicCert" class="result-actions">
                            <el-button type="primary" plain @click="openInParse(publicCert)">在证书解析中打开</el-button>
                        </div>
                    </el-form>
                </el-card>
            </el-tab-pane>

            <!-- ====== CRL 生成 ====== -->
            <el-tab-pane label="CRL 生成">
                <el-alert type="warning" :closable="false" show-icon class="tab-tip-alert">
                    <template #title>本页做什么</template>
                    <ul class="tool-tips-list">
                        <li>使用 CA 证书 + CA 私钥签发证书吊销列表（CRL），支持 SM2 / RSA，ECC 需页面已加载 x509.js。</li>
                        <li>填写要吊销的证书序列号（十六进制），可选吊销原因与 CRL 序号。</li>
                        <li>生成后可下载 PEM，或一键在「证书解析」中打开核对。</li>
                    </ul>
                </el-alert>
                <el-card class="settings-card">
                    <template #header>
                        <div class="card-header"><span>CRL 参数</span></div>
                    </template>
                    <el-form :model="crlForm" label-width="140px" class="cert-form">
                        <el-form-item label="下次更新（天）">
                            <el-input-number v-model="crlForm.nextUpdateDays" :min="1" :max="3650" />
                        </el-form-item>
                        <el-form-item label="CRL 序号">
                            <el-input v-model="crlForm.crlNumber" placeholder="可选，整数或十六进制" clearable />
                        </el-form-item>
                        <el-form-item label="CA 证书">
                            <el-input v-model="crlForm.certCA" type="textarea" :rows="4" placeholder="-----BEGIN CERTIFICATE-----" />
                        </el-form-item>
                        <el-form-item label="CA 私钥">
                            <el-input v-model="crlForm.privateKeyCA" type="textarea" :rows="4" placeholder="-----BEGIN PRIVATE KEY-----" />
                        </el-form-item>
                        <el-divider content-position="left"><span class="section-label">吊销条目</span></el-divider>
                        <div v-for="(row, idx) in crlForm.revoked" :key="idx" class="crl-entry-row">
                            <el-input v-model="row.serial" placeholder="序列号（十六进制）" class="crl-serial" />
                            <el-date-picker v-model="row.date" type="datetime" placeholder="吊销时间" value-format="YYYY-MM-DDTHH:mm:ss" />
                            <el-select v-model="row.reason" placeholder="原因" clearable style="width: 200px">
                                <el-option v-for="r in CRL_REASON_OPTIONS" :key="r.value" :label="r.label" :value="r.value" />
                            </el-select>
                            <el-button type="danger" :icon="Delete" circle size="small" @click="crlForm.revoked.splice(idx, 1)" />
                        </div>
                        <el-form-item>
                            <el-button type="primary" link @click="crlForm.revoked.push({ serial: '', date: '', reason: null })">
                                <el-icon><Plus /></el-icon> 添加吊销条目
                            </el-button>
                            <span class="form-hint" style="margin-left: 12px;">可不添加条目，生成空 CRL</span>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" class="generate-btn" :loading="crlLoading" @click="generateCrlAction">生成 CRL</el-button>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card v-if="crlOutput">
                    <template #header>
                        <div class="card-header"><span>生成结果</span></div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item label="CRL (PEM)">
                            <CopyTextarea v-model="crlOutput" type="textarea" :rows="10" readonly />
                        </el-form-item>
                        <p v-if="crlMeta" class="form-hint">算法 {{ crlMeta.algorithm }} · 条目 {{ crlMeta.revokedCount }} · 本次 {{ crlMeta.thisUpdate }} · 下次 {{ crlMeta.nextUpdate }}</p>
                        <div class="result-actions">
                            <el-button type="primary" plain @click="openInParse(crlOutput)">在证书解析中打开</el-button>
                            <el-button @click="downloadCrlPem">下载 CRL.pem</el-button>
                        </div>
                    </el-form>
                </el-card>
            </el-tab-pane>
        </el-tabs>
    </div>
</template>

<script setup>
import { ref, reactive, watch, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import CopyTextarea from './component/copy_textarea.vue'
import { trackEvent } from '@/utils/use-analytics'
import { useI18n } from 'vue-i18n'
import certTool from '@/utils/certTool.js'
import sm2SelfSignCert from '@/utils/sm2SelfSignCert.js'
import { generateCrl, createPkcs12, downloadBytes, downloadPem, REASON_OPTIONS } from '@/utils/certCrl.js'
import { ensureX509 } from '@/utils/loadX509.js'

const { t } = useI18n()
const router = useRouter()
const CRL_REASON_OPTIONS = REASON_OPTIONS

const openInParse = (pem) => {
    if (!pem?.trim()) return
    sessionStorage.setItem('cert-parse-input', pem)
    router.push('/cert_parse')
}

const downloadP12Bundle = async (certPem, keyPem, nameHint = 'certificate') => {
    try {
        if (!certPem?.trim() || !keyPem?.trim()) {
            ElMessage.warning('需要同时有证书和私钥才能打包 PKCS#12')
            return
        }
        const password = window.prompt('请设置 P12 密码（可留空）', '') ?? ''
        const bytes = await createPkcs12({
            certPem,
            keyPem,
            password,
            friendlyName: nameHint
        })
        downloadBytes(bytes, `${nameHint}.p12`, 'application/x-pkcs12')
        ElMessage.success('PKCS#12 已下载（支持 RSA / ECC / SM2）')
    } catch (e) {
        ElMessage.error(e.message || 'PKCS#12 打包失败')
    }
}


const SCENARIOS = {
    tlsServer: {
        keyUsage: ['DigitalSignature', 'KeyEncipherment'],
        extendedKeyUsage: ['ServerAuth'],
        signAsCA: false,
        subjectAltNamesHint: true
    },
    tlsClient: {
        keyUsage: ['DigitalSignature'],
        extendedKeyUsage: ['ClientAuth'],
        signAsCA: false
    },
    codeSign: {
        keyUsage: ['DigitalSignature'],
        extendedKeyUsage: ['CodeSigning'],
        signAsCA: false
    },
    ca: {
        keyUsage: ['DigitalSignature', 'KeyCertSign', 'CrlSign'],
        extendedKeyUsage: [],
        signAsCA: true
    }
}

const SCENARIO_OPTIONS = [
    { value: 'tlsServer', label: 'TLS 服务器' },
    { value: 'tlsClient', label: 'TLS 客户端' },
    { value: 'codeSign', label: '代码签名' },
    { value: 'ca', label: 'CA' }
]

const KU_TO_SM2 = {
    DigitalSignature: 'digitalSignature',
    NonRepudiation: 'nonRepudiation',
    KeyEncipherment: 'keyEncipherment',
    DataEncipherment: 'dataEncipherment',
    KeyAgreement: 'keyAgreement',
    KeyCertSign: 'keyCertSign',
    CrlSign: 'cRLSign',
    EncipherOnly: 'encipherOnly',
    DecipherOnly: 'decipherOnly'
}

const applyScenario = (target, name) => {
    const preset = SCENARIOS[name]
    if (!preset) return
    if (target === sm2Form) {
        target.keyUsage = preset.keyUsage.map((k) => KU_TO_SM2[k] || k)
        target.extendedKeyUsage = preset.extendedKeyUsage.map((k) => sm2SelfSignCert.extendedKeyUsageOID(k))
        target.isCA = preset.signAsCA
    } else {
        target.keyUsage = [...preset.keyUsage]
        target.extendedKeyUsage = [...preset.extendedKeyUsage]
        target.signAsCA = preset.signAsCA
    }
}

const createCertParams = () => ({
    days: 365,
    validityMode: 'days',
    notBefore: '',
    notAfter: '',
    serialNumber: '',
    keyUsage: ['DigitalSignature', 'KeyEncipherment', 'DataEncipherment'],
    extendedKeyUsage: ['ServerAuth', 'ClientAuth'],
    signAsCA: false,
    subjectAltNames: ''
})

// ====== 密钥对生成 Tab ======
const form = reactive({
    alg: 'ECC-P-256',
    commonName: 'your-domain.com',
    organization: '',
    organizationUnit: '',
    organizationUint: '',
    country: '',
    state: '',
    locality: '',
    street: '',
    email: '',
    customDN: [],
    ...createCertParams()
})

watch(() => form.organizationUnit, (v) => { form.organizationUint = v })

const formScenario = ref('')

const certFlag = ref(false)
const certSignFlag = ref(false)
const publicKeyFlag = ref(false)
const cert = ref('')
const certificateSigning = ref('')
const generatedPublicKey = ref('')
const generatedPrivateKey = ref('')

// ====== CSR签发 Tab ======
const csrForm = reactive({
    ...createCertParams(),
    sanMode: 'csr',
    csr: '',
    certCA: '',
    privateKeyCA: ''
})

const csrScenario = ref('')
const issueCert = ref('')
const csrIssuing = ref(false)

// ====== 公钥签发 Tab ======
const publicForm = reactive({
    commonName: 'your-domain.com',
    organization: '',
    organizationUnit: '',
    organizationUint: '',
    country: '',
    state: '',
    locality: '',
    street: '',
    email: '',
    customDN: [],
    publicKey: '',
    certCA: '',
    privateKeyCA: '',
    ...createCertParams()
})

watch(() => publicForm.organizationUnit, (v) => { publicForm.organizationUint = v })

const publicScenario = ref('')
const publicCert = ref('')

// ====== 算法 / 用法列表（中文标签） ======
const algList = [
    { value: 'ECC-P-256', label: 'ECC (P-256) — 推荐' },
    { value: 'ECC-P-384', label: 'ECC (P-384)' },
    { value: 'ECC-P-521', label: 'ECC (P-521)' },
    { value: 'RSA-2048', label: 'RSA (2048)' },
    { value: 'RSA-4096', label: 'RSA (4096)' },
    { value: 'SM2', label: 'SM2（国密）' }
]

const KeyUsageList = [
    { value: 'DigitalSignature', label: '数字签名' },
    { value: 'NonRepudiation', label: '不可否认' },
    { value: 'KeyEncipherment', label: '密钥加密' },
    { value: 'DataEncipherment', label: '数据加密' },
    { value: 'KeyAgreement', label: '密钥协商' },
    { value: 'KeyCertSign', label: '证书签发 (CA)' },
    { value: 'CrlSign', label: 'CRL 签名' },
    { value: 'EncipherOnly', label: '仅加密' },
    { value: 'DecipherOnly', label: '仅解密' }
]

/** SM2 页使用 RFC 驼峰键名，与 encodeKeyUsage 一致 */
const Sm2KeyUsageList = [
    { value: 'digitalSignature', label: '数字签名' },
    { value: 'nonRepudiation', label: '不可否认' },
    { value: 'keyEncipherment', label: '密钥加密' },
    { value: 'dataEncipherment', label: '数据加密' },
    { value: 'keyAgreement', label: '密钥协商' },
    { value: 'keyCertSign', label: '证书签发 (CA)' },
    { value: 'cRLSign', label: 'CRL 签名' },
    { value: 'encipherOnly', label: '仅加密' },
    { value: 'decipherOnly', label: '仅解密' }
]

const extendedKeyUsageList = [
    { value: 'ServerAuth', label: '服务器认证' },
    { value: 'ClientAuth', label: '客户端认证' },
    { value: 'CodeSigning', label: '代码签名' },
    { value: 'EmailProtection', label: '邮件保护' },
    { value: 'IpsecEndSystem', label: 'IPsec 终端' },
    { value: 'IpsecTunnel', label: 'IPsec 隧道' },
    { value: 'IpsecUser', label: 'IPsec 用户' },
    { value: 'TimeStamping', label: '时间戳' },
    { value: 'OCSPSigning', label: 'OCSP 签名' },
    { value: 'Wireless', label: '无线' }
]

const Sm2EkuList = extendedKeyUsageList.map(item => ({
    value: sm2SelfSignCert.extendedKeyUsageOID(item.value),
    label: item.label
}))

// ====== 自定义DN管理 ======
const addCustomDN = () => { form.customDN.push({ oid: '', value: '' }) }
const removeCustomDN = (idx) => { form.customDN.splice(idx, 1) }
const addPublicCustomDN = () => { publicForm.customDN.push({ oid: '', value: '' }) }
const removePublicCustomDN = (idx) => { publicForm.customDN.splice(idx, 1) }

// ====== 密钥对生成 ======
const clearOutput = () => {
    certificateSigning.value = ''
    generatedPublicKey.value = ''
    generatedPrivateKey.value = ''
    cert.value = ''
}

const generateKeyPair = async () => {
    certSignFlag.value = false
    certFlag.value = false
    publicKeyFlag.value = true
    clearOutput()
    const data = await certTool.generateKeyPair(form)
    if (!data) return
    generatedPublicKey.value = data.public_key
    generatedPrivateKey.value = data.private_key
}

const generateCsr = async () => {
    certSignFlag.value = true
    certFlag.value = false
    publicKeyFlag.value = true
    clearOutput()
    const data = await certTool.generateCsr(form)
    if (!data) return
    certificateSigning.value = data.csr
    generatedPublicKey.value = data.public_key
    generatedPrivateKey.value = data.private_key
}

const generateSelfSign = async () => {
    certSignFlag.value = false
    certFlag.value = true
    publicKeyFlag.value = true
    clearOutput()
    const data = await certTool.generateSelfSign(form)
    if (!data) return
    cert.value = data.cer
    generatedPublicKey.value = data.public_key
    generatedPrivateKey.value = data.private_key
}

const generateSelfSignCsr = async () => {
    if (!certificateSigning.value?.trim() || !generatedPrivateKey.value?.trim()) {
        ElMessage.warning('请先生成 CSR 与私钥')
        return
    }
    certSignFlag.value = true
    certFlag.value = true
    publicKeyFlag.value = false
    const data = await certTool.generateSelfSignCsr(form, certificateSigning.value, generatedPrivateKey.value)
    if (!data) return
    cert.value = data.cer
}

const issueFromCsr = async () => {
    csrIssuing.value = true
    try {
        const data = await certTool.sign(csrForm)
        if (!data) return
        const pem = data.cer || data.certificate || ''
        if (!pem) {
            ElMessage.error('签发未返回证书内容')
            return
        }
        issueCert.value = pem
        ElMessage.success('证书签发成功')
        trackEvent('Buttons', 'IssueCertFromCSR', 'generate')
    } catch (e) {
        console.error(e)
        ElMessage.error('CSR 签发失败：' + (e.message || e))
    } finally {
        csrIssuing.value = false
    }
}

const publicSign = async () => {
    try {
        const data = await certTool.publicSign(publicForm)
        if (!data) return
        const pem = data.cer || data.certificate || ''
        if (!pem) {
            ElMessage.error('签发未返回证书内容')
            return
        }
        publicCert.value = pem
        ElMessage.success('证书签发成功')
        trackEvent('Buttons', 'IssueCertFromPublicKey', 'generate')
    } catch (e) {
        console.error(e)
        ElMessage.error('公钥签发失败：' + (e.message || e))
    }
}

// ====== SM2 自签名证书 ======
const sm2Form = reactive({
    commonName: 'sm2-test.example.com',
    organization: '',
    organizationUnit: '',
    country: '',
    state: '',
    locality: '',
    street: '',
    days: 365,
    validityMode: 'days',
    notBefore: '',
    notAfter: '',
    serialNumber: '',
    keyUsage: ['digitalSignature', 'keyEncipherment', 'dataEncipherment'],
    extendedKeyUsage: ['1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2'],
    isCA: false,
    subjectAltNames: '',
    customDN: []
})

const sm2Scenario = ref('')
const sm2Certificate = ref('')
const sm2PublicKey = ref('')
const sm2PrivateKey = ref('')
const sm2CertInfo = ref({
    serialNumber: '',
    notBefore: '',
    notAfter: '',
    publicKeyHex: ''
})

const addSm2CustomDN = () => { sm2Form.customDN.push({ oid: '', value: '' }) }
const removeSm2CustomDN = (idx) => { sm2Form.customDN.splice(idx, 1) }

const generateSM2SelfSignCert = async () => {
    try {
        const subjectAltName = sm2Form.subjectAltNames
            .split('\n')
            .map((line) => line.trim())
            .filter((line) => line.length > 0)

        const keyUsage = {}
        sm2Form.keyUsage.forEach((usage) => { keyUsage[usage] = true })

        const customDN = sm2Form.customDN
            .filter((item) => item.oid && item.value)
            .map((item) => ({ oid: item.oid, value: item.value }))

        const result = sm2SelfSignCert.generateSelfSignedCertificate({
            commonName: sm2Form.commonName,
            organization: sm2Form.organization,
            organizationUnit: sm2Form.organizationUnit,
            country: sm2Form.country,
            state: sm2Form.state,
            locality: sm2Form.locality,
            street: sm2Form.street,
            customDN,
            days: sm2Form.days,
            notBefore: sm2Form.validityMode === 'range' && sm2Form.notBefore ? new Date(sm2Form.notBefore) : undefined,
            notAfter: sm2Form.validityMode === 'range' && sm2Form.notAfter ? new Date(sm2Form.notAfter) : undefined,
            serialNumberHex: sm2Form.serialNumber || '',
            keyUsage,
            extendedKeyUsage: sm2Form.extendedKeyUsage,
            isCA: sm2Form.isCA,
            subjectAltName
        })

        sm2Certificate.value = result.certificate
        sm2PublicKey.value = result.publicKey
        sm2PrivateKey.value = result.privateKey
        sm2CertInfo.value = {
            serialNumber: result.serialNumber,
            notBefore: result.notBefore,
            notAfter: result.notAfter,
            publicKeyHex: result.publicKeyHex
        }

        ElMessage({ message: 'SM2 自签名证书生成成功', type: 'success' })
        trackEvent('Buttons', 'SM2SelfSignCert', 'generate')
    } catch (error) {
        console.error('SM2证书生成失败:', error)
        ElMessage({ message: 'SM2 证书生成失败：' + error.message, type: 'error' })
    }
}

// ====== CRL 生成 ======
const crlForm = reactive({
    nextUpdateDays: 30,
    crlNumber: '1',
    certCA: '',
    privateKeyCA: '',
    revoked: [{ serial: '', date: '', reason: null }]
})
const crlOutput = ref('')
const crlMeta = ref(null)
const crlLoading = ref(false)

const generateCrlAction = async () => {
    crlLoading.value = true
    crlOutput.value = ''
    crlMeta.value = null
    try {
        const revoked = crlForm.revoked
            .filter(r => r.serial && String(r.serial).trim())
            .map(r => ({
                serial: String(r.serial).trim(),
                date: r.date ? new Date(r.date) : new Date(),
                reason: r.reason
            }))
        const result = await generateCrl(crlForm.certCA, crlForm.privateKeyCA, {
            revoked,
            nextUpdateDays: crlForm.nextUpdateDays,
            crlNumber: crlForm.crlNumber
        })
        crlOutput.value = result.crl
        crlMeta.value = result
        ElMessage.success(`CRL 生成成功（${result.algorithm}）`)
        trackEvent('Buttons', 'GenerateCRL', 'generate')
    } catch (e) {
        console.error(e)
        ElMessage.error('CRL 生成失败：' + (e.message || e))
    } finally {
        crlLoading.value = false
    }
}

const downloadCrlPem = () => {
    if (!crlOutput.value) return
    downloadPem(crlOutput.value, 'crl.pem')
}

// 进入页面时预加载 x509.js，避免首次点生成再等网络
onMounted(() => {
    ensureX509().catch(() => {})
})
</script>

<style scoped>
.cert-form {
  max-width: 820px;
}

.section-label {
  font-weight: 600;
  color: #007aff;
  font-size: 14px;
}

.custom-dn-row {
  display: flex;
  gap: 8px;
  margin: 0 0 12px 140px;
  align-items: center;
  max-width: 680px;
}

.custom-dn-row-inline {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
  align-items: center;
}

.dn-oid {
  flex: 0 0 200px;
}

.dn-val {
  flex: 1;
}

.tool-container .el-divider {
  margin: 20px 0 14px;
}

.tab-tip-alert {
  margin-bottom: 16px;
}

.tab-tip-alert :deep(.el-alert__content) {
  width: 100%;
}

.form-hint {
  margin: 6px 0 0;
  font-size: 12px;
  color: #909399;
  line-height: 1.5;
}

.crl-entry-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin: 0 0 12px 140px;
  max-width: 900px;
}

.crl-serial {
  flex: 1;
  min-width: 160px;
}

.result-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 8px;
}

.private-key-collapse {
  margin-bottom: 16px;
  border: none;
}

.private-key-collapse :deep(.el-collapse-item__header) {
  color: #e6a23c;
  font-size: 13px;
}

@media (max-width: 768px) {
  .custom-dn-row {
    margin-left: 0;
  }
}
</style>
