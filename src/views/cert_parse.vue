<!--
 * @Author: wangzhengnan
 * @Date: 2026-01-16 17:45:45
 * @LastEditTime: 2026-01-21 10:51:29
 * @LastEditors: wangzhengnan
 * @FilePath: \crypt-tools\src\views\cert_parse.vue
 * @Description: 证书解析工具（基于 ASN1.js）
-->
<template>
    <div class="tool-container">
        <el-alert class="tool-tips" type="info" :closable="false" show-icon>
            <template #title>使用提示</template>
            <ul class="tool-tips-list">
                <li>支持解析：X.509 证书、CSR、CRL、公钥（SPKI / PKCS#1 RSA）。粘贴 PEM 或纯 Base64，也可上传文件。</li>
                <li>点「解析」后先看概览摘要；「文字解读」看字段说明，「ASN.1 结构」树可悬停查看偏移/长度/取值。</li>
                <li>解析后可导出 JSON/PEM/DER；证书可一键「去验链」「去对比」。RSA/ECC 会尝试验签，国密 SM2 可能无法本地校验。</li>
            </ul>
        </el-alert>

        <el-card class="settings-card">
            <template #header>
                <div class="card-header">
                    <span>输入内容</span>
                </div>
            </template>
            <el-alert
                type="success"
                :closable="false"
                show-icon
                class="input-tip-alert"
            >
                <template #title>操作步骤</template>
                <ol class="tool-tips-list tool-tips-ol">
                    <li>在「粘贴文本」中填入 PEM/Base64，或切换到「上传文件」选择/拖拽证书文件。</li>
                    <li>点击「解析」，系统会自动识别类型并展示对应字段。</li>
                    <li>对照「文字解读」核对业务字段；需要对照标准结构时切换到「ASN.1」并悬停节点。</li>
                </ol>
            </el-alert>
            <el-form label-position="top">
                <el-tabs v-model="inputSourceTab" class="input-source-tabs">
                    <el-tab-pane label="粘贴文本" name="pem">
                        <el-form-item label="PEM / Base64" class="input-tab-item">
                            <el-input
                                v-model="certInput"
                                type="textarea"
                                :rows="8"
                                placeholder="粘贴证书、CSR、CRL 或公钥（PEM 或纯 Base64）。例如：-----BEGIN CERTIFICATE----- / CERTIFICATE REQUEST / X509 CRL / PUBLIC KEY"
                            />
                        </el-form-item>
                    </el-tab-pane>
                    <el-tab-pane label="上传文件" name="file">
                        <el-form-item label="选择证书文件" class="input-tab-item">
                            <div
                                class="upload-zone"
                                :class="{ 'is-dragover': isDragOver }"
                                @click="triggerFileInput"
                                @dragover.prevent="isDragOver = true"
                                @dragleave.prevent="isDragOver = false"
                                @drop.prevent="onFileDrop"
                            >
                                <el-icon class="upload-icon"><Upload /></el-icon>
                                <p class="upload-text">点击选择文件，或将文件拖拽到此处</p>
                                <p class="upload-hint">支持 .pem .crt .cer .der .csr .crl .pub .p7b 等</p>
                                <span v-if="uploadedFileName" class="upload-filename">{{ uploadedFileName }}</span>
                            </div>
                            <input
                                ref="fileInputRef"
                                type="file"
                                accept=".pem,.crt,.cer,.der,.csr,.crl,.pub,.p7b,.key"
                                style="display: none"
                                @change="onFileChange"
                            />
                        </el-form-item>
                    </el-tab-pane>
                </el-tabs>
                <el-form-item>
                    <el-button type="primary" @click="parseInput">解析</el-button>
                    <el-button @click="clearAll">清空</el-button>
                </el-form-item>
            </el-form>
        </el-card>

        <div v-if="parsedKind" class="parse-result">
            <!-- 摘要 -->
            <el-card class="result-card summary-card">
                <template #header>
                    <div class="card-header">
                        <span>解析结果概览</span>
                        <span class="cert-type-badge" :class="kindBadgeClass">{{ kindLabel }}</span>
                    </div>
                </template>
                <p v-if="plainSummary" class="plain-summary">{{ plainSummary }}</p>
                <el-alert
                    v-if="verifyResult"
                    :title="verifyResult.message"
                    :type="verifyResult.type"
                    show-icon
                    :closable="false"
                    class="verify-banner"
                />
                <div v-if="parsedKind" class="parse-actions">
                    <el-button size="small" @click="exportJsonReport">导出 JSON 报告</el-button>
                    <el-button size="small" @click="exportPem" :disabled="!certInput.trim()">导出 PEM</el-button>
                    <el-button size="small" @click="exportDer" :disabled="!lastParsedDer">导出 DER</el-button>
                    <el-button v-if="parsedKind === 'cert'" size="small" type="primary" plain @click="goCertChain">去验链</el-button>
                    <el-button v-if="parsedKind === 'cert'" size="small" type="primary" plain @click="goCertCompare">去对比</el-button>
                </div>
                <div class="cert-summary">
                    <template v-if="parsedKind === 'cert'">
                        <el-tag v-if="certInfo.user" type="primary" class="summary-tag">主体: {{ certInfo.user }}</el-tag>
                        <el-tag v-if="certInfo.certType" type="primary" class="summary-tag">{{ certInfo.certType }}</el-tag>
                        <el-tag v-if="certInfo.keyLength" type="primary" class="summary-tag">密钥长度: {{ certInfo.keyLength }}</el-tag>
                        <el-tag v-if="certInfo.hashAlgorithm" type="info" class="summary-tag">哈希: {{ certInfo.hashAlgorithm }}</el-tag>
                        <el-tag :type="certInfo.isExpired ? 'danger' : 'success'" class="summary-tag">
                            {{ certInfo.isExpired ? '已过期 / 未生效' : '证书有效' }}
                        </el-tag>
                        <el-tag v-if="!certInfo.isExpired && certInfo.daysUntilExpiry !== ''"
                            :type="certInfo.daysUntilExpiry < 30 ? 'warning' : 'success'" class="summary-tag">
                            剩余 {{ certInfo.daysUntilExpiry }} 天
                        </el-tag>
                        <el-tag v-if="certInfo.isSelfSigned" type="warning" class="summary-tag">自签名证书</el-tag>
                    </template>
                    <template v-else-if="parsedKind === 'csr'">
                        <el-tag v-if="csrInfo.cn" type="primary" class="summary-tag">申请主体: {{ csrInfo.cn }}</el-tag>
                        <el-tag v-if="csrInfo.keyType" type="primary" class="summary-tag">{{ csrInfo.keyType }}</el-tag>
                        <el-tag v-if="csrInfo.keyLength" type="info" class="summary-tag">{{ csrInfo.keyLength }}</el-tag>
                        <el-tag v-if="csrInfo.sigAlg" type="info" class="summary-tag">签名: {{ csrInfo.sigAlg }}</el-tag>
                    </template>
                    <template v-else-if="parsedKind === 'crl'">
                        <el-tag v-if="crlInfo.issuerCn" type="primary" class="summary-tag">颁发者: {{ crlInfo.issuerCn }}</el-tag>
                        <el-tag v-if="crlInfo.thisUpdate" type="info" class="summary-tag">本次更新: {{ crlInfo.thisUpdate }}</el-tag>
                        <el-tag v-if="crlInfo.nextUpdate" type="info" class="summary-tag">下次更新: {{ crlInfo.nextUpdate }}</el-tag>
                        <el-tag type="warning" class="summary-tag">吊销条目: {{ crlInfo.revokedCount }}</el-tag>
                    </template>
                    <template v-else-if="parsedKind === 'pubkey' || parsedKind === 'pubkey-rsa'">
                        <el-tag v-if="pubInfo.keyType" type="primary" class="summary-tag">{{ pubInfo.keyType }}</el-tag>
                        <el-tag v-if="pubInfo.keyLength" type="info" class="summary-tag">{{ pubInfo.keyLength }}</el-tag>
                        <el-tag v-if="pubInfo.algorithm" type="info" class="summary-tag">{{ pubInfo.algorithm }}</el-tag>
                    </template>
                </div>
            </el-card>

            <div class="view-switch">
                <el-radio-group v-model="viewMode" size="default">
                    <el-radio-button value="text">文字解读</el-radio-button>
                    <el-radio-button value="asn">ASN.1 结构</el-radio-button>
                </el-radio-group>
                <span class="view-switch-hint">{{ viewMode === 'text' ? '通俗字段说明，适合日常查看' : 'DER 的 ASN.1 树，悬停节点可看偏移/长度/取值' }}</span>
            </div>

            <!-- ASN.1 结构视图 -->
            <el-card v-show="viewMode === 'asn'" class="result-card asn-card">
                <template #header>
                    <div class="card-header">
                        <span>ASN.1 结构</span>
                        <el-button class="header-extra" size="small" @click="expandAllAsn">全部展开</el-button>
                    </div>
                </template>
                <p class="section-desc">鼠标悬停节点可查看偏移、长度与取值说明。类型名后附带中文释义。</p>
                <el-tree
                    v-if="asnTreeData.length"
                    :key="asnTreeKey"
                    ref="asnTreeRef"
                    :data="asnTreeData"
                    node-key="id"
                    :props="{ label: 'label', children: 'children' }"
                    :default-expanded-keys="asnDefaultExpanded"
                    class="asn-tree"
                >
                    <template #default="{ data }">
                        <el-tooltip placement="right" :show-after="180" effect="light" popper-class="asn-tip-popper">
                            <template #content>
                                <div class="asn-tip">
                                    <div class="asn-tip-row"><span class="k">偏移 Offset</span><span class="v">{{ data.offset }}</span></div>
                                    <div class="asn-tip-desc">该节点在 DER 编码中的起始字节位置</div>
                                    <div class="asn-tip-row"><span class="k">长度 Length</span><span class="v">{{ data.lengthLabel }}</span></div>
                                    <div class="asn-tip-desc">头部 {{ data.headerLen }} 字节 + 内容 {{ data.contentLen }} 字节</div>
                                    <div v-if="data.encapsulates" class="asn-tip-row encaps">（包含子结构 / encapsulates）</div>
                                    <div v-if="data.typeZh" class="asn-tip-row"><span class="k">类型说明</span><span class="v">{{ data.typeZh }}</span></div>
                                    <div class="asn-tip-row"><span class="k">值 Value</span></div>
                                    <pre class="asn-tip-value">{{ data.valuePreview || '—' }}</pre>
                                </div>
                            </template>
                            <div class="asn-node">
                                <span class="asn-type">{{ data.typeName }}</span>
                                <span v-if="data.typeZh" class="asn-type-zh">{{ data.typeZh }}</span>
                                <span v-if="data.shortValue" class="asn-val">{{ data.shortValue }}</span>
                            </div>
                        </el-tooltip>
                    </template>
                </el-tree>
                <el-empty v-else description="暂无 ASN.1 数据" :image-size="64" />
            </el-card>

            <div v-show="viewMode === 'text'" class="text-view">
            <!-- ========== 证书文字解读 ========== -->
            <template v-if="parsedKind === 'cert'">
            <!-- 基本信息 -->
            <el-card class="result-card">
                <template #header><div class="card-header"><span>基本信息</span></div></template>
                <div class="field-list">
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">版本 (Version)</div>
                            <div class="field-hint">X.509 证书版本号，常见为 V3</div>
                        </div>
                        <div class="field-value">{{ certInfo.version || '—' }}</div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">序列号 (Serial Number)</div>
                            <div class="field-hint">由颁发者分配的唯一标识，用于吊销和追踪</div>
                        </div>
                        <div class="field-value mono-copy">
                            <span class="mono-text">{{ certInfo.serialNumber || '—' }}</span>
                            <el-button v-if="certInfo.serialNumber" link type="primary" size="small" @click="copyToClipboard(certInfo.serialNumber, '序列号')">复制</el-button>
                        </div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">签名算法 (Signature Algorithm)</div>
                            <div class="field-hint">签发本证书时使用的算法，例如 SM2withSM3、SHA256withRSA</div>
                        </div>
                        <div class="field-value">{{ certInfo.signatureAlgorithm || '—' }}</div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">哈希算法 (Hash)</div>
                            <div class="field-hint">签名过程中使用的摘要算法</div>
                        </div>
                        <div class="field-value">
                            <el-tag v-if="certInfo.hashAlgorithm" type="info" size="small">{{ certInfo.hashAlgorithm }}</el-tag>
                            <span v-else>—</span>
                        </div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">是否自签名</div>
                            <div class="field-hint">颁发者与主题相同，通常为根证书或测试证书</div>
                        </div>
                        <div class="field-value">
                            <el-tag :type="certInfo.isSelfSigned ? 'warning' : 'success'" size="small">
                                {{ certInfo.isSelfSigned ? '是（自签名）' : '否（由 CA 签发）' }}
                            </el-tag>
                        </div>
                    </div>
                </div>
            </el-card>

            <!-- 颁发者 -->
            <el-card class="result-card">
                <template #header><div class="card-header"><span>颁发者 (Issuer)</span></div></template>
                <p class="section-desc">签发该证书的 CA 或实体身份信息</p>
                <div v-if="certInfo.issuerDN.length" class="dn-table">
                    <div v-for="(item, idx) in certInfo.issuerDN" :key="'issuer-' + idx" class="field-row">
                        <div class="field-meta">
                            <div class="field-name">{{ item.zh }} <span class="field-code">({{ item.type }})</span></div>
                            <div class="field-hint">{{ item.desc }}</div>
                        </div>
                        <div class="field-value mono-text">{{ item.value }}</div>
                    </div>
                </div>
                <div class="dn-full">
                    <span class="dn-full-label">完整 DN：</span>
                    <span class="mono-text">{{ certInfo.issuer || '—' }}</span>
                </div>
            </el-card>

            <!-- 主题 -->
            <el-card class="result-card">
                <template #header><div class="card-header"><span>主题 (Subject)</span></div></template>
                <p class="section-desc">证书持有者（被证明身份的实体）信息</p>
                <div v-if="certInfo.subjectDN.length" class="dn-table">
                    <div v-for="(item, idx) in certInfo.subjectDN" :key="'subject-' + idx" class="field-row">
                        <div class="field-meta">
                            <div class="field-name">{{ item.zh }} <span class="field-code">({{ item.type }})</span></div>
                            <div class="field-hint">{{ item.desc }}</div>
                        </div>
                        <div class="field-value mono-text">{{ item.value }}</div>
                    </div>
                </div>
                <div class="dn-full">
                    <span class="dn-full-label">完整 DN：</span>
                    <span class="mono-text">{{ certInfo.subject || '—' }}</span>
                </div>
            </el-card>

            <!-- 有效期 -->
            <el-card class="result-card">
                <template #header><div class="card-header"><span>有效期</span></div></template>
                <div class="field-list">
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">生效时间 (Not Before)</div>
                            <div class="field-hint">证书从此时间起开始有效</div>
                        </div>
                        <div class="field-value">{{ certInfo.notBefore || '—' }}</div>
                        <div v-if="certInfo.notBeforeRaw" class="field-sub mono-text">原始: {{ certInfo.notBeforeRaw }}</div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">失效时间 (Not After)</div>
                            <div class="field-hint">证书在此时间之后失效</div>
                        </div>
                        <div class="field-value">{{ certInfo.notAfter || '—' }}</div>
                        <div v-if="certInfo.notAfterRaw" class="field-sub mono-text">原始: {{ certInfo.notAfterRaw }}</div>
                    </div>
                    <div class="field-row" v-if="certInfo.validityDays !== ''">
                        <div class="field-meta">
                            <div class="field-name">有效期总天数</div>
                            <div class="field-hint">从生效到失效的总天数</div>
                        </div>
                        <div class="field-value">{{ certInfo.validityDays }} 天</div>
                    </div>
                    <div class="field-row" v-if="certInfo.daysUntilExpiry !== ''">
                        <div class="field-meta">
                            <div class="field-name">距离过期</div>
                            <div class="field-hint">相对当前时间的剩余有效天数</div>
                        </div>
                        <div class="field-value">
                            <el-tag :type="certInfo.isExpired ? 'danger' : certInfo.daysUntilExpiry < 30 ? 'warning' : 'success'" size="small">
                                {{ certInfo.isExpired ? '已过期 / 未生效' : certInfo.daysUntilExpiry + ' 天后过期' }}
                            </el-tag>
                        </div>
                    </div>
                </div>
            </el-card>

            <!-- 公钥信息 -->
            <el-card class="result-card">
                <template #header><div class="card-header"><span>公钥信息</span></div></template>
                <div class="field-list">
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">公钥算法</div>
                            <div class="field-hint">公钥使用的算法类型及 OID</div>
                        </div>
                        <div class="field-value">{{ certInfo.publicKeyAlgorithm || '—' }}</div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">公钥类型</div>
                            <div class="field-hint">如 RSA、SM2、ECC 等</div>
                        </div>
                        <div class="field-value">
                            <el-tag v-if="certInfo.certType" :type="certInfo.certType === 'SM2' ? 'warning' : 'primary'" size="small">{{ certInfo.certType }}</el-tag>
                            <span v-else>—</span>
                        </div>
                    </div>
                    <div class="field-row" v-if="certInfo.keyLength">
                        <div class="field-meta">
                            <div class="field-name">密钥长度</div>
                            <div class="field-hint">公钥位长，越长通常越安全（如 RSA 2048、SM2 256）</div>
                        </div>
                        <div class="field-value"><el-tag type="primary" size="small">{{ certInfo.keyLength }}</el-tag></div>
                    </div>
                    <div class="field-row" v-if="certInfo.publicKeyDetails">
                        <div class="field-meta">
                            <div class="field-name">公钥详细参数</div>
                            <div class="field-hint">如 RSA 的模数与指数，或椭圆曲线参数</div>
                        </div>
                        <div class="field-value">
                            <pre class="mono-block">{{ certInfo.publicKeyDetails }}</pre>
                        </div>
                    </div>
                    <div class="field-row">
                        <div class="field-meta">
                            <div class="field-name">证书签名算法</div>
                            <div class="field-hint">证书外层声明的签名算法（应与 TBS 内一致）</div>
                        </div>
                        <div class="field-value">{{ certInfo.certSignatureAlgorithm || '—' }}</div>
                    </div>
                </div>

                <el-collapse class="raw-collapse">
                    <el-collapse-item title="结构公钥数据（SubjectPublicKeyInfo）" name="spki">
                        <p class="field-hint" style="margin-bottom: 8px;">包含算法标识与公钥的完整 ASN.1 结构</p>
                        <el-tabs v-model="publicKeyTab">
                            <el-tab-pane label="Base64" name="base64">
                                <div class="copy-field-wrapper">
                                    <el-input v-model="certInfo.publicKeyBase64" type="textarea" :rows="4" readonly size="small" />
                                    <el-button type="success" size="small" style="margin-top: 8px;" :disabled="!certInfo.publicKeyBase64" @click="copyToClipboard(certInfo.publicKeyBase64, '公钥数据')">复制</el-button>
                                </div>
                            </el-tab-pane>
                            <el-tab-pane label="Hex / Bit" name="bit">
                                <div class="copy-field-wrapper">
                                    <el-input v-model="certInfo.publicKeyBits" type="textarea" :rows="4" readonly size="small" />
                                    <el-button type="success" size="small" style="margin-top: 8px;" :disabled="!certInfo.publicKeyBits" @click="copyToClipboard(certInfo.publicKeyBits, '公钥 Bit')">复制</el-button>
                                </div>
                            </el-tab-pane>
                        </el-tabs>
                    </el-collapse-item>
                    <el-collapse-item title="裸公钥（subjectPublicKey BIT STRING）" name="raw">
                        <p class="field-hint" style="margin-bottom: 8px;">仅公钥比特串本身，不含算法包装</p>
                        <el-tabs v-model="rawPublicKeyTab">
                            <el-tab-pane label="Base64" name="base64">
                                <div class="copy-field-wrapper">
                                    <el-input v-model="certInfo.rawPublicKeyBase64" type="textarea" :rows="4" readonly size="small" />
                                    <el-button type="success" size="small" style="margin-top: 8px;" :disabled="!certInfo.rawPublicKeyBase64" @click="copyToClipboard(certInfo.rawPublicKeyBase64, '裸公钥')">复制</el-button>
                                </div>
                            </el-tab-pane>
                            <el-tab-pane label="Hex / Bit" name="bit">
                                <div class="copy-field-wrapper">
                                    <el-input v-model="certInfo.rawPublicKeyBits" type="textarea" :rows="4" readonly size="small" />
                                    <el-button type="success" size="small" style="margin-top: 8px;" :disabled="!certInfo.rawPublicKeyBits" @click="copyToClipboard(certInfo.rawPublicKeyBits, '裸公钥 Bit')">复制</el-button>
                                </div>
                            </el-tab-pane>
                        </el-tabs>
                    </el-collapse-item>
                    <el-collapse-item title="签名值 (Signature Value)" name="sig">
                        <p class="field-hint" style="margin-bottom: 8px;">CA 用私钥对证书 TBS 内容签名后的结果</p>
                        <div class="copy-field-wrapper">
                            <el-input v-model="certInfo.signatureValueBase64" type="textarea" :rows="4" readonly size="small" />
                            <el-button type="success" size="small" style="margin-top: 8px;" :disabled="!certInfo.signatureValueBase64" @click="copyToClipboard(certInfo.signatureValueBase64, '签名值')">复制</el-button>
                        </div>
                    </el-collapse-item>
                </el-collapse>
            </el-card>

            <!-- 扩展 -->
            <el-card class="result-card">
                <template #header><div class="card-header"><span>证书扩展</span></div></template>
                <p class="section-desc">优先展示通俗说明；下方「证书原文」为解析出的技术内容（OID、原始字段值等），便于对照标准。</p>

                <div v-if="certInfo.extensionList.length" class="ext-all-list">
                    <div v-for="(ext, idx) in certInfo.extensionList" :key="'ext-' + idx" class="ext-all-item">
                        <div class="ext-all-head">
                            <span class="ext-all-name">{{ ext.zh }}</span>
                            <el-tag v-if="ext.critical" type="danger" size="small">关键扩展</el-tag>
                            <el-tag v-else type="info" size="small" effect="plain">可选</el-tag>
                        </div>
                        <div class="ext-all-desc">{{ ext.desc }}</div>
                        <div class="ext-all-plain">{{ ext.plain || ext.summary }}</div>
                        <div class="ext-all-tech">
                            <div class="ext-all-tech-label">证书原文</div>
                            <pre class="ext-all-summary">{{ ext.summary }}</pre>
                            <div class="ext-all-oid">OID：{{ ext.oid }}</div>
                        </div>
                    </div>
                </div>
                <el-empty v-else description="未检测到扩展字段（可能是较旧的 v1/v2 证书）" :image-size="64" />

                <div class="ext-block" v-if="certInfo.keyUsageItems.length" style="margin-top: 20px;">
                    <div class="ext-title">密钥用法 · 可读标签</div>
                    <div class="ext-hint">规定私钥允许的用途；标签为人话，括号内为证书字段名</div>
                    <div class="tag-list">
                        <el-tooltip v-for="item in certInfo.keyUsageItems" :key="item.code" :content="item.desc" placement="top">
                            <el-tag type="primary" class="usage-tag" effect="plain">
                                <span class="tag-zh">{{ item.zh }}</span>
                                <span class="tag-en">{{ item.code }}</span>
                            </el-tag>
                        </el-tooltip>
                    </div>
                </div>

                <div class="ext-block" v-if="certInfo.ekuItems.length">
                    <div class="ext-title">扩展密钥用法 · 可读标签</div>
                    <div class="ext-hint">更细粒度的用途限制；悬停可看 OID 或英文名</div>
                    <div class="tag-list">
                        <el-tooltip v-for="item in certInfo.ekuItems" :key="item.oid || item.zh" :content="item.oid || item.desc" placement="top">
                            <el-tag type="success" class="usage-tag" effect="plain">
                                <span class="tag-zh">{{ item.zh }}</span>
                                <span v-if="item.en" class="tag-en">{{ item.en }}</span>
                            </el-tag>
                        </el-tooltip>
                    </div>
                </div>

                <div class="ext-block" v-if="certInfo.sanItems.length">
                    <div class="ext-title">主题备用名称 · 可读列表</div>
                    <div class="ext-hint">证书还可绑定的域名、IP、邮箱等（浏览器校验主要看这里）</div>
                    <div class="san-list">
                        <div v-for="(item, idx) in certInfo.sanItems" :key="'san-' + idx" class="san-item">
                            <el-tag size="small" type="info">{{ item.typeZh }}</el-tag>
                            <span class="mono-text">{{ item.value }}</span>
                        </div>
                    </div>
                </div>

                <div class="field-list">
                    <div class="field-row" v-if="certInfo.basicConstraints">
                        <div class="field-meta">
                            <div class="field-name">基本约束 (Basic Constraints)</div>
                            <div class="field-hint">是否为 CA，以及可签发下级证书的路径长度限制</div>
                        </div>
                        <div class="field-value">{{ certInfo.basicConstraints }}</div>
                    </div>
                    <div class="field-row" v-if="certInfo.subjectKeyIdentifier">
                        <div class="field-meta">
                            <div class="field-name">主体密钥标识符 (SKI)</div>
                            <div class="field-hint">本证书公钥的标识，便于在证书链中关联</div>
                        </div>
                        <div class="field-value mono-copy">
                            <span class="mono-text">{{ certInfo.subjectKeyIdentifier }}</span>
                            <el-button link type="primary" size="small" @click="copyToClipboard(certInfo.subjectKeyIdentifier, 'SKI')">复制</el-button>
                        </div>
                    </div>
                    <div class="field-row" v-if="certInfo.authorityKeyIdentifier">
                        <div class="field-meta">
                            <div class="field-name">颁发者密钥标识符 (AKI)</div>
                            <div class="field-hint">指向签发本证书所用的 CA 公钥标识</div>
                        </div>
                        <div class="field-value mono-copy">
                            <span class="mono-text">{{ certInfo.authorityKeyIdentifier }}</span>
                            <el-button link type="primary" size="small" @click="copyToClipboard(certInfo.authorityKeyIdentifier, 'AKI')">复制</el-button>
                        </div>
                    </div>
                    <div class="field-row" v-if="certInfo.authorityInfoAccess">
                        <div class="field-meta">
                            <div class="field-name">授权信息访问 (AIA)</div>
                            <div class="field-hint">CA 证书下载地址、OCSP 查询地址等</div>
                        </div>
                        <div class="field-value"><pre class="mono-block">{{ certInfo.authorityInfoAccess }}</pre></div>
                    </div>
                    <div class="field-row" v-if="certInfo.crlDistributionPoints">
                        <div class="field-meta">
                            <div class="field-name">CRL 分发点</div>
                            <div class="field-hint">证书吊销列表（CRL）的下载地址</div>
                        </div>
                        <div class="field-value"><pre class="mono-block">{{ certInfo.crlDistributionPoints }}</pre></div>
                    </div>
                    <div class="field-row" v-if="certInfo.certTemplate">
                        <div class="field-meta">
                            <div class="field-name">证书模板 (微软 ADCS)</div>
                            <div class="field-hint">企业 CA 签发时使用的证书模板名称或 OID</div>
                        </div>
                        <div class="field-value">{{ certInfo.certTemplate }}</div>
                    </div>
                </div>
            </el-card>

            <!-- 指纹 -->
            <el-card v-if="certInfo.fingerprintSHA256 || certInfo.fingerprintSHA1" class="result-card">
                <template #header><div class="card-header"><span>证书指纹</span></div></template>
                <p class="section-desc">对整张证书 DER 编码做哈希，可用于唯一比对与信任钉扎</p>
                <div class="field-list">
                    <div class="field-row" v-if="certInfo.fingerprintSHA256">
                        <div class="field-meta">
                            <div class="field-name">SHA-256 指纹</div>
                            <div class="field-hint">推荐使用，抗碰撞能力更强</div>
                        </div>
                        <div class="field-value mono-copy">
                            <span class="mono-text">{{ certInfo.fingerprintSHA256 }}</span>
                            <el-button link type="primary" size="small" @click="copyToClipboard(certInfo.fingerprintSHA256, 'SHA-256 指纹')">复制</el-button>
                        </div>
                    </div>
                    <div class="field-row" v-if="certInfo.fingerprintSHA1">
                        <div class="field-meta">
                            <div class="field-name">SHA-1 指纹</div>
                            <div class="field-hint">旧系统兼容用，安全性较弱，仅供参考</div>
                        </div>
                        <div class="field-value mono-copy">
                            <span class="mono-text">{{ certInfo.fingerprintSHA1 }}</span>
                            <el-button link type="primary" size="small" @click="copyToClipboard(certInfo.fingerprintSHA1, 'SHA-1 指纹')">复制</el-button>
                        </div>
                    </div>
                </div>
            </el-card>
            </template>

            <!-- ========== CSR ========== -->
            <template v-else-if="parsedKind === 'csr'">
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>证书请求 (CSR) 信息</span></div></template>
                    <div class="field-list">
                        <div class="field-row">
                            <div class="field-meta">
                                <div class="field-name">版本</div>
                                <div class="field-hint">PKCS#10 请求版本，一般为 0（显示为 v1）</div>
                            </div>
                            <div class="field-value">{{ csrInfo.version || '—' }}</div>
                        </div>
                        <div class="field-row">
                            <div class="field-meta">
                                <div class="field-name">签名算法</div>
                                <div class="field-hint">申请者用私钥签名本请求时使用的算法</div>
                            </div>
                            <div class="field-value">{{ csrInfo.sigAlg || '—' }}</div>
                        </div>
                        <div class="field-row" v-if="csrInfo.hashAlgorithm">
                            <div class="field-meta">
                                <div class="field-name">哈希算法</div>
                                <div class="field-hint">签名过程使用的摘要算法</div>
                            </div>
                            <div class="field-value"><el-tag type="info" size="small">{{ csrInfo.hashAlgorithm }}</el-tag></div>
                        </div>
                    </div>
                </el-card>
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>申请主体 (Subject)</span></div></template>
                    <div v-if="csrInfo.subjectDN.length" class="dn-table">
                        <div v-for="(item, idx) in csrInfo.subjectDN" :key="'csr-s-' + idx" class="field-row">
                            <div class="field-meta">
                                <div class="field-name">{{ item.zh }} <span class="field-code">({{ item.type }})</span></div>
                                <div class="field-hint">{{ item.desc }}</div>
                            </div>
                            <div class="field-value mono-text">{{ item.value }}</div>
                        </div>
                    </div>
                    <div class="dn-full"><span class="dn-full-label">完整 DN：</span><span class="mono-text">{{ csrInfo.subject || '—' }}</span></div>
                </el-card>
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>请求中的公钥</span></div></template>
                    <div class="field-list">
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">公钥类型</div><div class="field-hint">将写入未来证书的公钥算法</div></div>
                            <div class="field-value">{{ csrInfo.keyType || '—' }}</div>
                        </div>
                        <div class="field-row" v-if="csrInfo.keyLength">
                            <div class="field-meta"><div class="field-name">密钥长度</div><div class="field-hint">公钥位长</div></div>
                            <div class="field-value">{{ csrInfo.keyLength }}</div>
                        </div>
                        <div class="field-row" v-if="csrInfo.keyDetails">
                            <div class="field-meta"><div class="field-name">公钥参数</div><div class="field-hint">算法相关细节</div></div>
                            <div class="field-value"><pre class="mono-block">{{ csrInfo.keyDetails }}</pre></div>
                        </div>
                        <div class="field-row" v-if="csrInfo.publicKeyBase64">
                            <div class="field-meta"><div class="field-name">公钥 (Base64)</div><div class="field-hint">SubjectPublicKeyInfo</div></div>
                            <div class="field-value mono-copy">
                                <span class="mono-text">{{ csrInfo.publicKeyBase64 }}</span>
                                <el-button link type="primary" size="small" @click="copyToClipboard(csrInfo.publicKeyBase64, '公钥')">复制</el-button>
                            </div>
                        </div>
                    </div>
                </el-card>
                <el-card v-if="csrInfo.challengePassword" class="result-card">
                    <template #header><div class="card-header"><span>Challenge Password</span></div></template>
                    <p class="section-desc">PKCS#10 属性 1.2.840.113549.1.9.7，部分 CA 用于验证 CSR 来源。</p>
                    <div class="field-value mono-text">{{ csrInfo.challengePassword }}</div>
                </el-card>
                <el-card v-if="csrInfo.requestedSan || csrInfo.requestedKeyUsage || csrInfo.requestedEku || csrInfo.attributes.length" class="result-card">
                    <template #header><div class="card-header"><span>扩展请求 (extensionRequest)</span></div></template>
                    <p class="section-desc">CSR 中通过 PKCS#9 extensionRequest 携带的期望扩展。</p>
                    <div class="field-list">
                        <div v-if="csrInfo.requestedSan" class="field-row">
                            <div class="field-meta"><div class="field-name">主题备用名称 (SAN)</div></div>
                            <div class="field-value"><pre class="mono-block">{{ csrInfo.requestedSan }}</pre></div>
                        </div>
                        <div v-if="csrInfo.requestedKeyUsage" class="field-row">
                            <div class="field-meta"><div class="field-name">密钥用法 (Key Usage)</div></div>
                            <div class="field-value">{{ csrInfo.requestedKeyUsage }}</div>
                        </div>
                        <div v-if="csrInfo.requestedEku" class="field-row">
                            <div class="field-meta"><div class="field-name">扩展密钥用法 (EKU)</div></div>
                            <div class="field-value">{{ csrInfo.requestedEku }}</div>
                        </div>
                        <div v-if="csrInfo.attributes.length" class="field-row">
                            <div class="field-meta"><div class="field-name">全部 PKCS#10 属性</div></div>
                            <div class="field-value">
                                <el-tag v-for="(a, i) in csrInfo.attributes" :key="'csr-attr-' + i" size="small" style="margin: 2px 4px 2px 0;">
                                    {{ a.name }} ({{ a.oid }})
                                </el-tag>
                            </div>
                        </div>
                    </div>
                </el-card>
            </template>

            <!-- ========== CRL ========== -->
            <template v-else-if="parsedKind === 'crl'">
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>证书吊销列表 (CRL)</span></div></template>
                    <div class="field-list">
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">版本</div><div class="field-hint">CRL 版本</div></div>
                            <div class="field-value">{{ crlInfo.version || '—' }}</div>
                        </div>
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">签名算法</div><div class="field-hint">CA 签署本 CRL 使用的算法</div></div>
                            <div class="field-value">{{ crlInfo.sigAlg || '—' }}</div>
                        </div>
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">本次更新 (thisUpdate)</div><div class="field-hint">本 CRL 的发布时间</div></div>
                            <div class="field-value">{{ crlInfo.thisUpdate || '—' }}</div>
                        </div>
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">下次更新 (nextUpdate)</div><div class="field-hint">预计发布下一版 CRL 的时间</div></div>
                            <div class="field-value">{{ crlInfo.nextUpdate || '—' }}</div>
                        </div>
                        <div v-if="crlInfo.aki" class="field-row">
                            <div class="field-meta"><div class="field-name">颁发者密钥标识符 (AKI)</div><div class="field-hint">2.5.29.35</div></div>
                            <div class="field-value mono-text">{{ crlInfo.aki }}</div>
                        </div>
                        <div v-if="crlInfo.crlNumber" class="field-row">
                            <div class="field-meta"><div class="field-name">CRL 序号</div><div class="field-hint">2.5.29.20</div></div>
                            <div class="field-value">{{ crlInfo.crlNumber }}</div>
                        </div>
                        <div v-if="crlInfo.extensionsSummary.length" class="field-row">
                            <div class="field-meta"><div class="field-name">CRL 扩展摘要</div></div>
                            <div class="field-value">
                                <div v-for="(ext, i) in crlInfo.extensionsSummary" :key="'crl-ext-' + i" class="ext-summary-line">
                                    <el-tag size="small" type="info">{{ ext.name }}</el-tag>
                                    <span class="mono-text">{{ ext.summary || '—' }}</span>
                                </div>
                            </div>
                        </div>
                    </div>
                </el-card>
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>颁发者 (Issuer)</span></div></template>
                    <div v-if="crlInfo.issuerDN.length" class="dn-table">
                        <div v-for="(item, idx) in crlInfo.issuerDN" :key="'crl-i-' + idx" class="field-row">
                            <div class="field-meta">
                                <div class="field-name">{{ item.zh }} <span class="field-code">({{ item.type }})</span></div>
                                <div class="field-hint">{{ item.desc }}</div>
                            </div>
                            <div class="field-value mono-text">{{ item.value }}</div>
                        </div>
                    </div>
                    <div class="dn-full"><span class="dn-full-label">完整 DN：</span><span class="mono-text">{{ crlInfo.issuer || '—' }}</span></div>
                </el-card>
                <el-card class="result-card">
                    <template #header>
                        <div class="card-header card-header-filter">
                            <span>吊销条目 ({{ filteredRevoked.length }}<template v-if="revokedFilter"> / {{ crlInfo.revokedCount }}</template>)</span>
                            <el-input
                                v-model="revokedFilter"
                                size="small"
                                clearable
                                placeholder="按序列号筛选"
                                class="revoked-filter-input"
                            />
                        </div>
                    </template>
                    <el-table v-if="filteredRevoked.length" :data="filteredRevoked" stripe size="small" max-height="420">
                        <el-table-column prop="serial" label="序列号" min-width="220" show-overflow-tooltip />
                        <el-table-column prop="date" label="吊销时间" min-width="180" />
                        <el-table-column prop="reason" label="原因" min-width="140" />
                    </el-table>
                    <el-empty v-else description="本 CRL 暂无吊销条目" :image-size="64" />
                </el-card>
            </template>

            <!-- ========== 公钥 ========== -->
            <template v-else-if="parsedKind === 'pubkey' || parsedKind === 'pubkey-rsa'">
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>公钥信息</span></div></template>
                    <div class="field-list">
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">格式</div><div class="field-hint">{{ parsedKind === 'pubkey-rsa' ? 'PKCS#1 RSA 公钥' : 'X.509 SubjectPublicKeyInfo (SPKI)' }}</div></div>
                            <div class="field-value">{{ parsedKind === 'pubkey-rsa' ? 'RSA Public Key' : 'SubjectPublicKeyInfo' }}</div>
                        </div>
                        <div class="field-row">
                            <div class="field-meta"><div class="field-name">算法 / 类型</div><div class="field-hint">公钥算法</div></div>
                            <div class="field-value">{{ pubInfo.keyType || pubInfo.algorithm || '—' }}</div>
                        </div>
                        <div class="field-row" v-if="pubInfo.keyLength">
                            <div class="field-meta"><div class="field-name">密钥长度</div><div class="field-hint">公钥位长</div></div>
                            <div class="field-value">{{ pubInfo.keyLength }}</div>
                        </div>
                        <div class="field-row" v-if="pubInfo.keyDetails">
                            <div class="field-meta"><div class="field-name">详细参数</div><div class="field-hint">如模数、指数或曲线</div></div>
                            <div class="field-value"><pre class="mono-block">{{ pubInfo.keyDetails }}</pre></div>
                        </div>
                        <div class="field-row" v-if="pubInfo.publicKeyBase64">
                            <div class="field-meta"><div class="field-name">公钥数据 (Base64)</div><div class="field-hint">可复制用于其他工具</div></div>
                            <div class="field-value mono-copy">
                                <span class="mono-text">{{ pubInfo.publicKeyBase64 }}</span>
                                <el-button link type="primary" size="small" @click="copyToClipboard(pubInfo.publicKeyBase64, '公钥')">复制</el-button>
                            </div>
                        </div>
                    </div>
                </el-card>
            </template>

            <template v-else>
                <el-card class="result-card">
                    <template #header><div class="card-header"><span>未能识别为常见类型</span></div></template>
                    <p class="section-desc">已成功解码 ASN.1，可切换到「ASN.1 结构」查看原始节点。若这是私有格式，可对照 OID 自行解读。</p>
                </el-card>
            </template>
            </div>
        </div>
    </div>
</template>

<script setup>
import { ref, reactive, onMounted, computed } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Upload } from '@element-plus/icons-vue'
import {
    formatAsnTime,
    downloadText,
    downloadBytes,
    pemWrap,
    parseCsrAttributes,
    parseCrlExtensions,
    verifyX509Signature,
    inputToPem,
    pemTypeForKind
} from '@/utils/certParseHelpers.js'

const router = useRouter()

const badgeClass = (type) => {
    const t = String(type || '').toLowerCase()
    if (t.includes('sm2')) return 'sm2'
    if (t.includes('rsa')) return 'rsa'
    if (t.includes('ecc') || t.includes('ec')) return 'ecc'
    if (t.includes('ed')) return 'ed'
    return 'unknown'
}

const parsedKind = ref('') // cert | csr | crl | pubkey | pubkey-rsa | unknown
const plainSummary = ref('')
const viewMode = ref('text')
const asnTreeData = ref([])
const asnDefaultExpanded = ref([])
const asnTreeRef = ref(null)
const asnTreeKey = ref(0)
const verifyResult = ref(null)
const revokedFilter = ref('')
const lastParsedDer = ref(null)

const csrInfo = reactive({
    version: '',
    subject: '',
    subjectDN: [],
    cn: '',
    sigAlg: '',
    hashAlgorithm: '',
    keyType: '',
    keyLength: '',
    keyDetails: '',
    publicKeyBase64: '',
    challengePassword: '',
    requestedSan: '',
    requestedKeyUsage: '',
    requestedEku: '',
    attributes: []
})

const crlInfo = reactive({
    version: '',
    issuer: '',
    issuerDN: [],
    issuerCn: '',
    sigAlg: '',
    thisUpdate: '',
    thisUpdateRaw: '',
    nextUpdate: '',
    nextUpdateRaw: '',
    aki: '',
    crlNumber: '',
    extensionsSummary: [],
    revokedCount: 0,
    revoked: []
})

const pubInfo = reactive({
    algorithm: '',
    keyType: '',
    keyLength: '',
    keyDetails: '',
    publicKeyBase64: ''
})

const KIND_META = {
    cert: { label: 'X.509 证书', cls: 'rsa' },
    csr: { label: '证书请求 CSR', cls: 'ecc' },
    crl: { label: '吊销列表 CRL', cls: 'ed' },
    pubkey: { label: '公钥 SPKI', cls: 'sm2' },
    'pubkey-rsa': { label: 'RSA 公钥', cls: 'rsa' },
    unknown: { label: 'ASN.1 数据', cls: 'unknown' }
}

const kindLabel = computed(() => KIND_META[parsedKind.value]?.label || '已解析')
const kindBadgeClass = computed(() => KIND_META[parsedKind.value]?.cls || 'unknown')

const filteredRevoked = computed(() => {
    const q = String(revokedFilter.value || '').trim().toLowerCase()
    if (!q) return crlInfo.revoked
    return crlInfo.revoked.filter(r => String(r.serial || '').toLowerCase().includes(q))
})

const ASN_TYPE_ZH = {
    SEQUENCE: '序列（有序结构）',
    SET: '集合',
    INTEGER: '整数',
    BIT_STRING: '比特串',
    OCTET_STRING: '八位字节串',
    OBJECT_IDENTIFIER: '对象标识符 (OID)',
    BOOLEAN: '布尔值',
    NULL: '空',
    UTF8String: 'UTF-8 字符串',
    PrintableString: '可打印字符串',
    IA5String: 'IA5 字符串（ASCII）',
    TeletexString: 'Teletex 字符串',
    BMPString: 'BMP 字符串',
    UTCTime: 'UTC 时间',
    GeneralizedTime: '通用时间',
    ENUMERATED: '枚举',
    NumericString: '数字字符串',
    VisibleString: '可见字符串'
}

const isTimeNode = (n) => n?.tag?.tagClass === 0 && (n.tag.tagNumber === 0x17 || n.tag.tagNumber === 0x18)
const isBitString = (n) => n?.tag?.tagClass === 0 && n.tag.tagNumber === 0x03
const isSequence = (n) => n?.tag?.tagClass === 0 && n.tag.tagNumber === 0x10
const isInteger = (n) => n?.tag?.tagClass === 0 && n.tag.tagNumber === 0x02

/** 将 ASN1.js 节点转为 el-tree 数据（含悬停详情） */
const buildAsnTree = (node, id = '0') => {
    if (!node) return null
    let typeName = 'Node'
    try { typeName = node.typeName?.() || typeName } catch (e) { /* ignore */ }

    let fullContent = ''
    try {
        const c = node.content?.(2000)
        fullContent = c == null ? '' : String(c)
    } catch (e) {
        fullContent = ''
    }

    const shortValue = fullContent
        ? fullContent.replace(/\s+/g, ' ').trim().slice(0, 100) + (fullContent.length > 100 ? '…' : '')
        : ''

    const headerLen = Number(node.header) || 0
    const contentLen = Math.abs(Number(node.length) || 0)
    const offset = typeof node.posStart === 'function' ? node.posStart() : (node.stream?.pos ?? 0)
    const encapsulates = !!(node.sub && node.sub.length)
    const typeZh = ASN_TYPE_ZH[typeName] || (typeName.startsWith('[') ? '上下文特定标签' : 'ASN.1 节点')

    const item = {
        id,
        label: typeName,
        typeName,
        typeZh,
        shortValue,
        offset,
        headerLen,
        contentLen,
        lengthLabel: `${headerLen}+${contentLen}`,
        encapsulates,
        valuePreview: fullContent || (encapsulates ? `（包含 ${node.sub.length} 个子节点）` : '—'),
        children: []
    }

    if (node.sub && node.sub.length) {
        node.sub.forEach((child, i) => {
            const childNode = buildAsnTree(child, `${id}-${i}`)
            if (childNode) item.children.push(childNode)
        })
    }
    if (!item.children.length) delete item.children
    return item
}

const collectExpandedKeys = (nodes, depth = 0, maxDepth = 2, acc = []) => {
    if (!nodes) return acc
    for (const n of nodes) {
        if (depth < maxDepth) acc.push(n.id)
        if (n.children) collectExpandedKeys(n.children, depth + 1, maxDepth, acc)
    }
    return acc
}

const expandAllAsn = () => {
    const all = []
    const walk = (nodes) => {
        (nodes || []).forEach(n => {
            all.push(n.id)
            if (n.children) walk(n.children)
        })
    }
    walk(asnTreeData.value)
    asnDefaultExpanded.value = all
    // el-tree 需要通过 store 展开
    const tree = asnTreeRef.value
    if (tree) {
        all.forEach(key => {
            const node = tree.getNode(key)
            if (node) node.expand()
        })
    }
}

let ASN1Lib = null
let Base64Lib = null

// 触发文件选择框
const triggerFileInput = () => {
    fileInputRef.value?.click()
}

// 读取文件并填充到 certInput
const readCertFile = (file) => {
    if (!file) return
    const name = file.name.toLowerCase()
    uploadedFileName.value = file.name

    // 统一用 ArrayBuffer 读取，根据首字节判断是 DER 还是文本
    const reader = new FileReader()
    reader.onload = async (e) => {
        const bytes = new Uint8Array(e.target.result)
        if (bytes[0] === 0x30) {
            // 二进制 DER，转 Base64
            let binary = ''
            bytes.forEach(b => binary += String.fromCharCode(b))
            certInput.value = btoa(binary)
        } else {
            // 文本格式（PEM / Base64）
            certInput.value = new TextDecoder().decode(bytes).trim()
        }
        await parseInput()
    }
    reader.readAsArrayBuffer(file)
}

// input[type=file] change 事件
const onFileChange = (e) => {
    const file = e.target.files?.[0]
    if (file) readCertFile(file)
    // 重置 input，允许重复选同一文件
    e.target.value = ''
}

// 拖拽 drop 事件
const onFileDrop = (e) => {
    isDragOver.value = false
    const file = e.dataTransfer?.files?.[0]
    if (file) readCertFile(file)
}

// 加载 ASN1.js 库的函数
const loadASN1Lib = async () => {
    if (ASN1Lib && Base64Lib) {
        return { ASN1: ASN1Lib, Base64: Base64Lib }
    }
    try {
        // @lapo/asn1js 使用 ES 模块，需要从各自的文件导入
        const asn1Module = await import('@lapo/asn1js/asn1.js')
        const base64Module = await import('@lapo/asn1js/base64.js')
        
        if (asn1Module.ASN1 && base64Module.Base64) {
            ASN1Lib = asn1Module.ASN1
            Base64Lib = base64Module.Base64
            return { ASN1: ASN1Lib, Base64: Base64Lib }
        }
    } catch (e) {
    }
    
    // 方法2: 如果 npm 导入失败，尝试从全局变量获取（需要原生 script 引入）
    if (typeof window !== 'undefined') {
        // 尝试直接访问全局变量（根据原生 HTML 的使用方式）
        ASN1Lib = window.ASN1
        Base64Lib = window.Base64
        
        if (ASN1Lib && Base64Lib) {
            console.log('成功从全局变量导入 ASN1.js')
            return { ASN1: ASN1Lib, Base64: Base64Lib }
        }
        
        // 尝试通过 require（如果在全局环境中定义了）
        if (window.require) {
            try {
                ASN1Lib = window.require('./asn1')
                Base64Lib = window.require('./base64')
                if (ASN1Lib && Base64Lib) {
                    return { ASN1: ASN1Lib, Base64: Base64Lib }
                }
            } catch (e) {
                // 忽略
            }
        }
    }    
    return null
}

const certInput = ref('')
const inputSourceTab = ref('pem')
const fileInputRef = ref(null)
const isDragOver = ref(false)
const uploadedFileName = ref('')
const publicKeyTab = ref('base64')
const rawPublicKeyTab = ref('base64')
const certInfo = reactive({
    version: '',
    serialNumber: '',
    signatureAlgorithm: '',
    issuer: '',
    subject: '',
    user: '',
    uid: '',
    notBefore: '',
    notAfter: '',
    notBeforeRaw: '',
    notAfterRaw: '',
    publicKeyAlgorithm: '',
    certType: '',
    publicKeyDetails: '',
    certSignatureAlgorithm: '',
    publicKeyBase64: '',
    publicKeyBits: '',
    rawPublicKeyBase64: '',
    rawPublicKeyBits: '',
    signatureValueBase64: '',
    keyUsage: '',
    extendedKeyUsage: '',
    crlDistributionPoints: '',
    authorityKeyIdentifier: '',
    subjectKeyIdentifier: '',
    authorityInfoAccess: '',
    basicConstraints: '',
    subjectAltName: '',
    fingerprintSHA256: '',
    fingerprintSHA1: '',
    isExpired: false,
    keyLength: '',
    hashAlgorithm: '',
    isSelfSigned: false,
    validityDays: '',
    daysUntilExpiry: '',
    certTemplate: '',
    issuerDN: [],
    subjectDN: [],
    keyUsageItems: [],
    ekuItems: [],
    sanItems: [],
    extensionList: [],
    plainSummary: ''
})

const DN_FIELD_META = {
    CN: { zh: '通用名称', desc: '主体主标识，通常为域名、主机名或人名' },
    O: { zh: '组织', desc: '所属组织或公司名称' },
    OU: { zh: '组织单位', desc: '组织下属部门或业务单元' },
    C: { zh: '国家/地区', desc: '两位国家代码，如 CN、US' },
    ST: { zh: '省/州', desc: '省、州或行政区名称' },
    L: { zh: '城市', desc: '城市或地区名称' },
    STREET: { zh: '街道', desc: '街道地址' },
    E: { zh: '邮箱', desc: '电子邮箱地址' },
    EMAILADDRESS: { zh: '邮箱', desc: '电子邮箱地址' },
    UID: { zh: '用户标识', desc: '用户唯一标识符' },
    SERIALNUMBER: { zh: '序列号属性', desc: 'DN 中的序列号属性（不是证书序列号）' },
    SN: { zh: '姓氏', desc: '姓氏' },
    G: { zh: '名', desc: '名字 / Given Name' },
    T: { zh: '职位', desc: '头衔或职位' },
    DC: { zh: '域名组件', desc: 'Domain Component，常用于目录服务' }
}

const KEY_USAGE_META = {
    digitalSignature: { zh: '数字签名', desc: '可用于对数据进行数字签名验证身份' },
    nonRepudiation: { zh: '不可否认', desc: '签名后不可否认，也称 contentCommitment' },
    keyEncipherment: { zh: '密钥加密', desc: '可用于加密会话密钥等密钥材料' },
    dataEncipherment: { zh: '数据加密', desc: '可用于直接加密用户数据' },
    keyAgreement: { zh: '密钥协商', desc: '可用于密钥协商协议（如 ECDH）' },
    keyCertSign: { zh: '证书签发', desc: '可作为 CA 签发其他证书' },
    cRLSign: { zh: 'CRL 签名', desc: '可用于签署证书吊销列表' },
    encipherOnly: { zh: '仅加密', desc: '密钥协商时仅用于加密' },
    decipherOnly: { zh: '仅解密', desc: '密钥协商时仅用于解密' }
}

const SAN_TYPE_META = {
    otherName: '其他名称',
    rfc822Name: '邮箱',
    dNSName: '域名',
    x400Address: 'X.400 地址',
    directoryName: '目录名',
    ediPartyName: 'EDI 方名称',
    uniformResourceIdentifier: 'URI',
    iPAddress: 'IP 地址',
    registeredID: '注册 ID'
}

const enrichDN = (parts) => {
    if (!parts || !parts.length) return []
    return parts.map(p => {
        const meta = DN_FIELD_META[p.type] || {}
        return {
            type: p.type,
            value: p.value,
            oid: p.oid || '',
            zh: meta.zh || p.type,
            desc: meta.desc || (p.oid ? `OID: ${p.oid}` : '自定义 DN 属性')
        }
    })
}

const enrichKeyUsage = (text) => {
    if (!text) return []
    return text.split(',').map(s => s.trim()).filter(Boolean).map(token => {
        const code = token.replace(/\s*\(\d+\)\s*$/, '').trim()
        const meta = KEY_USAGE_META[code] || {}
        return {
            code,
            zh: meta.zh || code,
            desc: meta.desc || token
        }
    })
}

const enrichEKU = (text) => {
    if (!text) return []
    return text.split(',').map(s => s.trim()).filter(Boolean).map(token => {
        // "服务器身份验证 (Server Authentication)" or raw OID
        const m = token.match(/^(.+?)\s*\((.+)\)\s*$/)
        if (m) {
            return { zh: m[1].trim(), en: m[2].trim(), oid: '', desc: token }
        }
        return { zh: token, en: '', oid: token, desc: token }
    })
}

const enrichSAN = (text) => {
    if (!text) return []
    return text.split('\n').map(s => s.trim()).filter(Boolean).map(line => {
        const idx = line.indexOf(':')
        if (idx === -1) return { type: 'unknown', typeZh: '未知', value: line }
        const type = line.slice(0, idx).trim()
        const value = line.slice(idx + 1).trim()
        return {
            type,
            typeZh: SAN_TYPE_META[type] || type,
            value
        }
    })
}

// SM2 和 RSA 相关的 OID
const OID_SM2_ECC = "1.2.156.10197.1.301"
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
const OID_ED25519 = "1.3.101.112"
const OID_ED448 = "1.3.101.113"
const OID_SM2_WITH_SM3 = "1.2.156.10197.1.501"
const OID_RSA_WITH_SHA1 = "1.2.840.113549.1.1.5"
const OID_RSA_WITH_SHA256 = "1.2.840.113549.1.1.11"
const OID_RSA_WITH_SHA384 = "1.2.840.113549.1.1.12"
const OID_RSA_WITH_SHA512 = "1.2.840.113549.1.1.13"
const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
const OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
const OID_ECDSA_SHA1 = "1.2.840.10045.4.1"

const CURVE_NAMES = {
    "1.2.840.10045.3.1.7": "P-256 (secp256r1)",
    "1.3.132.0.34": "P-384 (secp384r1)",
    "1.3.132.0.35": "P-521 (secp521r1)",
    "1.3.132.0.10": "secp256k1",
    [OID_SM2_ECC]: "SM2 曲线"
}

const EXTENSION_META = {
    "2.5.29.15": { zh: '密钥用法', desc: '规定私钥允许做什么（签名、加密、签发证书等）' },
    "2.5.29.37": { zh: '扩展密钥用法', desc: '更细的用途，如网站 HTTPS、客户端认证' },
    "2.5.29.17": { zh: '主题备用名称', desc: '证书绑定的域名、IP、邮箱等，浏览器主要校验这项' },
    "2.5.29.19": { zh: '基本约束', desc: '是否为 CA，以及下级证书路径长度' },
    "2.5.29.14": { zh: '主体密钥标识符', desc: '本证书公钥的指纹标识，便于证书链关联' },
    "2.5.29.35": { zh: '颁发者密钥标识符', desc: '指向签发本证书所用 CA 公钥的标识' },
    "2.5.29.31": { zh: 'CRL 分发点', desc: '证书吊销列表下载地址' },
    "1.3.6.1.5.5.7.1.1": { zh: '授权信息访问', desc: 'CA 证书或 OCSP 查询地址' },
    "2.5.29.32": { zh: '证书策略', desc: '证书遵循的策略 OID' },
    "2.5.29.16": { zh: '私钥有效期', desc: '私钥建议使用期限' },
    "1.3.6.1.4.1.311.20.2": { zh: '证书模板名称', desc: '微软 ADCS 证书模板名称' },
    "1.3.6.1.4.1.311.21.7": { zh: '证书模板信息', desc: '微软 ADCS 模板 OID 与版本' },
    "2.5.29.9": { zh: '主体目录属性', desc: '主体的额外目录属性' },
    "2.5.29.18": { zh: '颁发者备用名称', desc: '颁发者的备用名称' },
    "2.5.29.30": { zh: '名称约束', desc: '限制本 CA 可签发的名称空间' },
    "2.5.29.36": { zh: '策略约束', desc: '对证书策略处理的约束' },
    "1.3.6.1.5.5.7.1.3": { zh: 'QC 声明', desc: '合格证书相关声明' },
    "1.3.6.1.4.1.11129.2.4.2": { zh: '证书透明度 SCT', desc: '证书透明度日志的签名时间戳列表' },
    "2.5.29.72": { zh: '备用主体公钥信息 (Catalyst)', desc: 'ITU-T X.509 混合证书中的第二算法（抗量子）公钥' },
    "2.5.29.73": { zh: '备用签名算法 (Catalyst)', desc: 'ITU-T X.509 混合证书中的第二算法（抗量子）签名算法' },
    "2.5.29.74": { zh: '备用签名值 (Catalyst)', desc: 'ITU-T X.509 混合证书中的第二算法（抗量子）签名值' },
    "1.2.156.112562.2.3.2.3": { zh: '抗量子双证书加密公钥 (ML-KEM)', desc: '双证书模式附带的 ML-KEM 加密/保护公钥 (SPKI)' }
}

/** 把扩展解析结果转成优先展示的通俗说明 */
const buildExtPlain = (extOid, summary, critical) => {
    const s = String(summary || '').trim()
    const crit = critical ? '（关键扩展：不符合时应用应拒绝该证书）' : ''

    if (extOid === OID_KEY_USAGE) {
        const items = enrichKeyUsage(s)
        if (items.length) {
            return `本证书私钥允许用于：${items.map(i => i.zh).join('、')}。${crit}`
        }
        return s ? `密钥用法：${s}${crit}` : `已声明密钥用法${crit}`
    }
    if (extOid === OID_EXTENDED_KEY_USAGE) {
        const items = enrichEKU(s)
        if (items.length) {
            return `更具体的用途包括：${items.map(i => i.zh).join('、')}。例如可用于对应业务场景的身份认证或签名。${crit}`
        }
        return s ? `扩展用途：${s}${crit}` : `已声明扩展密钥用法${crit}`
    }
    if (extOid === OID_SUBJECT_ALT_NAME) {
        const items = enrichSAN(s.replace(/；/g, '\n'))
        if (items.length) {
            const parts = items.map(i => `${i.typeZh}「${i.value}」`)
            return `除主题 DN 外，还绑定了 ${items.length} 个备用身份：${parts.join('；')}。浏览器校验域名通常看这里。${crit}`
        }
        return s ? `备用名称：${s}${crit}` : `已声明主题备用名称${crit}`
    }
    if (extOid === OID_BASIC_CONSTRAINTS) {
        const text = s || ''
        if (/CA\s*[:=]?\s*true/i.test(text) || text.startsWith('CA')) {
            const path = text.match(/pathLen[^=]*=?\s*(\d+)/i) || text.match(/路径[^0-9]*(\d+)/)
            const pathHint = path ? `下级证书路径长度限制为 ${path[1]}。` : ''
            return `这是一张 CA 证书，可以用来签发其他证书。${pathHint}${crit}`
        }
        return `这是终端实体证书（不是 CA），一般不能再签发下级证书。${crit}`
    }
    if (extOid === OID_SUBJECT_KEY_IDENTIFIER) {
        return `本证书公钥的标识（SKI），用于在证书链中快速匹配「这把公钥」。技术值见下方。${crit}`
    }
    if (extOid === OID_AUTHORITY_KEY_IDENTIFIER) {
        return `指向签发本证书的 CA 公钥标识（AKI），用于在证书链中找到正确的上级证书。技术值见下方。${crit}`
    }
    if (extOid === OID_CRL_DISTRIBUTION_POINTS) {
        const urls = (s.match(/https?:\/\/\S+/gi) || []).concat(s.match(/ldap:\/\/\S+/gi) || [])
        if (urls.length) {
            return `可从以下地址下载吊销列表（CRL）以检查证书是否被吊销：${urls.join('；')}。${crit}`
        }
        return s
            ? `本证书声明了 CRL 分发点。原始信息：${s.slice(0, 160)}${s.length > 160 ? '…' : ''}${crit}`
            : `已声明 CRL 分发点${crit}`
    }
    if (extOid === OID_AUTHORITY_INFO_ACCESS) {
        const lines = s.split(/\n+/).map(l => l.trim()).filter(Boolean)
        const readable = lines.map(line => {
            if (/ocsp/i.test(line)) return `OCSP 在线状态查询：${line.replace(/^[^:：]*[:：]\s*/, '')}`
            if (/ca\s*issuer|证书/i.test(line)) return `上级 CA 证书下载：${line.replace(/^[^:：]*[:：]\s*/, '')}`
            return line
        })
        if (readable.length) {
            return `授权信息访问：${readable.join('；')}。${crit}`
        }
        return s ? `授权信息访问：${s}${crit}` : `已声明授权信息访问${crit}`
    }
    if (extOid === OID_CERT_TEMPLATE_NAME || extOid === OID_CERT_TEMPLATE_INFO) {
        return `微软 ADCS 证书模板相关信息：${s || '已包含模板扩展'}。${crit}`
    }
    if (s && s !== '—' && !/^\(/.test(s)) {
        // 避免把大段二进制/OID 堆在前面：过长则截断并提示看原文
        const short = s.length > 180 ? s.slice(0, 180) + '…' : s
        return `扩展含义请结合名称理解。解析摘要：${short}${crit}`
    }
    return `已包含此扩展${crit || '，详见下方证书原文'}`
}

// 证书扩展 OID
const OID_KEY_USAGE = "2.5.29.15"
const OID_EXTENDED_KEY_USAGE = "2.5.29.37"
const OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"
const OID_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
const OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1"
const OID_BASIC_CONSTRAINTS = "2.5.29.19"
const OID_SUBJECT_ALT_NAME = "2.5.29.17"
const OID_CERT_TEMPLATE_NAME = "1.3.6.1.4.1.311.20.2"   // 微软CA：证书模板名称
const OID_CERT_TEMPLATE_INFO = "1.3.6.1.4.1.311.21.7"   // 微软CA：证书模板信息

// 规范化 OID：ASN1.js content() 可能带描述文字，只取数字 OID 部分
const normalizeOid = (raw) => {
    if (raw == null) return ''
    const s = String(raw).trim()
    const m = s.match(/^(\d+(?:\.\d+)*)/)
    return m ? m[1] : s.split(/[\s\n\t]/)[0]
}

// 从签名算法 OID / 描述文本提取哈希算法名称
const getHashAlgorithm = (sigAlgOid) => {
    const oid = normalizeOid(sigAlgOid)
    const map = {
        [OID_SM2_WITH_SM3]: 'SM3',
        [OID_RSA_WITH_SHA1]: 'SHA-1',
        [OID_RSA_WITH_SHA256]: 'SHA-256',
        [OID_RSA_WITH_SHA384]: 'SHA-384',
        [OID_RSA_WITH_SHA512]: 'SHA-512',
        [OID_ECDSA_SHA1]: 'SHA-1',
        [OID_ECDSA_SHA256]: 'SHA-256',
        [OID_ECDSA_SHA384]: 'SHA-384',
        [OID_ECDSA_SHA512]: 'SHA-512',
        [OID_ED25519]: 'Ed25519 内置哈希',
        [OID_ED448]: 'Ed448 内置哈希'
    }
    if (map[oid]) return map[oid]

    const lower = String(sigAlgOid || '').toLowerCase()
    if (lower.includes('sm3')) return 'SM3'
    if (lower.includes('sha512') || lower.includes('sha-512')) return 'SHA-512'
    if (lower.includes('sha384') || lower.includes('sha-384')) return 'SHA-384'
    if (lower.includes('sha256') || lower.includes('sha-256')) return 'SHA-256'
    if (lower.includes('sha224') || lower.includes('sha-224')) return 'SHA-224'
    if (lower.includes('sha1') || lower.includes('sha-1')) return 'SHA-1'
    if (lower.includes('ed25519')) return 'Ed25519 内置哈希'
    if (lower.includes('ed448')) return 'Ed448 内置哈希'
    return ''
}

// 扩展密钥用法 OID 映射
const EXTENDED_KEY_USAGE_NAMES = {
    "1.3.6.1.5.5.7.3.1": "服务器身份验证 (Server Authentication)",
    "1.3.6.1.5.5.7.3.2": "客户端身份验证 (Client Authentication)",
    "1.3.6.1.5.5.7.3.3": "代码签名 (Code Signing)",
    "1.3.6.1.5.5.7.3.4": "安全电子邮件 (Email Protection)",
    "1.3.6.1.5.5.7.3.5": "IP 安全终端系统 (IPsec End System)",
    "1.3.6.1.5.5.7.3.6": "IP 安全隧道终端 (IPsec Tunnel)",
    "1.3.6.1.5.5.7.3.7": "IP 安全用户 (IPsec User)",
    "1.3.6.1.5.5.7.3.8": "时间戳 (Time Stamping)",
    "1.3.6.1.5.5.7.3.9": "OCSP 签名 (OCSP Signing)",
    "1.2.156.10197.6.1": "SM2 加密 (SM2 Encryption)",
    "1.2.156.10197.6.2": "SM2 签名 (SM2 Signing)"
}

// 获取 OID 描述（如果 oids 对象可用）
const getOidDescription = (oid) => {
    try {
        const clean = normalizeOid(oid)
        if (typeof oids !== 'undefined' && oids[clean]) {
            return oids[clean].d || clean
        }
        // 常用 OID 映射
        const oidMap = {
            [OID_SM2_ECC]: 'SM2 椭圆曲线公钥',
            [OID_RSA_ENCRYPTION]: 'RSA 加密',
            [OID_EC_PUBLIC_KEY]: '椭圆曲线公钥 (EC)',
            [OID_ED25519]: 'Ed25519',
            [OID_ED448]: 'Ed448',
            [OID_SM2_WITH_SM3]: 'SM2withSM3',
            [OID_RSA_WITH_SHA1]: 'SHA1withRSA',
            [OID_RSA_WITH_SHA256]: 'SHA256withRSA',
            [OID_RSA_WITH_SHA384]: 'SHA384withRSA',
            [OID_RSA_WITH_SHA512]: 'SHA512withRSA',
            [OID_ECDSA_SHA1]: 'SHA1withECDSA',
            [OID_ECDSA_SHA256]: 'SHA256withECDSA',
            [OID_ECDSA_SHA384]: 'SHA384withECDSA',
            [OID_ECDSA_SHA512]: 'SHA512withECDSA',
            '2.16.840.1.101.3.4.3.17': 'ML-DSA-44 (FIPS 204)',
            '2.16.840.1.101.3.4.3.18': 'ML-DSA-65 (FIPS 204)',
            '2.16.840.1.101.3.4.3.19': 'ML-DSA-87 (FIPS 204)',
            '2.16.840.1.101.3.4.4.1': 'ML-KEM-512 (FIPS 203)',
            '2.16.840.1.101.3.4.4.2': 'ML-KEM-768 (FIPS 203)',
            '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024 (FIPS 203)',
            '2.16.840.1.101.3.4.3.20': 'SLH-DSA-SHA2-128s (FIPS 205)',
            '2.16.840.1.101.3.4.3.21': 'SLH-DSA-SHA2-128f (FIPS 205)',
            '2.16.840.1.101.3.4.3.22': 'SLH-DSA-SHA2-192s (FIPS 205)',
            '2.16.840.1.101.3.4.3.23': 'SLH-DSA-SHA2-192f (FIPS 205)',
            '2.16.840.1.101.3.4.3.24': 'SLH-DSA-SHA2-256s (FIPS 205)',
            '2.16.840.1.101.3.4.3.25': 'SLH-DSA-SHA2-256f (FIPS 205)',
            '2.16.840.1.101.3.4.3.26': 'SLH-DSA-SHAKE-128s (FIPS 205)',
            '2.16.840.1.101.3.4.3.27': 'SLH-DSA-SHAKE-128f (FIPS 205)',
            '2.16.840.1.101.3.4.3.28': 'SLH-DSA-SHAKE-192s (FIPS 205)',
            '2.16.840.1.101.3.4.3.29': 'SLH-DSA-SHAKE-192f (FIPS 205)',
            '2.16.840.1.101.3.4.3.30': 'SLH-DSA-SHAKE-256s (FIPS 205)',
            '2.16.840.1.101.3.4.3.31': 'SLH-DSA-SHAKE-256f (FIPS 205)',
            '1.3.9999.3.6': 'Falcon-512 (FN-DSA Draft)',
            '1.3.9999.3.9': 'Falcon-1024 (FN-DSA Draft)',
            '2.5.29.72': 'SubjectAltPublicKeyInfo (Catalyst)',
            '2.5.29.73': 'AltSignatureAlgorithm (Catalyst)',
            '2.5.29.74': 'AltSignatureValue (Catalyst)',
            '1.2.156.112562.2.3.2.1': 'deltaCertificateRequest (PQC Hybrid)',
            '1.2.156.112562.2.3.2.2': 'deltaCertificateRequestSignature (PQC Hybrid)',
            '1.2.156.112562.2.3.2.3': 'pqcExtensionProtectionKey (ML-KEM)'
        }
        return oidMap[clean] || clean
    } catch (e) {
        return normalizeOid(oid) || oid
    }
}

// 解析 DN（Distinguished Name）
const parseDN = (dn) => {
    if (!dn || !dn.sub) return ""
    const parts = []
    // DN 是 SEQUENCE，包含多个 RDN
    for (let i = 0; i < dn.sub.length; i++) {
        const rdn = dn.sub[i]
        // RDN 是 SET，包含多个 AttributeTypeAndValue
        if (rdn.sub) {
            for (let j = 0; j < rdn.sub.length; j++) {
                const attr = rdn.sub[j]
                if (attr.sub && attr.sub.length >= 2) {
                    const attrType = attr.sub[0].content()
                    const attrValue = attr.sub[1].content()
                    let typeName = ""
                    // 常见的属性类型 OID
                    if (attrType === "2.5.4.3" || attrType.indexOf("2.5.4.3") !== -1) typeName = "CN"
                    else if (attrType === "2.5.4.6" || attrType.indexOf("2.5.4.6") !== -1) typeName = "C"
                    else if (attrType === "2.5.4.7" || attrType.indexOf("2.5.4.7") !== -1) typeName = "L"
                    else if (attrType === "2.5.4.8" || attrType.indexOf("2.5.4.8") !== -1) typeName = "ST"
                    else if (attrType === "2.5.4.9" || attrType.indexOf("2.5.4.9") !== -1) typeName = "STREET"
                    else if (attrType === "2.5.4.10" || attrType.indexOf("2.5.4.10") !== -1) typeName = "O"
                    else if (attrType === "2.5.4.11" || attrType.indexOf("2.5.4.11") !== -1) typeName = "OU"
                    else if (attrType === "2.5.4.4" || attrType.indexOf("2.5.4.4") !== -1) typeName = "SN"
                    else if (attrType === "2.5.4.5" || attrType.indexOf("2.5.4.5") !== -1) typeName = "SERIALNUMBER"
                    else if (attrType === "1.2.840.113549.1.9.1" || attrType.indexOf("1.2.840.113549.1.9.1") !== -1) typeName = "E"
                    else if (attrType === "0.9.2342.19200300.100.1.1" || attrType.indexOf("0.9.2342.19200300.100.1.1") !== -1) typeName = "UID"
                    else if (attrType === "0.9.2342.19200300.100.1.25" || attrType.indexOf("0.9.2342.19200300.100.1.25") !== -1) typeName = "DC"
                    else {
                        const oidDesc = getOidDescription(attrType)
                        typeName = oidDesc !== attrType ? oidDesc : attrType
                    }
                    parts.push({ type: typeName, value: attrValue, oid: attrType })
                }
            }
        }
    }
    return parts
}

// 格式化 DN 为字符串
const formatDN = (dnParts) => {
    if (!dnParts || dnParts.length === 0) return ''
    return dnParts.map(p => `${p.type}=${p.value}`).join(', ')
}

// 从 DN 中提取特定字段
const extractField = (dnParts, fieldName) => {
    if (!dnParts || dnParts.length === 0) return ''
    const field = dnParts.find(p => p.type === fieldName)
    return field ? field.value : ''
}

// 解析时间 → 可读本地/UTC 字符串
const parseTime = (timeObj) => {
    if (!timeObj) return { raw: '', display: '', date: null }
    try {
        const raw = timeObj.content()
        const formatted = formatAsnTime(raw)
        return formatted
    } catch (e) {
        return { raw: '', display: '', date: null }
    }
}

// 解析公钥信息
const parsePublicKeyInfo = (publicKeyInfo, ASN1) => {
    if (!publicKeyInfo || !publicKeyInfo.sub || publicKeyInfo.sub.length < 2) {
        return { algorithm: "", algorithmName: "", keyType: "", publicKey: "", keyDetails: "" }
    }

    const algorithm = publicKeyInfo.sub[0]
    const publicKey = publicKeyInfo.sub[1]

    let algOid = ""
    let curveOid = ""
    if (algorithm.sub && algorithm.sub.length > 0) {
        algOid = normalizeOid(algorithm.sub[0].content())
        if (algorithm.sub.length > 1) {
            try {
                const param = algorithm.sub[1]
                if (param.tag && param.tag.tagNumber === 0x06) {
                    curveOid = normalizeOid(param.content())
                }
            } catch (e) { /* ignore */ }
        }
    }

    let keyType = ""
    let algorithmName = getOidDescription(algOid)
    let publicKeyData = ""
    let keyDetails = ""
    let keyLength = ""

    if (algOid === OID_SM2_ECC || curveOid === OID_SM2_ECC) {
        keyType = "SM2"
        algorithmName = "SM2 椭圆曲线"
        keyLength = "256 位"
        keyDetails = `曲线: SM2\n算法 OID: ${algOid}`
    } else if (algOid === OID_RSA_ENCRYPTION) {
        keyType = "RSA"
        algorithmName = "RSA"
    } else if (algOid === OID_EC_PUBLIC_KEY) {
        const curveName = CURVE_NAMES[curveOid] || curveOid || '未知曲线'
        keyType = curveOid === OID_SM2_ECC ? "SM2" : "ECC"
        algorithmName = `椭圆曲线 (${curveName})`
        if (curveName.includes('256')) keyLength = "256 位"
        else if (curveName.includes('384')) keyLength = "384 位"
        else if (curveName.includes('521')) keyLength = "521 位"
        keyDetails = `曲线: ${curveName}\n曲线 OID: ${curveOid || '—'}\n算法 OID: ${algOid}`
    } else if (algOid === OID_ED25519) {
        keyType = "Ed25519"
        algorithmName = "Ed25519"
        keyLength = "256 位"
        keyDetails = `算法 OID: ${algOid}`
    } else if (algOid === OID_ED448) {
        keyType = "Ed448"
        algorithmName = "Ed448"
        keyLength = "448 位"
        keyDetails = `算法 OID: ${algOid}`
    } else {
        keyType = algorithmName !== algOid ? algorithmName : "未知"
        keyDetails = `算法 OID: ${algOid || '—'}`
    }

    if (publicKey && ASN1) {
        try {
            publicKeyData = publicKey.toB64String()
            
            // 尝试解析公钥内容
            const keyStream = publicKey.stream
            const keyStart = publicKey.posContent()
            const keyEnd = publicKey.posEnd()
            
            if (keyStart < keyEnd) {
                const unusedBits = keyStream.get(keyStart)
                const actualKeyStart = keyStart + 1
                const rawLen = keyEnd - actualKeyStart
                
                if (keyType === "RSA" && actualKeyStart < keyEnd) {
                    // RSA 公钥结构: RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
                    try {
                        const keyDataArray = []
                        const enc = keyStream.enc
                        for (let i = actualKeyStart; i < keyEnd; i++) {
                            if (typeof enc === 'string') {
                                keyDataArray.push(enc.charCodeAt(i))
                            } else {
                                keyDataArray.push(enc[i])
                            }
                        }
                        const rsaKey = ASN1.decode(keyDataArray, 0)
                        if (rsaKey.sub && rsaKey.sub.length >= 2) {
                            const modulusNode = rsaKey.sub[0]
                            const modulus = modulusNode.content()
                            const exponent = rsaKey.sub[1].content()
                            keyDetails = `模数(N): ${modulus.substring(0, 100)}...\n指数(e): ${exponent}`
                            // 计算 RSA 密钥长度：模数字节数 × 8（去除前导 0x00 填充字节）
                            const mStart = modulusNode.posContent()
                            const mEnd = modulusNode.posEnd()
                            let bits = (mEnd - mStart) * 8
                            if (keyDataArray[mStart] === 0x00) bits -= 8
                            keyLength = `${bits} 位`
                        }
                    } catch (e) {
                        keyDetails = `RSA公钥数据长度: ${rawLen} 字节`
                    }
                } else if ((keyType === "SM2" || keyType === "ECC" || keyType === "Ed25519" || keyType === "Ed448") && actualKeyStart < keyEnd) {
                    if (!keyLength && rawLen > 1) {
                        const first = keyStream.get(actualKeyStart)
                        const pointBytes = first === 0x04 ? (rawLen - 1) / 2 : rawLen
                        keyLength = `${Math.round(pointBytes * 8)} 位`
                    }
                    keyDetails = (keyDetails ? keyDetails + '\n' : '') + `公钥原始长度: ${rawLen} 字节`
                }
            }
        } catch (e) {
            console.warn('解析公钥详情失败:', e)
        }
    }

    return {
        algorithm: algOid,
        algorithmName,
        keyType,
        publicKey: publicKeyData,
        keyDetails: keyDetails,
        keyLength: keyLength
    }
}

// 解析证书版本
const parseVersion = (tbs, index) => {
    let version = "v1"
    let currentIndex = index
    if (tbs[currentIndex].tag.tagNumber === 0 && tbs[currentIndex].tag.tagClass === 2) {
        version = "v" + (parseInt(tbs[currentIndex].sub[0].content()) + 1)
        currentIndex++
    }
    return { version, nextIndex: currentIndex }
}

// 解析签名算法
const parseSignatureAlgorithm = (tbs, index) => {
    let sigAlgOid = ""
    let sigAlgName = ""
    if (tbs[index].sub && tbs[index].sub.length > 0) {
        const raw = tbs[index].sub[0].content()
        sigAlgOid = normalizeOid(raw)
        sigAlgName = getOidDescription(sigAlgOid)
        // content() 若已带友好名，优先取 OID 后的短名
        if (sigAlgName === sigAlgOid && raw && String(raw).length > sigAlgOid.length) {
            const rest = String(raw).slice(sigAlgOid.length).trim()
            const shortName = rest.split(/[\s\n]/).filter(Boolean)[0]
            if (shortName) sigAlgName = shortName
        }
    }
    return { sigAlgOid, sigAlgName, nextIndex: index + 1 }
}

// 解析有效期
const parseValidity = (validity) => {
    let notBefore = { raw: '', display: '', date: null }
    let notAfter = { raw: '', display: '', date: null }
    if (validity.sub && validity.sub.length >= 2) {
        notBefore = parseTime(validity.sub[0])
        notAfter = parseTime(validity.sub[1])
    }
    return { notBefore, notAfter }
}

// 提取公钥原始数据（字节数组）- 根据 extractPublicKeyBase64 的逻辑提取 BIT STRING 的字节数据
const extractPublicKeyBytes = (publicKeyInfoObj) => {
    try {
        if (publicKeyInfoObj && publicKeyInfoObj.sub && publicKeyInfoObj.sub.length >= 2) {
            const publicKeyBitString = publicKeyInfoObj.sub[1]
            if (publicKeyBitString && publicKeyBitString.stream) {
                // 从 BIT STRING 的 stream 中读取字节数据（包括 tag、length 和 content）
                const stream = publicKeyBitString.stream
                const start = publicKeyBitString.posContent()
                const end = publicKeyBitString.posEnd()
                
                if (start < end) {
                    const bytes = []
                    for (let i = start; i < end; i++) {
                        bytes.push(stream.get(i))
                    }
                    return bytes
                }
            }
        }
    } catch (e) {
        console.warn('提取公钥字节数据失败:', e)
    }
    return null
}

// 提取公钥 Base64
const extractPublicKeyBase64 = (publicKeyInfoObj) => {
    try {
        if (publicKeyInfoObj && publicKeyInfoObj.sub && publicKeyInfoObj.sub.length >= 2) {
            const publicKeyBitString = publicKeyInfoObj.sub[1]
            if (publicKeyBitString) {
                return publicKeyBitString.toB64String()
            }
        }
    } catch (e) {
        console.warn('提取公钥 Base64 失败:', e)
    }
    return ""
}

// 提取公钥 Bit 字符串
const extractPublicKeyBits = (publicKeyInfoObj) => {
    try {
        const bytes = extractPublicKeyBytes(publicKeyInfoObj)
        if (bytes && bytes.length > 0) {
            // 转换为 bit 字符串
            let bitString = ""
            for (let i = 0; i < bytes.length; i++) {
                const byte = bytes[i]
                for (let bit = 7; bit >= 0; bit--) {
                    bitString += (byte >> bit) & 1 ? '1' : '0'
                }
            }
            return bitString
        }
    } catch (e) {
        console.warn('提取公钥 Bit 字符串失败:', e)
    }
    return ""
}

// 提取裸公钥原始数据（字节数组）- 从 subjectPublicKey BIT STRING 中提取（跳过 unused bits）
const extractRawPublicKeyBytes = (publicKeyInfoObj) => {
    try {
        if (publicKeyInfoObj && publicKeyInfoObj.sub && publicKeyInfoObj.sub.length >= 2) {
            const publicKeyBitString = publicKeyInfoObj.sub[1] // subjectPublicKey BIT STRING
            if (publicKeyBitString && publicKeyBitString.stream) {
                // 从 BIT STRING 的 stream 中读取原始字节数据（跳过 unused bits）
                const stream = publicKeyBitString.stream
                const start = publicKeyBitString.posContent()
                const end = publicKeyBitString.posEnd()
                
                if (start < end) {
                    // BIT STRING 的第一个字节是 unused bits，跳过
                    const unusedBits = stream.get(start)
                    const actualKeyStart = start + 1
                    
                    if (actualKeyStart < end) {
                        const bytes = []
                        for (let i = actualKeyStart; i < end; i++) {
                            bytes.push(stream.get(i))
                        }
                        return bytes
                    }
                }
            }
        }
    } catch (e) {
        console.warn('提取裸公钥字节数据失败:', e)
    }
    return null
}

// 提取裸公钥 Base64
const extractRawPublicKeyBase64 = (publicKeyInfoObj) => {
    try {
        const bytes = extractRawPublicKeyBytes(publicKeyInfoObj)
        if (bytes && bytes.length > 0) {
            // 转换为 Base64
            const binaryString = String.fromCharCode.apply(null, bytes)
            return btoa(binaryString)
        }
    } catch (e) {
        console.warn('提取裸公钥 Base64 失败:', e)
    }
    return ""
}

// 提取裸公钥 Bit 字符串
const extractRawPublicKeyBits = (publicKeyInfoObj) => {
    try {
        const bytes = extractRawPublicKeyBytes(publicKeyInfoObj)
        if (bytes && bytes.length > 0) {
            // 转换为 bit 字符串
            let bitString = ""
            for (let i = 0; i < bytes.length; i++) {
                const byte = bytes[i]
                for (let bit = 7; bit >= 0; bit--) {
                    bitString += (byte >> bit) & 1 ? '1' : '0'
                }
            }
            return bitString
        }
    } catch (e) {
        console.warn('提取裸公钥 Bit 字符串失败:', e)
    }
    return ""
}

// 提取签名值 Base64
const extractSignatureValueBase64 = (signatureValue) => {
    try {
        if (signatureValue) {
            return signatureValue.toB64String()
        }
    } catch (e) {
        console.warn('提取签名值 Base64 失败:', e)
    }
    return ""
}

// 解析密钥用法 (根据 RFC5280)
// KeyUsage ::= BIT STRING {
//   digitalSignature        (0),
//   nonRepudiation          (1), -- recent editions of X.509 have renamed this bit to contentCommitment
//   keyEncipherment         (2),
//   dataEncipherment        (3),
//   keyAgreement            (4),
//   keyCertSign             (5),
//   cRLSign                 (6),
//   encipherOnly            (7),
//   decipherOnly            (8)
// }
const parseKeyUsage = (extValue) => {
    try {
        if (!extValue) return ""
        
        // KeyUsage 的值是 BIT STRING
        let bitString = null
        if (extValue.tag.tagNumber === 0x03) {
            // 直接是 BIT STRING
            bitString = extValue
        } else if (extValue.sub && extValue.sub.length > 0) {
            // 可能是 SEQUENCE 包含 BIT STRING
            bitString = extValue.sub[0]
        }
        
        if (!bitString || bitString.tag.tagNumber !== 0x03) {
            console.warn('密钥用法不是 BIT STRING 格式')
            return ""
        }
        
        const stream = bitString.stream
        const start = bitString.posContent()
        const end = bitString.posEnd()
        
        if (start >= end) return ""
        
        // BIT STRING 的第一个字节是未使用的位数 (unused bits)
        const unusedBits = stream.get(start)
        const actualStart = start + 1
        
        // RFC5280 定义的密钥用法位标志（从位0开始）
        const usageNames = [
            "digitalSignature (0)",      // bit 0
            "nonRepudiation (1)",        // bit 1 (contentCommitment)
            "keyEncipherment (2)",      // bit 2
            "dataEncipherment (3)",     // bit 3
            "keyAgreement (4)",         // bit 4
            "keyCertSign (5)",          // bit 5
            "cRLSign (6)",              // bit 6
            "encipherOnly (7)",         // bit 7
            "decipherOnly (8)"          // bit 8
        ]
        
        const bits = []
        
        // 解析 BIT STRING 中的位
        for (let i = actualStart; i < end; i++) {
            const byte = stream.get(i)
            const byteIndex = i - actualStart
            
            // 遍历每个字节的8位
            for (let bitPos = 0; bitPos < 8; bitPos++) {
                // 计算全局位索引：字节索引 * 8 + 位位置
                const bitIndex = byteIndex * 8 + bitPos
                
                // 检查是否超过定义的位数（最多9位）
                if (bitIndex >= usageNames.length) break
                
                // 检查该位是否被设置
                // 从最高位（MSB）开始：0x80 = 10000000, 0x40 = 01000000, ...
                const bitMask = 0x80 >> bitPos
                if (byte & bitMask) {
                    bits.push(usageNames[bitIndex])
                }
            }
        }
        
        // 如果最后一个字节有未使用的位，需要跳过
        if (unusedBits > 0 && end > actualStart) {
            const lastByteIndex = end - actualStart - 1
            const lastByte = stream.get(end - 1)
            // 移除未使用位对应的标志（如果有的话）
            // 这里通常不需要特殊处理，因为未使用的位不会影响已解析的位
        }
        
        return bits.length > 0 ? bits.join(", ") : ""
    } catch (e) {
        console.warn('解析密钥用法失败:', e)
        return ""
    }
}

// 解析扩展密钥用法
const parseExtendedKeyUsage = (extValue) => {
    try {
        if (!extValue) return ""
        
        // ExtendedKeyUsage ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
        // KeyPurposeId ::= OBJECT IDENTIFIER
        
        let oidList = null
        if (extValue.tag.tagNumber === 0x10 && extValue.sub) {
            // SEQUENCE of OIDs
            oidList = extValue.sub
        } else if (extValue.sub && extValue.sub.length > 0) {
            oidList = extValue.sub
        }
        
        if (!oidList) return ""
        const usages = []
        for (let i = 0; i < oidList.length; i++) {
            const usageOid = oidList[i]
            if (usageOid && usageOid.tag.tagNumber === 0x06) { // OBJECT IDENTIFIER
                const oid = usageOid.content()
                const usageName = EXTENDED_KEY_USAGE_NAMES[oid] || oid
                usages.push(usageName)
            }
        }
        
        return usages.length > 0 ? usages.join(", ") : ""
    } catch (e) {
        console.warn('解析扩展密钥用法失败:', e)
        return ""
    }
}

// 解析 CRL 颁发点 (根据 RFC5280)
// CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
// DistributionPoint ::= SEQUENCE {
//   distributionPoint [0] DistributionPointName OPTIONAL,
//   reasons [1] ReasonFlags OPTIONAL,
//   cRLIssuer [2] GeneralNames OPTIONAL
// }
// DistributionPointName ::= CHOICE {
//   fullName [0] GeneralNames,
//   nameRelativeToCRLIssuer [1] RelativeDistinguishedName
// }
// GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
// GeneralName ::= CHOICE {
//   uniformResourceIdentifier [6] IA5String,
//   ...
// }
const parseCRLDistributionPoints = (extValue) => {
    try {
        if (!extValue || !extValue.sub) return ""
        const points = []
        
        // CRLDistributionPoints 是 SEQUENCE OF DistributionPoint
        for (let i = 0; i < extValue.sub.length; i++) {
            const distributionPoint = extValue.sub[i]
            if (!distributionPoint || !distributionPoint.sub) continue
            
            let pointInfo = {
                uris: [],
                reasons: "",
                crlIssuer: ""
            }
            
            // 遍历 DistributionPoint 的各个可选字段
            for (let j = 0; j < distributionPoint.sub.length; j++) {
                const field = distributionPoint.sub[j]
                if (!field) continue
                
                // [0] distributionPoint (DistributionPointName)
                if (field.tag.tagNumber === 0 && field.tag.tagClass === 2) {
                    // DistributionPointName 是 CHOICE
                    const distPointName = field.sub && field.sub.length > 0 ? field.sub[0] : field
                    
                    // [0] fullName (GeneralNames)
                    if (distPointName.tag.tagNumber === 0 && distPointName.tag.tagClass === 2) {
                        // GeneralNames ::= SEQUENCE OF GeneralName
                        let generalNames = distPointName.sub && distPointName.sub.length > 0 ? distPointName.sub[0] : distPointName
                        
                        // 处理 GeneralName 的函数
                        const processGeneralName = (generalName) => {
                            if (!generalName) return
                            
                            // GeneralName 是 CHOICE，tagNumber 表示类型（context-specific）
                            // 如果是构造类型（constructed），从 sub 中获取
                            // 如果是原始类型（primitive），从 stream.enc 中直接读取
                            
                            // [6] uniformResourceIdentifier (IA5String) - primitive
                            if (generalName.tag.tagNumber === 6 && generalName.tag.tagClass === 2) {
                                let uri = ""
                                if (generalName.tag.tagConstructed) {
                                    // 构造类型，从 sub 获取
                                    if (generalName.sub && generalName.sub.length > 0) {
                                        uri = generalName.sub[0].content()
                                    }
                                } else {
                                    // 原始类型，从 stream.enc 直接读取
                                    try {
                                        const stream = generalName.stream
                                        const start = generalName.posContent()
                                        const end = generalName.posEnd()
                                        
                                        // 使用 stream.get() 方法读取字节
                                        const bytes = []
                                        for (let idx = start; idx < end; idx++) {
                                            bytes.push(stream.get(idx))
                                        }
                                        // 将字节数组转换为字符串
                                        uri = String.fromCharCode.apply(null, bytes)
                                        
                                        console.log('读取 URI:', { start, end, length: end - start, uri })
                                    } catch (e) {
                                        console.warn('读取 URI 失败:', e, generalName)
                                    }
                                }
                                if (uri) pointInfo.uris.push(uri)
                            }
                            // [4] directoryName (Name) - constructed
                            else if (generalName.tag.tagNumber === 4 && generalName.tag.tagClass === 2) {
                                if (generalName.sub && generalName.sub.length > 0) {
                                    const dn = formatDN(parseDN(generalName.sub[0]))
                                    pointInfo.uris.push(`LDAP: ${dn}`)
                                }
                            }
                            // [2] dNSName (IA5String) - primitive
                            else if (generalName.tag.tagNumber === 2 && generalName.tag.tagClass === 2) {
                                let dns = ""
                                if (generalName.tag.tagConstructed) {
                                    if (generalName.sub && generalName.sub.length > 0) {
                                        dns = generalName.sub[0].content()
                                    }
                                } else {
                                    try {
                                        const stream = generalName.stream
                                        const start = generalName.posContent()
                                        const end = generalName.posEnd()
                                        
                                        // 使用 stream.get() 方法读取字节
                                        const bytes = []
                                        for (let idx = start; idx < end; idx++) {
                                            bytes.push(stream.get(idx))
                                        }
                                        // 将字节数组转换为字符串
                                        dns = String.fromCharCode.apply(null, bytes)
                                    } catch (e) {
                                        console.warn('读取 DNS 失败:', e)
                                    }
                                }
                                if (dns) pointInfo.uris.push(`DNS: ${dns}`)
                            }
                            // [1] rfc822Name (IA5String) - primitive
                            else if (generalName.tag.tagNumber === 1 && generalName.tag.tagClass === 2) {
                                let email = ""
                                if (generalName.tag.tagConstructed) {
                                    if (generalName.sub && generalName.sub.length > 0) {
                                        email = generalName.sub[0].content()
                                    }
                                } else {
                                    try {
                                        const stream = generalName.stream
                                        const start = generalName.posContent()
                                        const end = generalName.posEnd()
                                        
                                        // 使用 stream.get() 方法读取字节
                                        const bytes = []
                                        for (let idx = start; idx < end; idx++) {
                                            bytes.push(stream.get(idx))
                                        }
                                        // 将字节数组转换为字符串
                                        email = String.fromCharCode.apply(null, bytes)
                                    } catch (e) {
                                        console.warn('读取 Email 失败:', e)
                                    }
                                }
                                if (email) pointInfo.uris.push(`Email: ${email}`)
                            }
                        }
                        
                        // 如果 generalNames 是 SEQUENCE (tagNumber = 16 = 0x10)，遍历其 sub
                        if (generalNames.tag.tagNumber === 16 || generalNames.tag.tagNumber === 0x10) {
                            // SEQUENCE，遍历其 sub
                            if (generalNames.sub && generalNames.sub.length > 0) {
                                for (let k = 0; k < generalNames.sub.length; k++) {
                                    processGeneralName(generalNames.sub[k])
                                }
                            }
                        } else {
                            // 如果不是 SEQUENCE，可能 generalNames 本身就是单个 GeneralName
                            // 或者需要从 distPointName.sub 中获取所有 GeneralName
                            if (distPointName.sub && distPointName.sub.length > 0) {
                                // 遍历 distPointName.sub，查找所有 GeneralName
                                for (let k = 0; k < distPointName.sub.length; k++) {
                                    const item = distPointName.sub[k]
                                    // 如果是 SEQUENCE，遍历其 sub
                                    if (item.tag.tagNumber === 16 || item.tag.tagNumber === 0x10) {
                                        if (item.sub && item.sub.length > 0) {
                                            for (let m = 0; m < item.sub.length; m++) {
                                                processGeneralName(item.sub[m])
                                            }
                                        }
                                    } else {
                                        // 直接是 GeneralName
                                        processGeneralName(item)
                                    }
                                }
                            } else {
                                // 直接处理 generalNames 作为 GeneralName
                                processGeneralName(generalNames)
                            }
                        }
                    }
                    // [1] nameRelativeToCRLIssuer (RelativeDistinguishedName)
                    else if (distPointName.tag.tagNumber === 1 && distPointName.tag.tagClass === 2) {
                        const rdn = formatDN(parseDN(distPointName.sub[0]))
                        pointInfo.uris.push(`RDN: ${rdn}`)
                    }
                }
                // [1] reasons (ReasonFlags) - BIT STRING
                else if (field.tag.tagNumber === 1 && field.tag.tagClass === 2) {
                    const reasonFlags = field.sub && field.sub.length > 0 ? field.sub[0] : field
                    if (reasonFlags && reasonFlags.tag.tagNumber === 0x03) { // BIT STRING
                        const reasons = parseReasonFlags(reasonFlags)
                        pointInfo.reasons = reasons
                    }
                }
                // [2] cRLIssuer (GeneralNames)
                else if (field.tag.tagNumber === 2 && field.tag.tagClass === 2) {
                    let crlIssuerNames = field.sub && field.sub.length > 0 ? field.sub[0] : field
                    // 如果是 SEQUENCE，取其 sub
                    if (crlIssuerNames.tag.tagNumber === 0x10 && crlIssuerNames.sub) {
                        const issuerNames = []
                        for (let k = 0; k < crlIssuerNames.sub.length; k++) {
                            const gn = crlIssuerNames.sub[k]
                            if (gn && gn.tag.tagNumber === 4 && gn.tag.tagClass === 2) { // directoryName
                                const dn = formatDN(parseDN(gn.sub[0]))
                                issuerNames.push(dn)
                            }
                        }
                        pointInfo.crlIssuer = issuerNames.join(", ")
                    }
                }
            }
            
            // 格式化输出
            let pointStr = ""
            if (pointInfo.uris.length > 0) {
                pointStr = pointInfo.uris.join("\n")
            }
            if (pointInfo.reasons) {
                pointStr += (pointStr ? "\n" : "") + `原因: ${pointInfo.reasons}`
            }
            if (pointInfo.crlIssuer) {
                pointStr += (pointStr ? "\n" : "") + `CRL颁发者: ${pointInfo.crlIssuer}`
            }
            
            if (pointStr) {
                points.push(pointStr)
            }
        }
        
        return points.length > 0 ? points.join("\n\n") : ""
    } catch (e) {
        console.warn('解析CRL颁发点失败:', e)
        return ""
    }
}

// 解析 ReasonFlags (BIT STRING)
// ReasonFlags ::= BIT STRING {
//   unused (0),
//   keyCompromise (1),
//   cACompromise (2),
//   affiliationChanged (3),
//   superseded (4),
//   cessationOfOperation (5),
//   certificateHold (6),
//   privilegeWithdrawn (7),
//   aACompromise (8)
// }
const parseReasonFlags = (reasonFlags) => {
    try {
        if (!reasonFlags || reasonFlags.tag.tagNumber !== 0x03) return ""
        
        const stream = reasonFlags.stream
        const start = reasonFlags.posContent()
        const end = reasonFlags.posEnd()
        if (start >= end) return ""
        
        const unusedBits = stream.get(start)
        const actualStart = start + 1
        
        const reasonNames = [
            "unused",
            "keyCompromise",
            "cACompromise",
            "affiliationChanged",
            "superseded",
            "cessationOfOperation",
            "certificateHold",
            "privilegeWithdrawn",
            "aACompromise"
        ]
        
        const reasons = []
        for (let i = actualStart; i < end; i++) {
            const byte = stream.get(i)
            const byteIndex = i - actualStart
            for (let bitPos = 0; bitPos < 8; bitPos++) {
                const bitIndex = byteIndex * 8 + bitPos
                if (bitIndex >= reasonNames.length) break
                const bitMask = 0x80 >> bitPos
                if (byte & bitMask) {
                    reasons.push(reasonNames[bitIndex])
                }
            }
        }
        
        return reasons.length > 0 ? reasons.join(", ") : ""
    } catch (e) {
        return ""
    }
}

// 解析颁发者密钥标识符
const parseAuthorityKeyIdentifier = (extValue) => {
    try {
        if (!extValue || !extValue.sub) return ""
        
        // AuthorityKeyIdentifier ::= SEQUENCE {
        //   keyIdentifier             [0] KeyIdentifier           OPTIONAL,
        //   authorityCertIssuer       [1] GeneralNames            OPTIONAL,
        //   authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL
        // }
        // KeyIdentifier ::= OCTET STRING
        
        for (let i = 0; i < extValue.sub.length; i++) {
            const item = extValue.sub[i]
            // 查找 [0] keyIdentifier
            if (item.tag.tagNumber === 0 && item.tag.tagClass === 2) { // [0] IMPLICIT
                const keyIdOctets = item.sub && item.sub.length > 0 ? item.sub[0] : item
                if (keyIdOctets && (keyIdOctets.tag.tagNumber === 0x04 || keyIdOctets.tag.tagNumber === 0x80)) {
                    const stream = keyIdOctets.stream
                    const start = keyIdOctets.posContent()
                    const end = keyIdOctets.posEnd()
                    const bytes = []
                    for (let j = start; j < end; j++) {
                        bytes.push(stream.get(j).toString(16).padStart(2, '0'))
                    }
                    return bytes.join(":").toUpperCase()
                }
            }
        }
        return ""
    } catch (e) {
        console.warn('解析颁发者密钥标识符失败:', e)
        return ""
    }
}

// 解析使用者密钥标识符
const parseSubjectKeyIdentifier = (extValue) => {
    try {
        if (!extValue) return ""
        
        // SubjectKeyIdentifier ::= KeyIdentifier
        // KeyIdentifier ::= OCTET STRING
        
        let keyId = null
        if (extValue.tag.tagNumber === 0x04) {
            // 直接是OCTET STRING
            keyId = extValue
        } else if (extValue.sub && extValue.sub.length > 0) {
            // 可能是SEQUENCE包含OCTET STRING
            keyId = extValue.sub[0]
        }
        
        if (keyId && keyId.tag.tagNumber === 0x04) { // OCTET STRING
            const stream = keyId.stream
            const start = keyId.posContent()
            const end = keyId.posEnd()
            const bytes = []
            for (let i = start; i < end; i++) {
                bytes.push(stream.get(i).toString(16).padStart(2, '0'))
            }
            return bytes.join(":").toUpperCase()
        }
        return ""
    } catch (e) {
        console.warn('解析使用者密钥标识符失败:', e)
        return ""
    }
}

// 解析授权信息访问
const parseAuthorityInfoAccess = (extValue) => {
    try {
        if (!extValue || !extValue.sub) return ""
        const accessDescriptions = []
        
        for (let i = 0; i < extValue.sub.length; i++) {
            const desc = extValue.sub[i]
            if (desc.sub && desc.sub.length >= 2) {
                const accessMethod = desc.sub[0].content() // OID
                const accessLocation = desc.sub[1]
                
                let location = ""
                if (accessLocation.sub && accessLocation.sub.length > 0) {
                    const locationType = accessLocation.tag.tagNumber
                    if (locationType === 0x06) { // uniformResourceIdentifier
                        location = accessLocation.sub[0].content()
                    } else if (locationType === 0x04) { // directoryName
                        location = formatDN(parseDN(accessLocation.sub[0]))
                    }
                }
                
                const methodNames = {
                    "1.3.6.1.5.5.7.48.1": "OCSP",
                    "1.3.6.1.5.5.7.48.2": "CA Issuers"
                }
                const methodName = methodNames[accessMethod] || accessMethod
                accessDescriptions.push(`${methodName}: ${location}`)
            }
        }
        
        return accessDescriptions.length > 0 ? accessDescriptions.join("\n") : ""
    } catch (e) {
        return ""
    }
}

// 解析 Certificate Template Name (1.3.6.1.4.1.311.20.2)
const parseCertTemplateName = (value) => {
    try {
        // 内容是一个 BMPString 或 UTF8String
        return value.content() || ""
    } catch (e) {
        return ""
    }
}

// 解析 Certificate Template Information (1.3.6.1.4.1.311.21.7)
const parseCertTemplateInfo = (value) => {
    try {
        // SEQUENCE { templateID OBJECT IDENTIFIER, majorVersion INTEGER, minorVersion INTEGER }
        if (!value || !value.sub || value.sub.length < 1) return ""
        const parts = []
        const templateOid = value.sub[0].content()
        parts.push(`模板OID: ${templateOid}`)
        if (value.sub.length >= 2) parts.push(`主版本: ${value.sub[1].content()}`)
        if (value.sub.length >= 3) parts.push(`次版本: ${value.sub[2].content()}`)
        return parts.join(', ')
    } catch (e) {
        return ""
    }
}

// 解析 Basic Constraints 扩展 (2.5.29.19)
const parseBasicConstraints = (value) => {
    try {
        // BasicConstraints ::= SEQUENCE { cA BOOLEAN OPTIONAL, pathLenConstraint INTEGER OPTIONAL }
        if (!value || !value.sub) {
            // 空 SEQUENCE 表示终端实体证书
            return "终端实体证书 (End Entity)"
        }
        let isCA = false
        let pathLen = null
        for (let i = 0; i < value.sub.length; i++) {
            const item = value.sub[i]
            if (item.tag.tagNumber === 0x01) { // BOOLEAN
                const content = item.content()
                isCA = content === true || content === 'true' || content === 'TRUE' || content === 1
            } else if (item.tag.tagNumber === 0x02) { // INTEGER
                pathLen = item.content()
            }
        }
        if (isCA) {
            return pathLen !== null
                ? `CA证书, 最大路径长度: ${pathLen}`
                : "CA证书 (无路径长度限制)"
        }
        return "终端实体证书 (End Entity)"
    } catch (e) {
        return ""
    }
}

// 解析 Subject Alternative Name 扩展 (2.5.29.17)
const parseSubjectAltName = (value) => {
    try {
        // SubjectAltName ::= GeneralNames ::= SEQUENCE OF GeneralName
        if (!value || !value.sub) return ""
        const names = []
        const typeLabels = {
            0: "otherName",
            1: "rfc822Name",     // email
            2: "dNSName",        // DNS
            3: "x400Address",
            4: "directoryName",
            5: "ediPartyName",
            6: "uniformResourceIdentifier", // URI
            7: "iPAddress",
            8: "registeredID"
        }
        for (let i = 0; i < value.sub.length; i++) {
            const item = value.sub[i]
            const tagNum = item.tag.tagNumber
            const label = typeLabels[tagNum] || `[${tagNum}]`
            let val = ""
            try {
                if (tagNum === 7) {
                    // iPAddress: 读取原始字节，转为点分十进制
                    const start = item.posContent()
                    const end = item.posEnd()
                    const bytes = []
                    for (let j = start; j < end; j++) {
                        bytes.push(item.stream.get(j))
                    }
                    if (bytes.length === 4) {
                        val = bytes.join('.')
                    } else if (bytes.length === 16) {
                        // IPv6
                        const parts = []
                        for (let k = 0; k < 16; k += 2) {
                            parts.push(((bytes[k] << 8) | bytes[k + 1]).toString(16).padStart(4, '0'))
                        }
                        val = parts.join(':')
                    } else {
                        val = bytes.map(b => b.toString(16).padStart(2, '0')).join(':')
                    }
                } else {
                    val = item.content() || ""
                    if (typeof val !== 'string') val = String(val)
                }
            } catch (e) {
                val = "(解析失败)"
            }
            names.push(`${label}: ${val}`)
        }
        return names.join("\n")
    } catch (e) {
        return ""
    }
}

// 解析证书扩展
const parseExtensions = (extensions, ASN1) => {
    const extData = {
        keyUsage: "",
        extendedKeyUsage: "",
        crlDistributionPoints: "",
        authorityKeyIdentifier: "",
        subjectKeyIdentifier: "",
        authorityInfoAccess: "",
        basicConstraints: "",
        subjectAltName: "",
        certTemplate: "",
        extensionList: []
    }

    if (!extensions || !extensions.sub) {
        return extData
    }

    for (let i = 0; i < extensions.sub.length; i++) {
        const ext = extensions.sub[i]
        if (!ext || !ext.sub || ext.sub.length < 1) continue

        let extOid = ""
        try {
            if (ext.sub[0].tag.tagNumber === 0x06) {
                extOid = String(ext.sub[0].content() || '').trim().split(/[\s\n\t]/)[0]
            } else {
                continue
            }
        } catch (e) {
            continue
        }

        let critical = false
        let valueIndex = 1
        if (ext.sub.length > 1 && ext.sub[1].tag.tagNumber === 0x01) {
            const c = ext.sub[1].content()
            critical = c === true || c === 'true' || c === 'TRUE' || c === 1
            valueIndex = 2
        }

        let extValue = null
        let summary = ''

        if (ext.sub.length > valueIndex && ext.sub[valueIndex]) {
            extValue = ext.sub[valueIndex]
            if (extValue.tag.tagNumber === 0x04) {
                try {
                    const stream = extValue.stream
                    const start = extValue.posContent()
                    const end = extValue.posEnd()
                    const bytes = []
                    for (let j = start; j < end; j++) bytes.push(stream.get(j))
                    extValue = ASN1.decode(bytes, 0)
                } catch (e) {
                    summary = '（扩展内容解析失败）'
                    extValue = null
                }
            }
        }

        if (extValue) {
            if (extOid === OID_KEY_USAGE) {
                extData.keyUsage = parseKeyUsage(extValue)
                summary = extData.keyUsage
            } else if (extOid === OID_EXTENDED_KEY_USAGE) {
                extData.extendedKeyUsage = parseExtendedKeyUsage(extValue)
                summary = extData.extendedKeyUsage
            } else if (extOid === OID_CRL_DISTRIBUTION_POINTS) {
                extData.crlDistributionPoints = parseCRLDistributionPoints(extValue)
                summary = extData.crlDistributionPoints
            } else if (extOid === OID_AUTHORITY_KEY_IDENTIFIER) {
                extData.authorityKeyIdentifier = parseAuthorityKeyIdentifier(extValue)
                summary = extData.authorityKeyIdentifier
            } else if (extOid === OID_SUBJECT_KEY_IDENTIFIER) {
                extData.subjectKeyIdentifier = parseSubjectKeyIdentifier(extValue)
                summary = extData.subjectKeyIdentifier
            } else if (extOid === OID_AUTHORITY_INFO_ACCESS) {
                extData.authorityInfoAccess = parseAuthorityInfoAccess(extValue)
                summary = extData.authorityInfoAccess
            } else if (extOid === OID_BASIC_CONSTRAINTS) {
                extData.basicConstraints = parseBasicConstraints(extValue)
                summary = extData.basicConstraints
            } else if (extOid === OID_SUBJECT_ALT_NAME) {
                extData.subjectAltName = parseSubjectAltName(extValue)
                summary = extData.subjectAltName.replace(/\n/g, '；')
            } else if (extOid === OID_CERT_TEMPLATE_NAME) {
                extData.certTemplate = parseCertTemplateName(extValue)
                summary = extData.certTemplate
            } else if (extOid === OID_CERT_TEMPLATE_INFO) {
                const info = parseCertTemplateInfo(extValue)
                extData.certTemplate = extData.certTemplate ? `${extData.certTemplate} (${info})` : info
                summary = info
            } else {
                try {
                    summary = String(extValue.content?.() || '').slice(0, 200) || '已解析（详见上方对应字段）'
                } catch (e) {
                    summary = '已包含此扩展'
                }
            }
        }

        const meta = EXTENSION_META[extOid] || {}
        const techSummary = summary || '—'
        extData.extensionList.push({
            oid: extOid,
            zh: meta.zh || getOidDescription(extOid),
            desc: meta.desc || '证书扩展字段',
            critical,
            plain: buildExtPlain(extOid, techSummary, critical),
            summary: techSummary
        })
    }

    return extData
}

// 解析证书主体 (TBSCertificate)
const parseTBSCertificate = (tbs, ASN1) => {
    let index = 0

    // 解析版本
    const { version, nextIndex } = parseVersion(tbs, index)
    index = nextIndex

    // 序列号
    const serialNumber = tbs[index].content()
    index++

    // 签名算法
    const { sigAlgOid, sigAlgName, nextIndex: sigIndex } = parseSignatureAlgorithm(tbs, index)
    index = sigIndex

    // 颁发者
    const issuerParts = parseDN(tbs[index])
    const issuer = formatDN(issuerParts)
    index++

    // 有效期
    const { notBefore, notAfter } = parseValidity(tbs[index])
    index++

    // 主题
    const subjectParts = parseDN(tbs[index])
    const subject = formatDN(subjectParts)
    index++

    // 公钥信息
    const publicKeyInfoObj = tbs[index]
    const publicKeyInfo = parsePublicKeyInfo(publicKeyInfoObj, ASN1)
    index++

    // 解析扩展（可选，[3] EXPLICIT Extensions）
    let extensions = null
    // 尝试多种方式查找扩展字段
    if (index < tbs.length) {
        const nextField = tbs[index]
        // 检查是否是 [3] EXPLICIT Extensions
        if (nextField.tag.tagNumber === 3 && nextField.tag.tagClass === 2) {
            extensions = nextField.sub && nextField.sub.length > 0 ? nextField.sub[0] : nextField
            index++
        } else {
            // 也可能扩展字段没有EXPLICIT标签，直接是SEQUENCE
            // 检查是否是SEQUENCE类型（可能是扩展）
            if (nextField.tag.tagNumber === 0x10 && nextField.sub && nextField.sub.length > 0) {
                // 检查第一个子元素是否是OID（扩展通常以OID开头）
                const firstChild = nextField.sub[0]
                if (firstChild && firstChild.sub && firstChild.sub.length > 0) {
                    const firstOid = firstChild.sub[0]
                    if (firstOid && firstOid.tag.tagNumber === 0x06) {
                        const oid = firstOid.content()
                        // 如果是扩展OID，则认为是扩展字段
                        if (oid.startsWith("2.5.29.") || oid === OID_AUTHORITY_INFO_ACCESS) {
                            extensions = nextField
                            index++
                        }
                    }
                }
            }
        }
    }

    const extData = extensions ? parseExtensions(extensions, ASN1) : {
        keyUsage: "",
        extendedKeyUsage: "",
        crlDistributionPoints: "",
        authorityKeyIdentifier: "",
        subjectKeyIdentifier: "",
        authorityInfoAccess: "",
        basicConstraints: "",
        subjectAltName: "",
        certTemplate: "",
        extensionList: []
    }

    return {
        version,
        serialNumber,
        sigAlgOid,
        sigAlgName,
        issuerParts,
        issuer,
        subjectParts,
        subject,
        notBefore,
        notAfter,
        publicKeyInfo,
        publicKeyInfoObj,
        ...extData
    }
}

// 填充证书信息到响应式对象
const fillCertInfo = (parsedData, signatureAlgorithm, signatureValue) => {
    const {
        version,
        serialNumber,
        sigAlgOid,
        sigAlgName,
        issuerParts,
        issuer,
        subjectParts,
        subject,
        notBefore,
        notAfter,
        publicKeyInfo,
        publicKeyInfoObj
    } = parsedData

    // 解析证书签名算法
    let certSigAlgOid = ""
    let certSigAlgName = ""
    if (signatureAlgorithm.sub && signatureAlgorithm.sub.length > 0) {
        const raw = signatureAlgorithm.sub[0].content()
        certSigAlgOid = normalizeOid(raw)
        certSigAlgName = getOidDescription(certSigAlgOid)
        if (certSigAlgName === certSigAlgOid && raw && String(raw).length > certSigAlgOid.length) {
            const shortName = String(raw).slice(certSigAlgOid.length).trim().split(/[\s\n]/).filter(Boolean)[0]
            if (shortName) certSigAlgName = shortName
        }
    }

    // 提取 Base64 编码和 Bit 字符串（公钥结构体中的 INTEGER）
    const publicKeyBase64 = extractPublicKeyBase64(publicKeyInfoObj)
    const publicKeyBits = extractPublicKeyBits(publicKeyInfoObj)
    
    // 提取裸公钥（subjectPublicKey BIT STRING 的原始数据）
    const rawPublicKeyBase64 = extractRawPublicKeyBase64(publicKeyInfoObj)
    const rawPublicKeyBits = extractRawPublicKeyBits(publicKeyInfoObj)
    
    const signatureValueBase64 = extractSignatureValueBase64(signatureValue)

    // 填充证书信息
    certInfo.version = version
    certInfo.serialNumber = serialNumber
    certInfo.signatureAlgorithm = sigAlgName + " (" + sigAlgOid + ")"
    certInfo.issuer = issuer
    certInfo.subject = subject
    certInfo.user = extractField(subjectParts, 'CN') || ''
    certInfo.uid = extractField(subjectParts, 'UID') || ''
    certInfo.notBefore = notBefore.display || ''
    certInfo.notAfter = notAfter.display || ''
    certInfo.notBeforeRaw = notBefore.raw || ''
    certInfo.notAfterRaw = notAfter.raw || ''
    certInfo.publicKeyAlgorithm = publicKeyInfo.algorithmName + " (" + publicKeyInfo.algorithm + ")"
    certInfo.certType = publicKeyInfo.keyType
    certInfo.publicKeyDetails = publicKeyInfo.keyDetails
    certInfo.certSignatureAlgorithm = certSigAlgName + " (" + certSigAlgOid + ")"
    certInfo.publicKeyBase64 = publicKeyBase64
    certInfo.publicKeyBits = publicKeyBits
    certInfo.rawPublicKeyBase64 = rawPublicKeyBase64
    certInfo.rawPublicKeyBits = rawPublicKeyBits
    certInfo.signatureValueBase64 = signatureValueBase64
    certInfo.keyUsage = parsedData.keyUsage || ''
    certInfo.extendedKeyUsage = parsedData.extendedKeyUsage || ''
    certInfo.crlDistributionPoints = parsedData.crlDistributionPoints || ''
    certInfo.authorityKeyIdentifier = parsedData.authorityKeyIdentifier || ''
    certInfo.subjectKeyIdentifier = parsedData.subjectKeyIdentifier || ''
    certInfo.authorityInfoAccess = parsedData.authorityInfoAccess || ''
    certInfo.basicConstraints = parsedData.basicConstraints || ''
    certInfo.subjectAltName = parsedData.subjectAltName || ''
    certInfo.certTemplate = parsedData.certTemplate || ''

    // 结构化、可读的字段
    certInfo.issuerDN = enrichDN(issuerParts)
    certInfo.subjectDN = enrichDN(subjectParts)
    certInfo.keyUsageItems = enrichKeyUsage(certInfo.keyUsage)
    certInfo.ekuItems = enrichEKU(certInfo.extendedKeyUsage)
    certInfo.sanItems = enrichSAN(certInfo.subjectAltName)
    certInfo.extensionList = parsedData.extensionList || []

    // 密钥长度
    certInfo.keyLength = publicKeyInfo.keyLength || ''

    // 哈希算法（优先 TBS 内算法 OID，失败则从外层/描述文本推断）
    certInfo.hashAlgorithm =
        getHashAlgorithm(sigAlgOid) ||
        getHashAlgorithm(certSigAlgOid) ||
        getHashAlgorithm(certInfo.signatureAlgorithm) ||
        getHashAlgorithm(certInfo.certSignatureAlgorithm)

    // 是否自签名（颁发者 DN = 主题 DN；密钥级校验在 forge 异步结果中补充）
    certInfo.isSelfSigned = !!issuer && issuer === subject

    // 有效期计算
    try {
        const now = new Date()
        const notAfterDate = notAfter.date || new Date(notAfter.raw || notAfter.display)
        const notBeforeDate = notBefore.date || new Date(notBefore.raw || notBefore.display)
        certInfo.isExpired = now > notAfterDate || now < notBeforeDate
        certInfo.validityDays = Math.round((notAfterDate - notBeforeDate) / (1000 * 60 * 60 * 24))
        certInfo.daysUntilExpiry = Math.round((notAfterDate - now) / (1000 * 60 * 60 * 24))
    } catch (e) {
        certInfo.isExpired = false
        certInfo.validityDays = ''
        certInfo.daysUntilExpiry = ''
    }

    // 通俗摘要
    const cn = certInfo.user || '未知主体'
    const typeLabel = certInfo.certType || '未知算法'
    const role = certInfo.basicConstraints && String(certInfo.basicConstraints).startsWith('CA')
        ? 'CA（可签发其他证书）'
        : '终端实体证书'
    const self = certInfo.isSelfSigned ? '自签名' : '由 CA 签发'
    const status = certInfo.isExpired
        ? '当前已过期或尚未生效'
        : (certInfo.daysUntilExpiry !== '' ? `仍有效，剩余约 ${certInfo.daysUntilExpiry} 天` : '有效期状态未知')
    const usageBits = [
        ...certInfo.keyUsageItems.map(i => i.zh),
        ...certInfo.ekuItems.map(i => i.zh)
    ].slice(0, 6)
    const usageText = usageBits.length ? `主要用途：${usageBits.join('、')}。` : ''
    const sanText = certInfo.sanItems.length
        ? `还绑定了 ${certInfo.sanItems.length} 个备用名称（域名/IP/邮箱等）。`
        : ''
    const summary = `这是一张${self}的 ${typeLabel} ${role}，颁发给「${cn}」。${status}。${usageText}${sanText}`
    certInfo.plainSummary = summary
    plainSummary.value = summary
}

const resetReactive = (obj, extras = {}) => {
    Object.keys(obj).forEach(key => {
        if (Array.isArray(obj[key])) obj[key] = []
        else if (typeof obj[key] === 'boolean') obj[key] = false
        else if (typeof obj[key] === 'number') obj[key] = 0
        else obj[key] = ''
    })
    Object.assign(obj, extras)
}

const resetAllParsed = () => {
    parsedKind.value = ''
    plainSummary.value = ''
    verifyResult.value = null
    revokedFilter.value = ''
    lastParsedDer.value = null
    asnTreeData.value = []
    asnDefaultExpanded.value = []
    resetReactive(certInfo)
    resetReactive(csrInfo)
    resetReactive(crlInfo, { revokedCount: 0, revoked: [], extensionsSummary: [], attributes: [] })
    resetReactive(pubInfo)
}

const runForgeVerify = async (kind) => {
    verifyResult.value = null
    const pem = inputToPem(certInput.value, kind)
    if (!pem) return
    const result = await verifyX509Signature(pem, kind)
    let type = 'info'
    if (result.ok === true) type = 'success'
    else if (result.ok === false) type = 'warning'
    verifyResult.value = { ...result, type }

    if (kind === 'cert') {
        if (result.selfSignedByDN || result.selfSignedByKey) {
            certInfo.isSelfSigned = true
        }
    }
}

const getExportPayload = () => {
    if (parsedKind.value === 'cert') {
        return { ...certInfo, verifyResult: verifyResult.value }
    }
    if (parsedKind.value === 'csr') return { ...csrInfo, verifyResult: verifyResult.value }
    if (parsedKind.value === 'crl') return { ...crlInfo }
    if (parsedKind.value === 'pubkey' || parsedKind.value === 'pubkey-rsa') return { ...pubInfo }
    return { kind: parsedKind.value, summary: plainSummary.value }
}

const exportJsonReport = () => {
    const payload = getExportPayload()
    const text = JSON.stringify(payload, null, 2)
    downloadText(`cert-parse-${parsedKind.value || 'report'}.json`, text, 'application/json;charset=utf-8')
    ElMessage.success('JSON 报告已下载')
}

const exportPem = () => {
    const kind = parsedKind.value
    if (!certInput.value.trim()) return
    let pem = certInput.value.trim()
    if (!/-----BEGIN/.test(pem)) {
        pem = pemWrap(pemTypeForKind(kind), pem)
    }
    downloadText(`export.${kind === 'csr' ? 'csr' : kind === 'crl' ? 'crl' : 'pem'}`, pem, 'application/x-pem-file')
    ElMessage.success('PEM 已下载')
}

const exportDer = () => {
    if (!lastParsedDer.value) return
    downloadBytes(`export.${parsedKind.value || 'der'}.der`, lastParsedDer.value)
    ElMessage.success('DER 已下载')
}

const goCertChain = () => {
    sessionStorage.setItem('cert-chain-input', certInput.value.trim())
    router.push('/cert-chain')
}

const goCertCompare = () => {
    sessionStorage.setItem('cert-compare-input', certInput.value.trim())
    router.push('/cert-compare')
}

const looksLikeName = (node) => {
    if (!isSequence(node) || !node.sub?.length) return false
    return node.sub.every(rdn => rdn?.tag?.tagClass === 0 && rdn.tag.tagNumber === 0x11) // SET
}

const looksLikeAlgId = (node) => {
    if (!isSequence(node) || !node.sub?.length) return false
    return node.sub[0]?.tag?.tagClass === 0 && node.sub[0].tag.tagNumber === 0x06 // OID
}

const looksLikeSPKI = (node) => {
    if (!isSequence(node) || !node.sub || node.sub.length < 2) return false
    return looksLikeAlgId(node.sub[0]) && isBitString(node.sub[1])
}

const detectFromPem = (text) => {
    const u = String(text || '').toUpperCase()
    if (u.includes('CERTIFICATE REQUEST') || u.includes('NEW CERTIFICATE REQUEST')) return 'csr'
    if (u.includes('X509 CRL') || u.includes('CERTIFICATE REVOCATION LIST')) return 'crl'
    if (u.includes('RSA PUBLIC KEY')) return 'pubkey-rsa'
    if (u.includes('PUBLIC KEY')) return 'pubkey'
    if (/BEGIN\s+CERTIFICATE\b/.test(u) && !u.includes('REQUEST')) return 'cert'
    return null
}

/** 根据 ASN.1 结构启发式识别类型 */
const detectFromAsn = (root) => {
    if (!root?.sub) return 'unknown'
    const kids = root.sub
    const n = kids.length

    // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    if (n === 2 && isInteger(kids[0]) && isInteger(kids[1])) return 'pubkey-rsa'

    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    if (n === 2 && looksLikeSPKI(root)) return 'pubkey'

    // 带签名的三类结构：tbs + alg + signature BIT STRING
    if (n >= 3 && isBitString(kids[n - 1]) && isSequence(kids[0])) {
        const tbs = kids[0]
        if (!tbs.sub?.length) return 'unknown'

        // 证书：存在 Validity ::= SEQUENCE { Time, Time }
        for (const node of tbs.sub) {
            if (isSequence(node) && node.sub?.length === 2 && isTimeNode(node.sub[0]) && isTimeNode(node.sub[1])) {
                return 'cert'
            }
        }

        // CRL：issuer 后直接跟 Time
        let i = 0
        if (tbs.sub[0]?.tag?.tagClass === 2 && tbs.sub[0].tag.tagNumber === 0) i++
        const a = tbs.sub[i]
        const b = tbs.sub[i + 1]
        const c = tbs.sub[i + 2]
        if (looksLikeAlgId(a) && looksLikeName(b) && isTimeNode(c)) return 'crl'
        if (tbs.sub.some(isTimeNode) && !tbs.sub.some(looksLikeSPKI)) return 'crl'

        // CSR：version INTEGER + subject Name + SPKI
        if (isInteger(a) && looksLikeName(b) && looksLikeSPKI(c)) return 'csr'
        if (tbs.sub.some(looksLikeSPKI) && !tbs.sub.some(node =>
            isSequence(node) && node.sub?.length === 2 && isTimeNode(node.sub[0]) && isTimeNode(node.sub[1])
        )) return 'csr'

        return 'cert'
    }

    return 'unknown'
}

const CRL_REASON = {
    0: '未指定',
    1: '密钥泄露',
    2: 'CA 泄露',
    3: '从属关系变更',
    4: '被取代',
    5: '停止运营',
    6: '证书挂起',
    8: '从 CRL 移除',
    9: '权限撤回',
    10: 'AA 泄露'
}

const fillAsnTree = (root) => {
    const treeRoot = buildAsnTree(root, 'root')
    asnTreeData.value = treeRoot ? [treeRoot] : []
    asnDefaultExpanded.value = collectExpandedKeys(asnTreeData.value, 0, 2)
    asnTreeKey.value += 1
    viewMode.value = 'text'
}

const parseAsCertificate = async (root, der, ASN1) => {
    const tbsCertificate = root.sub[0]
    const signatureAlgorithm = root.sub[1]
    const signatureValue = root.sub[2]
    if (!tbsCertificate?.sub) throw new Error('无法解析证书主体 (TBSCertificate)')

    const parsedData = parseTBSCertificate(tbsCertificate.sub, ASN1)
    fillCertInfo(parsedData, signatureAlgorithm, signatureValue)

    try {
        const derBuffer = new Uint8Array(der).buffer
        const sha256Buffer = await crypto.subtle.digest('SHA-256', derBuffer)
        const sha1Buffer = await crypto.subtle.digest('SHA-1', derBuffer)
        const toHex = (buf) => Array.from(new Uint8Array(buf))
            .map(b => b.toString(16).padStart(2, '0').toUpperCase())
            .join(':')
        certInfo.fingerprintSHA256 = toHex(sha256Buffer)
        certInfo.fingerprintSHA1 = toHex(sha1Buffer)
    } catch (e) {
        certInfo.fingerprintSHA256 = ''
        certInfo.fingerprintSHA1 = ''
    }

    parsedKind.value = 'cert'
    runForgeVerify('cert')
}

const parseAsCSR = (root, ASN1) => {
    const info = root.sub[0]
    const sigAlgNode = root.sub[1]
    if (!info?.sub?.length) throw new Error('无法解析 CSR 主体 (CertificationRequestInfo)')

    let idx = 0
    let version = 'v1'
    if (isInteger(info.sub[idx])) {
        const v = parseInt(info.sub[idx].content(), 10)
        version = Number.isFinite(v) ? `v${v + 1}` : 'v1'
        idx++
    }

    const subjectParts = parseDN(info.sub[idx]) || []
    const subject = formatDN(subjectParts)
    idx++

    const spki = info.sub[idx]
    const pk = parsePublicKeyInfo(spki, ASN1)

    let sigAlgOid = ''
    let sigAlgName = ''
    if (sigAlgNode?.sub?.length) {
        const raw = sigAlgNode.sub[0].content()
        sigAlgOid = normalizeOid(raw)
        sigAlgName = getOidDescription(sigAlgOid)
    }

    csrInfo.version = version
    csrInfo.subject = subject
    csrInfo.subjectDN = enrichDN(subjectParts)
    csrInfo.cn = extractField(subjectParts, 'CN') || ''
    csrInfo.sigAlg = sigAlgName ? `${sigAlgName} (${sigAlgOid})` : (sigAlgOid || '—')
    csrInfo.hashAlgorithm = getHashAlgorithm(sigAlgOid) || ''
    csrInfo.keyType = pk.keyType || pk.algorithmName || ''
    csrInfo.keyLength = pk.keyLength || ''
    csrInfo.keyDetails = pk.keyDetails || ''
    csrInfo.publicKeyBase64 = extractPublicKeyBase64(spki) || pk.publicKey || ''

    idx++
    const attrCtx = {
        ASN1,
        normalizeOid,
        parseKeyUsage,
        parseSubjectAltName,
        parseExtendedKeyUsage,
        getOidDescription
    }
    const attrs = parseCsrAttributes(info, attrCtx)
    csrInfo.challengePassword = attrs.challengePassword || ''
    csrInfo.requestedSan = attrs.extensionRequest.san || ''
    csrInfo.requestedKeyUsage = attrs.extensionRequest.keyUsage || ''
    csrInfo.requestedEku = attrs.extensionRequest.eku || ''
    csrInfo.attributes = attrs.attributes || []

    parsedKind.value = 'csr'
    plainSummary.value = `这是一份 PKCS#10 证书请求（CSR），申请主体为「${csrInfo.cn || subject || '未知'}」，公钥类型 ${csrInfo.keyType || '未知'}，签名算法 ${sigAlgName || '未知'}。CA 审核后可据此签发证书。`
    runForgeVerify('csr')
}

const parseAsCRL = (root, ASN1) => {
    const tbs = root.sub[0]
    const sigAlgNode = root.sub[1]
    if (!tbs?.sub?.length) throw new Error('无法解析 CRL 主体 (TBSCertList)')

    let idx = 0
    let version = 'v1'
    if (tbs.sub[idx]?.tag?.tagClass === 2 && tbs.sub[idx].tag.tagNumber === 0) {
        try {
            version = 'v' + (parseInt(tbs.sub[idx].sub[0].content(), 10) + 1)
        } catch (e) { /* ignore */ }
        idx++
    } else if (isInteger(tbs.sub[idx]) && !looksLikeName(tbs.sub[idx + 1])) {
        // 少数实现把 version 写成 INTEGER
        try {
            version = 'v' + (parseInt(tbs.sub[idx].content(), 10) + 1)
        } catch (e) { /* ignore */ }
        idx++
    }

    // signature AlgorithmIdentifier
    if (looksLikeAlgId(tbs.sub[idx])) idx++

    const issuerParts = parseDN(tbs.sub[idx]) || []
    const issuer = formatDN(issuerParts)
    idx++

    let thisUpdate = { raw: '', display: '', date: null }
    let nextUpdate = { raw: '', display: '', date: null }
    if (isTimeNode(tbs.sub[idx])) {
        thisUpdate = parseTime(tbs.sub[idx])
        idx++
    }
    if (isTimeNode(tbs.sub[idx])) {
        nextUpdate = parseTime(tbs.sub[idx])
        idx++
    }

    const revoked = []
    if (isSequence(tbs.sub[idx]) && tbs.sub[idx].sub) {
        // revokedCertificates SEQUENCE OF SEQUENCE { userCertificate, revocationDate, ... }
        for (const entry of tbs.sub[idx].sub) {
            if (!entry?.sub?.length) continue
            let serial = ''
            let date = ''
            let dateRaw = ''
            let reason = ''
            try { serial = String(entry.sub[0].content() || '') } catch (e) { /* ignore */ }
            if (entry.sub[1]) {
                const t = parseTime(entry.sub[1])
                date = t.display
                dateRaw = t.raw
            }
            // optional extensions / reasonCode
            if (entry.sub[2]?.sub) {
                for (const ext of entry.sub[2].sub) {
                    try {
                        const oid = normalizeOid(ext.sub?.[0]?.content?.() || '')
                        if (oid === '2.5.29.21' && ext.sub?.[1]) {
                            // reasonCode OCTET STRING wrapping ENUMERATED
                            const valNode = ext.sub[1]
                            let code = null
                            if (valNode.sub?.[0]) code = parseInt(valNode.sub[0].content(), 10)
                            else {
                                const raw = String(valNode.content() || '')
                                const m = raw.match(/\d+/)
                                if (m) code = parseInt(m[0], 10)
                            }
                            if (code != null && !Number.isNaN(code)) {
                                reason = CRL_REASON[code] || `原因码 ${code}`
                            }
                        }
                    } catch (e) { /* ignore */ }
                }
            }
            revoked.push({ serial, date, dateRaw, reason: reason || '—' })
        }
        idx++
    }

    let crlExt = { aki: '', crlNumber: '', extensionsSummary: [] }
    if (tbs.sub[idx]?.tag?.tagClass === 2 && tbs.sub[idx].tag.tagNumber === 0) {
        const extNode = tbs.sub[idx].sub?.[0] || tbs.sub[idx]
        crlExt = parseCrlExtensions(extNode, {
            ASN1,
            normalizeOid,
            parseAuthorityKeyIdentifier,
            getOidDescription
        })
        idx++
    }

    let sigAlgOid = ''
    let sigAlgName = ''
    if (sigAlgNode?.sub?.length) {
        const raw = sigAlgNode.sub[0].content()
        sigAlgOid = normalizeOid(raw)
        sigAlgName = getOidDescription(sigAlgOid)
    }

    crlInfo.version = version
    crlInfo.issuer = issuer
    crlInfo.issuerDN = enrichDN(issuerParts)
    crlInfo.issuerCn = extractField(issuerParts, 'CN') || ''
    crlInfo.sigAlg = sigAlgName ? `${sigAlgName} (${sigAlgOid})` : (sigAlgOid || '—')
    crlInfo.thisUpdate = thisUpdate.display
    crlInfo.thisUpdateRaw = thisUpdate.raw
    crlInfo.nextUpdate = nextUpdate.display
    crlInfo.nextUpdateRaw = nextUpdate.raw
    crlInfo.aki = crlExt.aki
    crlInfo.crlNumber = crlExt.crlNumber
    crlInfo.extensionsSummary = crlExt.extensionsSummary
    crlInfo.revokedCount = revoked.length
    crlInfo.revoked = revoked

    parsedKind.value = 'crl'
    plainSummary.value = `这是一份 X.509 证书吊销列表（CRL），由「${crlInfo.issuerCn || issuer || '未知 CA'}」发布，共 ${revoked.length} 条吊销记录。本次更新：${thisUpdate.display || '未知'}，下次更新：${nextUpdate.display || '未知'}。`
}

const parseAsPublicKey = (root, ASN1, kind) => {
    if (kind === 'pubkey-rsa') {
        const modulusNode = root.sub[0]
        const exponentNode = root.sub[1]
        let modulus = ''
        let exponent = ''
        try { modulus = String(modulusNode.content() || '') } catch (e) { /* ignore */ }
        try { exponent = String(exponentNode.content() || '') } catch (e) { /* ignore */ }

        let bits = 0
        try {
            const mStart = modulusNode.posContent()
            const mEnd = modulusNode.posEnd()
            bits = (mEnd - mStart) * 8
            if (modulusNode.stream.get(mStart) === 0x00) bits -= 8
        } catch (e) { /* ignore */ }

        pubInfo.algorithm = 'RSA (PKCS#1)'
        pubInfo.keyType = 'RSA'
        pubInfo.keyLength = bits ? `${bits} 位` : ''
        pubInfo.keyDetails = `模数(N): ${modulus.slice(0, 120)}${modulus.length > 120 ? '...' : ''}\n指数(e): ${exponent}`
        try { pubInfo.publicKeyBase64 = root.toB64String() } catch (e) { pubInfo.publicKeyBase64 = '' }

        parsedKind.value = 'pubkey-rsa'
        plainSummary.value = `这是一把 PKCS#1 格式的 RSA 公钥${bits ? `，密钥长度约 ${bits} 位` : ''}。`
        return
    }

    const pk = parsePublicKeyInfo(root, ASN1)
    pubInfo.algorithm = pk.algorithmName ? `${pk.algorithmName} (${pk.algorithm})` : (pk.algorithm || '')
    pubInfo.keyType = pk.keyType || pk.algorithmName || ''
    pubInfo.keyLength = pk.keyLength || ''
    pubInfo.keyDetails = pk.keyDetails || ''
    pubInfo.publicKeyBase64 = extractPublicKeyBase64(root) || pk.publicKey || ''

    parsedKind.value = 'pubkey'
    plainSummary.value = `这是一把 SubjectPublicKeyInfo（SPKI）公钥，算法为 ${pubInfo.keyType || '未知'}${pubInfo.keyLength ? `，长度 ${pubInfo.keyLength}` : ''}。`
}

// 统一入口：自动识别证书 / CSR / CRL / 公钥
const parseInput = async () => {
    try {
        if (!certInput.value || !certInput.value.trim()) {
            ElMessage.warning('请输入证书、CSR、CRL 或公钥内容')
            return
        }

        const lib = await loadASN1Lib()
        if (!lib || !lib.ASN1 || !lib.Base64) {
            ElMessage.error('ASN1.js 库未加载，请检查是否已安装 @lapo/asn1js')
            return
        }

        const ASN1 = lib.ASN1
        const Base64 = lib.Base64
        resetAllParsed()

        try {
            const rawText = certInput.value.trim()
            const der = Base64.unarmor(rawText)
            lastParsedDer.value = der instanceof Uint8Array ? der : new Uint8Array(der)
            const root = ASN1.decode(der, 0)
            if (!root) throw new Error('无法解码 ASN.1 数据')

            fillAsnTree(root)

            let kind = detectFromPem(rawText) || detectFromAsn(root)

            if (kind === 'cert') {
                await parseAsCertificate(root, der, ASN1)
                ElMessage.success('证书解析成功')
            } else if (kind === 'csr') {
                parseAsCSR(root, ASN1)
                ElMessage.success('CSR 解析成功')
            } else if (kind === 'crl') {
                parseAsCRL(root, ASN1)
                ElMessage.success('CRL 解析成功')
            } else if (kind === 'pubkey' || kind === 'pubkey-rsa') {
                parseAsPublicKey(root, ASN1, kind)
                ElMessage.success('公钥解析成功')
            } else {
                parsedKind.value = 'unknown'
                plainSummary.value = '已解码为 ASN.1 结构，但未能自动识别为证书、CSR、CRL 或常见公钥。请切换到 ASN.1 视图查看细节。'
                ElMessage.warning('已解析 ASN.1，类型未完全识别')
            }
        } catch (error) {
            resetAllParsed()
            ElMessage.error('解析失败：' + (error.message || '未知错误'))
        }
    } catch (error) {
        ElMessage.error('解析失败：' + (error.message || '未知错误'))
    }
}

// 复制到剪贴板
const copyToClipboard = async (text, label = '内容') => {
    if (!text || !text.trim()) {
        ElMessage.warning(`${label}为空，无法复制`)
        return
    }

    try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text)
            ElMessage.success(`${label}已复制到剪贴板`)
        } else {
            // 降级方案：使用传统的 document.execCommand
            const textarea = document.createElement('textarea')
            textarea.value = text
            textarea.style.position = 'fixed'
            textarea.style.opacity = '0'
            document.body.appendChild(textarea)
            textarea.select()
            document.execCommand('copy')
            document.body.removeChild(textarea)
            ElMessage.success(`${label}已复制到剪贴板`)
        }
    } catch (error) {
        ElMessage.error(`复制${label}失败: ${error.message || '未知错误'}`)
    }
}

// 清空所有内容
const clearAll = () => {
    certInput.value = ''
    uploadedFileName.value = ''
    inputSourceTab.value = 'pem'
    viewMode.value = 'text'
    resetAllParsed()
}

// 组件挂载：读取其他页面传入的待解析内容
onMounted(async () => {
    const saved = sessionStorage.getItem('cert-parse-input')
    if (saved) {
        certInput.value = saved
        sessionStorage.removeItem('cert-parse-input')
        await parseInput()
    }
})
</script>

<style scoped>
.parse-result {
    display: flex;
    flex-direction: column;
    gap: 16px;
    margin-top: 4px;
}

.input-tip-alert {
    margin-bottom: 16px;
}

.input-tip-alert :deep(.el-alert__content) {
    width: 100%;
}

.verify-banner {
    margin-bottom: 4px;
}

.parse-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 8px;
}

.field-sub {
    font-size: 12px;
    color: #909399;
    margin-top: 4px;
}

.card-header-filter {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
}

.revoked-filter-input {
    max-width: 220px;
}

.ext-summary-line {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin-bottom: 6px;
    flex-wrap: wrap;
}

.view-switch {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
}

.view-switch-hint {
    font-size: 12px;
    color: #909399;
}

.text-view {
    display: flex;
    flex-direction: column;
    gap: 16px;
}

.asn-tree {
    background: #fafbfc;
    border: 1px solid #e8ecf1;
    border-radius: 10px;
    padding: 12px;
    max-height: 70vh;
    overflow: auto;
    font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', 'Courier New', monospace;
    font-size: 12px;
}

.asn-tree :deep(.el-tree-node__content) {
    height: auto;
    min-height: 28px;
    padding: 4px 0;
    align-items: flex-start;
}

.asn-tree :deep(.el-tree-node__label) {
    font-family: inherit;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-all;
    line-height: 1.45;
    width: 100%;
}

.asn-node {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 8px;
    line-height: 1.5;
    padding-right: 8px;
    cursor: help;
}

.asn-type {
    color: #1d4ed8;
    font-weight: 600;
}

.asn-type-zh {
    color: #64748b;
    font-size: 11px;
    font-weight: 400;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
}

.asn-val {
    color: #334155;
    font-weight: 400;
    word-break: break-all;
}

.result-card {
    margin-bottom: 0;
}


.cert-type-badge {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: bold;
}

.cert-type-badge.sm2 {
    background-color: #ff9800;
    color: white;
}

.cert-type-badge.rsa {
    background-color: #2196F3;
    color: white;
}

.cert-type-badge.ecc {
    background-color: #7c3aed;
    color: white;
}

.cert-type-badge.ed {
    background-color: #0d9488;
    color: white;
}

.cert-type-badge.unknown {
    background-color: #909399;
    color: white;
}

.plain-summary {
    margin: 0 0 14px;
    padding: 12px 14px;
    background: #f0f7ff;
    border: 1px solid #d6e8ff;
    border-radius: 10px;
    font-size: 14px;
    line-height: 1.65;
    color: #1a1a2e;
}

.cert-summary {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.ext-all-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-bottom: 8px;
}

.ext-all-item {
    padding: 12px 14px;
    border: 1px solid #e8ecf1;
    border-radius: 10px;
    background: #fafbfc;
}

.ext-all-head {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 4px;
    flex-wrap: wrap;
}

.ext-all-name {
    font-size: 14px;
    font-weight: 600;
    color: #1a1a2e;
}

.ext-all-desc {
    font-size: 12px;
    color: #909399;
    margin-bottom: 8px;
}

.ext-all-plain {
    font-size: 14px;
    line-height: 1.65;
    color: #1a1a2e;
    margin-bottom: 10px;
}

.ext-all-tech {
    padding: 10px 12px;
    background: #f5f7fa;
    border: 1px solid #e8ecf1;
    border-radius: 8px;
}

.ext-all-tech-label {
    font-size: 11px;
    color: #909399;
    margin-bottom: 4px;
    font-weight: 600;
}

.ext-all-summary {
    margin: 0;
    font-size: 12px;
    color: #606266;
    line-height: 1.5;
    word-break: break-all;
    white-space: pre-wrap;
    font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', 'Courier New', monospace;
}

.ext-all-oid {
    margin-top: 6px;
    font-size: 11px;
    color: #a0a6b0;
    font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', 'Courier New', monospace;
}

.summary-tag {
    font-size: 13px;
}

.section-desc {
    margin: 0 0 14px;
    font-size: 13px;
    color: #6b7280;
    line-height: 1.5;
}

.field-list,
.dn-table {
    display: flex;
    flex-direction: column;
}

.field-row {
    display: grid;
    grid-template-columns: minmax(200px, 280px) 1fr;
    gap: 16px;
    padding: 14px 0;
    border-bottom: 1px solid #f0f2f5;
    align-items: start;
}

.field-row:last-child {
    border-bottom: none;
}

.field-name {
    font-size: 14px;
    font-weight: 600;
    color: #1a1a2e;
    line-height: 1.4;
}

.field-code {
    font-weight: 500;
    color: #909399;
    font-size: 12px;
}

.field-hint {
    margin-top: 4px;
    font-size: 12px;
    color: #909399;
    line-height: 1.45;
}

.field-value {
    font-size: 14px;
    color: #303133;
    word-break: break-all;
    line-height: 1.5;
    min-width: 0;
}

.mono-text {
    font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', 'Courier New', monospace;
    font-size: 12px;
    word-break: break-all;
}

.mono-copy {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    flex-wrap: wrap;
}

.mono-block {
    margin: 0;
    padding: 10px 12px;
    background: #f7f8fa;
    border: 1px solid #e8ecf1;
    border-radius: 8px;
    font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', 'Courier New', monospace;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-all;
    color: #303133;
    line-height: 1.5;
}

.dn-full {
    margin-top: 12px;
    padding: 10px 12px;
    background: #fafbfc;
    border-radius: 8px;
    border: 1px dashed #e4e7ed;
    font-size: 12px;
    color: #606266;
}

.dn-full-label {
    font-weight: 600;
    margin-right: 6px;
    color: #4a5568;
}

.ext-block {
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid #f0f2f5;
}

.ext-title {
    font-size: 14px;
    font-weight: 600;
    color: #1a1a2e;
    margin-bottom: 4px;
}

.ext-hint {
    font-size: 12px;
    color: #909399;
    margin-bottom: 10px;
}

.tag-list {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.usage-tag {
    height: auto;
    padding: 6px 10px;
    line-height: 1.3;
}

.tag-zh {
    font-weight: 600;
    margin-right: 6px;
}

.tag-en {
    font-size: 11px;
    opacity: 0.75;
}

.san-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.san-item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 12px;
    background: #f7f8fa;
    border-radius: 8px;
}

.raw-collapse {
    margin-top: 12px;
    border: none;
}

.copy-field-wrapper {
    width: 100%;
}

.copy-field-wrapper .el-input {
    font-family: monospace;
    font-size: 12px;
}

.upload-zone {
    width: 100%;
    border: 2px dashed rgba(6, 182, 212, 0.35);
    border-radius: 14px;
    padding: 36px 20px;
    text-align: center;
    cursor: pointer;
    transition: border-color 0.2s, background-color 0.2s, box-shadow 0.2s;
    background: linear-gradient(165deg, rgba(255, 255, 255, 0.95), rgba(236, 254, 255, 0.7));
    box-sizing: border-box;
}

.upload-zone:hover,
.upload-zone.is-dragover {
    border-color: #06b6d4;
    background: linear-gradient(165deg, rgba(236, 254, 255, 0.95), rgba(207, 250, 254, 0.75));
    box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.12);
}

.upload-icon {
    font-size: 40px;
    color: #94a3b8;
    margin-bottom: 8px;
}

.upload-zone:hover .upload-icon,
.upload-zone.is-dragover .upload-icon {
    color: #0891b2;
}

.upload-text {
    margin: 4px 0;
    font-size: 14px;
    color: #334155;
    font-weight: 550;
}

.upload-hint {
    margin: 2px 0;
    font-size: 12px;
    color: #64748b;
}

.upload-filename {
    display: inline-block;
    margin-top: 10px;
    padding: 4px 12px;
    background: rgba(6, 182, 212, 0.12);
    border: 1px solid rgba(6, 182, 212, 0.28);
    border-radius: 999px;
    font-size: 12px;
    color: #0e7490;
}

.input-source-tabs {
    margin-bottom: 4px;
}

.input-source-tabs :deep(.el-tabs__header) {
    margin-bottom: 14px;
}

.input-source-tabs :deep(.el-tabs__item.is-active) {
    color: #0891b2;
    font-weight: 600;
}

.input-source-tabs :deep(.el-tabs__active-bar) {
    background-color: #06b6d4;
}

.input-source-tabs :deep(.el-tabs__item:hover) {
    color: #0e7490;
}

.input-tab-item {
    margin-bottom: 8px;
}

@media (max-width: 768px) {
    .field-row {
        grid-template-columns: 1fr;
        gap: 6px;
    }
}
</style>

<style>
/* tooltip 挂到 body，需非 scoped */
.asn-tip-popper {
    max-width: min(520px, 92vw) !important;
    padding: 10px 12px !important;
    border: 1px solid #94a3b8 !important;
    background: #f1f5f9 !important;
    box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12) !important;
}

.asn-tip-popper .asn-tip {
    font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', 'Courier New', monospace;
    font-size: 12px;
    color: #0f172a;
    line-height: 1.45;
}

.asn-tip-popper .asn-tip-row {
    display: flex;
    gap: 10px;
    align-items: baseline;
    margin-top: 4px;
}

.asn-tip-popper .asn-tip-row .k {
    color: #334155;
    flex-shrink: 0;
}

.asn-tip-popper .asn-tip-row .v {
    color: #0f172a;
    word-break: break-all;
}

.asn-tip-popper .asn-tip-row.encaps {
    color: #475569;
    font-style: italic;
    margin: 6px 0 2px;
}

.asn-tip-popper .asn-tip-desc {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    font-size: 11px;
    color: #64748b;
    margin: 1px 0 6px;
}

.asn-tip-popper .asn-tip-value {
    margin: 4px 0 0;
    padding: 8px;
    max-height: 220px;
    overflow: auto;
    background: #e2e8f0;
    border: 1px solid #cbd5e1;
    border-radius: 4px;
    white-space: pre-wrap;
    word-break: break-all;
    font-size: 11px;
    line-height: 1.35;
}
</style>
