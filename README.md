# crypt-tools — 综合密码学工具箱

> **作者：Nan Jing Ya**
> 一款基于 Vue 3 的全功能浏览器端密码学工具集，支持国密算法与国际主流算法，所有运算均在本地完成，数据不上传服务器。

---

## 目录

- [项目简介](#项目简介)
- [在线访问](#在线访问)
- [功能概览](#功能概览)
- [工具详情](#工具详情)
  - [加解密](#1-加解密)
  - [非对称加密--数字签名](#2-非对称加密--数字签名)
  - [编码--解码](#3-编码--解码)
  - [哈希计算](#4-哈希计算)
  - [消息认证码](#5-消息认证码)
  - [随机密码生成器](#6-随机密码生成器)
  - [文件加密](#7-文件加密)
  - [文件哈希](#8-文件哈希)
  - [密钥派生-KDF](#9-密钥派生-kdf)
  - [数字信封](#10-数字信封混合加密)
  - [JWT-工具](#11-jwt-工具)
  - [TOTP-验证码](#12-totp-验证码)
  - [UUID-生成器](#13-uuid-生成器)
  - [证书生成](#14-证书生成)
  - [证书解析](#15-证书解析)
  - [证书链验证](#16-证书链验证)
  - [证书对比](#17-证书对比)
  - [证书模板校验](#18-证书模板校验)
  - [格式转换](#19-格式转换)
  - [密钥交换](#20-密钥交换)
  - [SSH-密钥](#21-ssh-密钥)
- [技术栈](#技术栈)
- [项目结构](#项目结构)
- [本地开发](#本地开发)
- [构建与部署](#构建与部署)
- [算法支持一览](#算法支持一览)
- [安全说明](#安全说明)

---

## 项目简介

**crypt-tools** 是一款运行于浏览器的综合密码学工具箱，专为密码学学习、安全测试、证书管理和日常加密需求而设计。

核心设计原则：

- **纯前端运算**：所有密码学操作均在浏览器本地执行，无需后端服务，数据不离开本机。
- **双语界面**：全面支持简体中文与英文，可一键切换。
- **国密优先**：原生支持 SM2、SM3、SM4 国密算法，同时兼容 RSA、AES、ECDSA、Ed25519 等国际标准。
- **证书工具链完整**：从证书生成、解析、比对、链验证到模板校验，覆盖 X.509 证书管理全流程。
- **离线可用**：构建产物为静态文件，可部署在任意 Web 服务器或本地打开，无需联网。

---

## 在线访问

```
https://<服务器IP>:8099/
```

> 本地开发默认地址：`https://localhost:8099/tools`（启用了自签名 HTTPS）

---

## 功能概览

| 分类 | 工具 | 路由 |
|------|------|------|
| 对称加密 | AES / SM4 / XChaCha20 加解密 | `/encrypt-decrypt` |
| 非对称加密 | RSA / SM2 / ECDSA / Ed25519 | `/asen` |
| 编码工具 | Base64 / Hex / URL / Base32 / Base58 / Punycode | `/ende` |
| 哈希 | MD5 / SHA 系列 / SM3 | `/hash` |
| 消息认证码 | HMAC 系列 / SM4-MAC / CMAC | `/message_authCode` |
| 随机密码 | 密码生成 + 强度分析 | `/randompwd` |
| 文件加密 | AES-256-CBC / SM4-CBC 文件加密 | `/file_encrypt` |
| 文件哈希 | 大文件哈希计算与校验 | `/file-hash` |
| 密钥派生 | PBKDF2 / HKDF / scrypt / Argon2id | `/kdf` |
| 数字信封 | RSA+AES / SM2+SM4 混合加密 | `/hybrid-encrypt` |
| 密钥交换 | ECDH / X25519 共享密钥协商 | `/key-exchange` |
| JWT | 解析 / 生成 / 验证 JWT | `/jwt` |
| TOTP / HOTP | 动态口令与计数器口令 | `/totp` |
| UUID | UUID v1/v4/v7 / NanoID | `/uuid` |
| SSH 密钥 | OpenSSH 密钥生成与指纹解析 | `/ssh` |
| 证书生成 | 密钥对 / CSR / 自签名 / PKCS#12 | `/cert_tools` |
| 证书解析 | X.509 DER/PEM 解析展示 | `/cert_parse` |
| 证书链验证 | 多级证书链完整性校验 | `/cert-chain` |
| 证书对比 | 两张证书差异高亮对比 | `/cert-compare` |
| 证书模板校验 | 证书与模板 JSON/XML 一致性校验 | `/cert-template-check` |
| 格式转换 | PEM ↔ DER / PKCS#1 ↔ PKCS#8 / P12 / CMS | `/format-convert` |

---

## 工具详情

### 1. 加解密

**路由：** `/encrypt-decrypt`

对称加密的核心工具，支持 AES、国密 SM4 与 XChaCha20，涵盖多种分组模式。

**支持算法：**

| 算法 | 密钥长度 | 支持模式 |
|------|---------|---------|
| AES-128 | 128 bit（32 位十六进制）| GCM、CBC、CFB、OFB、CTR、ECB |
| AES-256 | 256 bit（64 位十六进制）| GCM、CBC、CFB、OFB、CTR、ECB |
| SM4 | 128 bit（32 位十六进制）| ECB、CBC |
| XChaCha20 | 256 bit | 流加密（24 字节 nonce）|

**特性：**
- 一键随机生成密钥 / IV
- 密钥长度不足时自动补 0 填充
- 支持自定义 IV（初始向量）
- 输入/输出均支持文本与十六进制格式
- GCM 模式提供附加认证标签（AAD）

---

### 2. 非对称加密 / 数字签名

**路由：** `/asen`

提供多种非对称算法的密钥对生成、加密/解密及数字签名/验签功能。

**支持算法：**

| 算法 | 密钥长度 | 功能 |
|------|---------|------|
| RSA | 1024 / 2048 / 3072 / 4096 bit | 加密、解密、签名、验签 |
| SM2 | 256 bit（国密标准）| 加密、解密、签名、验签 |
| ECDSA | 256 bit（P-256 曲线）| 签名、验签 |
| Ed25519 | 256 bit | 签名、验签 |

**特性：**
- 一键生成密钥对（公钥 + 私钥）
- 支持 PEM 格式导入/导出
- SM2 支持 C1C3C2 / C1C2C3 两种密文格式
- RSA 支持 PKCS#1 v1.5 与 OAEP 填充模式

---

### 3. 编码 / 解码

**路由：** `/ende`

**支持格式：**

| 编码格式 | 说明 |
|---------|------|
| Base64 | 标准 Base64 编解码 |
| Base32 | RFC 4648 Base32 编解码 |
| Base58 | Bitcoin 风格 Base58 编解码 |
| Hex | 十六进制字符串编解码 |
| URL 编码 | 百分号编码（percent-encoding）|
| Unicode | Unicode 转义序列（\uXXXX）|
| UTF-8 字节 | 字节序列展示 |
| Punycode | 国际化域名（IDN）编解码 |

---

### 4. 哈希计算

**路由：** `/hash`

对任意文本计算哈希摘要，支持带密钥的 HMAC 变体。

**支持算法：**

| 算法 | 摘要长度 | 说明 |
|------|---------|------|
| MD5 | 128 bit | 通用摘要（不推荐用于安全场景）|
| SHA-1 | 160 bit | 已不推荐用于安全场景 |
| SHA-224 | 224 bit | SHA-2 家族 |
| SHA-256 | 256 bit | 最常用安全摘要 |
| SHA-384 | 384 bit | SHA-2 家族 |
| SHA-512 | 512 bit | SHA-2 家族 |
| SHA3-256 | 256 bit | SHA-3 Keccak 系列 |
| SHA3-512 | 512 bit | SHA-3 Keccak 系列 |
| SM3 | 256 bit | 国密哈希标准 |

所有算法均支持对应 **HMAC** 变体（需输入密钥）。

---

### 5. 消息认证码

**路由：** `/message_authCode`

对消息计算 MAC，用于验证数据完整性和真实性。

**支持：**
- HMAC-MD5 / HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512
- HMAC-SM3
- SM4-CBC-MAC（国密消息认证码）

---

### 6. 随机密码生成器

**路由：** `/randompwd`

**生成功能：**
- 可配置密码长度（4 ～ 128 字符）
- 字符集选项：大写字母、小写字母、数字、特殊符号（可自由组合）

**强度分析功能：**
- 信息熵（单位：bit）
- 字符空间大小
- 字符组成统计（大写/小写/数字/符号/中文）
- 预估破解时间（基于暴力穷举计算）

---

### 7. 文件加密

**路由：** `/file_encrypt`

对任意文件进行加密和解密，支持大文件处理。

**特性：**
- 算法：AES-256-CBC、SM4-CBC（国密）
- 支持任意格式文件（文档、图片、压缩包等）
- 流式处理，适合大体积文件
- 加密结果可直接下载为加密文件
- 解密时自动恢复原始文件名与格式
- SM4 密文带 `SM4CBC1` 魔数与 IV，便于识别格式

---

### 8. 文件哈希

**路由：** `/file-hash`

对本地文件计算哈希值，用于完整性校验。

**支持算法：** MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 / SM3

**特性：**
- 无需上传文件，完全本地计算
- 支持大文件分块读取
- 可输入参考哈希值进行一键比对校验

---

### 9. 密钥派生 (KDF)

**路由：** `/kdf`

从密码或主密钥派生子密钥。

**支持算法：**

| 算法 | 说明 |
|------|------|
| PBKDF2 | 基于密码的密钥派生，支持自定义迭代次数和 Salt |
| HKDF | 基于 HMAC 的密钥派生（Extract-and-Expand）|
| scrypt | 内存困难型 KDF，可配置 N/r/p |
| Argon2id | 抗侧信道的现代密码哈希 / 密钥派生 |

**附加功能：**
- 支持 PHC 格式字符串（Password Hashing Competition 标准格式）解析与验证
- 可用于密码哈希存储方案的验证

---

### 10. 数字信封（混合加密）

**路由：** `/hybrid-encrypt`

结合非对称加密与对称加密的混合方案，适用于大数据加密传输场景。

**支持方案：**

| 方案 | 对称算法 | 非对称算法 |
|------|---------|---------|
| 国密方案 | SM4（随机对称密钥）| SM2（加密对称密钥）|
| 国际方案 | AES-256（随机对称密钥）| RSA（加密对称密钥）|

**工作流程：**
1. 随机生成对称密钥
2. 用对称密钥加密消息体
3. 用接收方公钥加密对称密钥
4. 输出"加密密钥 + 加密消息体"组合

---

### 11. JWT 工具

**路由：** `/jwt`

JSON Web Token 的全生命周期管理工具。

**功能：**
- **解析**：分解 Header、Payload、Signature 三段，自动 Base64Url 解码展示
- **生成**：输入 Payload 和密钥，选择算法，生成标准 JWT
- **验证**：校验 JWT 签名有效性及过期时间（`exp`）

**支持签名算法：** HS256 / HS384 / HS512 / RS256 / ES256 / EdDSA

---

### 12. TOTP 验证码

**路由：** `/totp`

基于时间的一次性密码（RFC 6238）与基于计数器的 HOTP（RFC 4226）工具，兼容 Google Authenticator、Microsoft Authenticator 等主流 App。

**功能：**
- 输入 Base32 密钥，实时生成当前 TOTP 6/8 位验证码
- 展示验证码剩余有效时间（30/60 秒窗口）
- 生成 `otpauth://totp/` 格式 URI，可生成二维码供 App 扫描录入
- 支持自定义账户名、发行者、步长、位数
- HOTP：按计数器生成口令，支持计数器递增

---

### 13. UUID 生成器

**路由：** `/uuid`

**支持格式：**

| 格式 | 说明 |
|------|------|
| UUID v1 | 基于时间戳和 MAC 地址 |
| UUID v4 | 基于随机数（最常用）|
| UUID v7 | 基于 Unix 时间戳（单调递增，适合数据库主键）|
| NanoID | 短小的 URL 友好唯一 ID（可自定义长度和字符集）|
| 随机令牌 | 指定长度的随机十六进制字符串 |

**附加功能：** UUID 格式解析（提取版本、变体、时间戳等元信息）

---

### 14. 证书生成

**路由：** `/cert_tools`

![证书生成](src/assets/demo/2.png)

X.509 证书全流程生成工具。

**功能：**
- **密钥对生成**：RSA（2048/4096）、SM2、ECDSA-P256 密钥对，PEM 格式输出
- **CSR 生成**（Certificate Signing Request）：
  - 支持填写 Subject DN（CN / OU / O / L / ST / C）
  - 支持添加 SAN（Subject Alternative Names）
  - 输出标准 PKCS#10 CSR
- **自签名证书**：基于密钥对直接签发自签名 X.509 v3 证书
- **SM2 国密证书**：符合 GM/T 0015 标准的 SM2 自签名证书生成

---

### 15. 证书解析

**路由：** `/cert_parse`

将 X.509 证书解析为人类可读格式。

**支持输入：**
- PEM（`-----BEGIN CERTIFICATE-----` 格式）
- Base64 DER
- 二进制 DER 文件（.cer / .crt / .der）

**展示内容：**
- 版本号、序列号
- 颁发者（Issuer DN）、主题（Subject DN）
- 有效期（Not Before / Not After）
- 公钥算法、密钥长度、公钥值
- 签名算法
- 所有扩展字段（KeyUsage、ExtKeyUsage、BasicConstraints、SAN、CDP、AIA、SKI、AKI 等）
- 原始 ASN.1 结构树

---

### 16. 证书链验证

**路由：** `/cert-chain`

验证一条多级证书链的完整性。

**校验项：**
- 颁发者（Issuer）与主题（Subject）匹配关系
- 上级证书签名对下级证书的签名验证
- 证书有效期是否在当前时间范围内
- BasicConstraints：中间 CA 证书是否具有 `cA=true`
- 链顶是否为自签名（根证书）

**支持：** 任意层级证书链（根 CA → 中间 CA → 终端证书）

---

### 17. 证书对比

**路由：** `/cert-compare`

![证书对比](src/assets/demo/3.png)

并排展示两张证书的关键字段，差异处高亮标注。

**对比维度：**
- 基本信息：版本、序列号、算法、有效期
- 主题 / 颁发者 DN（逐属性对比）
- 公钥类型与长度
- 扩展字段列表及各字段值
- 扩展是否关键（isCritical）

**适用场景：** 新旧证书更换前后对比、测试环境与生产环境证书差异排查

---

### 18. 证书模板校验

**路由：** `/cert-template-check`

![证书模板校验](src/assets/demo/1.png)

将实际证书与模板 JSON/XML 规范进行一致性校验，验证证书是否符合签发策略。

**模板格式：** 支持包含 `templateXml` / `simpleTemplateXml` 字段的 JSON 对象，兼容常见 CA 系统的模板导出格式（CTML）。

**校验项：**

| 校验项 | 说明 |
|--------|------|
| 证书版本 | 与模板 `certVersion` 对比 |
| 签名算法 | 与模板 `sigalg` 对比（如 SM3WithSM2）|
| 公钥算法 | 与模板 `alg` 对比（SM2 / RSA 等）|
| 公钥长度 | 与模板 `algLength` 对比 |
| Subject DN | 支持 `XXXX` 通配符的模板 DN 匹配，顺序不敏感 |
| KeyUsage | 比特掩码值 + 是否关键（isCritical）|
| BasicConstraints | whetherCA + 是否关键 |
| 有效期天数 | 与 `defaultValidDate` 对比 |
| CRL 分发点 | 扩展存在性（CRLDistPointPolicy）|
| OCSP / AIA | 扩展存在性（AuthInfoAccessPolicy）|
| SKI / AKI | 扩展存在性 |
| 自定义扩展 | 按 OID 检查存在性；`mustSpecify=false` 的可选扩展不计入失败 |

**结果展示：** 逐项列出"期望值 / 实际值 / 通过/失败"，并汇总总通过数与失败数。

---

### 19. 格式转换

**路由：** `/format-convert`

证书与密钥的格式互转工具。

**支持转换：**

| 转换方向 | 说明 |
|---------|------|
| PEM → DER | Base64 解码为二进制 DER |
| DER → PEM | 二进制 DER 编码为 PEM |
| PKCS#1 → PKCS#8 | RSA 私钥封装格式转换 |
| PKCS#8 → PKCS#1 | PKCS#8 解封装为 PKCS#1 |
| 生成 PKCS#12 | 将证书 + 私钥打包为 .p12/.pfx（支持 RSA / SM2 / ECC）|
| 解析 PKCS#12 | 从 .p12/.pfx 文件提取证书与私钥（需输入密码）|
| CMS / PKCS#7 | RSA SignedData 签名与验签 |

---

### 20. 密钥交换

**路由：** `/key-exchange`

基于椭圆曲线的密钥协商，本地生成密钥对并计算共享密钥。

**支持：** ECDH（P-256 等）/ X25519

---

### 21. SSH 密钥

**路由：** `/ssh`

OpenSSH 格式密钥工具。

**功能：**
- 生成 RSA 2048/3072/4096、Ed25519 密钥对
- 输出 OpenSSH 公钥行与私钥（PEM / Ed25519 base64）
- 解析公钥并计算 SHA256 指纹

---

## 技术栈

### 前端框架

| 技术 | 版本 | 用途 |
|------|------|------|
| Vue 3 | ^3.4.29 | 核心框架（Composition API）|
| Vue Router | ^4.3.3 | 单页路由管理 |
| Pinia | ^2.3.1 | 状态管理 |
| Element Plus | ^2.8.4 | UI 组件库 |
| vue-i18n | ^9.14.1 | 中英文国际化 |
| Tailwind CSS | ^3.4.13 | 原子化 CSS 样式 |

### 密码学库

| 库 | 版本 | 用途 |
|----|------|------|
| sm-crypto | ^0.3.13 | SM2 / SM3 / SM4 国密算法 |
| crypto-js | ^4.2.0 | AES / SHA / HMAC 等通用算法 |
| jsencrypt | ^3.3.2 | RSA 加解密与签名 |
| elliptic | ^6.6.1 | ECDSA 椭圆曲线算法 |
| tweetnacl | ^1.0.3 | Ed25519 签名算法 |
| @lapo/asn1js | ^2.1.1 | ASN.1 / DER 证书解析 |
| node-forge | ^1.3.3 | 证书生成、PKCS#12 处理 |

### 构建工具

| 工具 | 版本 | 用途 |
|------|------|------|
| Vite | ^5.3.1 | 构建与开发服务器 |
| @vitejs/plugin-vue | ^5.0.5 | Vue SFC 支持 |
| @vitejs/plugin-basic-ssl | ^1.1.0 | 本地 HTTPS |
| @vitejs/plugin-legacy | ^5.4.3 | 旧浏览器兼容 |
| unplugin-auto-import | ^0.18.3 | API 自动导入 |
| unplugin-vue-components | ^0.27.4 | 组件自动注册 |

---

## 项目结构

```
crypt-tools/
├── public/
│   └── cert/                    # 证书相关静态页（独立 HTML）
│       ├── index-cert.html
│       ├── issue-csr.html
│       ├── issue-public-key.html
│       └── x509.js
├── src/
│   ├── assets/                  # 静态资源（CSS / 图片）
│   ├── components/              # 通用 Vue 组件
│   ├── locales/
│   │   ├── zh.json              # 简体中文语言包
│   │   └── en.json              # 英文语言包
│   ├── router/
│   │   └── index.js             # 路由配置（21 个路由）
│   ├── stores/
│   │   └── useEditorStore.js    # Pinia 状态管理
│   ├── utils/                   # 工具函数
│   │   ├── aes-gcm.js           # AES-GCM 加解密封装
│   │   ├── certTool.js          # X.509 证书生成工具
│   │   ├── crypto.js            # 哈希 / HMAC 封装
│   │   ├── cryptojs-aes.js      # AES 多模式封装
│   │   ├── encode-tool.js       # Base64 / Hex 编解码
│   │   ├── sm-crypto-sm4.js     # SM4 加解密封装
│   │   ├── sm2SelfSignCert.js   # SM2 自签名证书生成
│   │   └── system-detect.js     # 浏览器检测
│   ├── views/                   # 页面组件（每个工具一个 .vue 文件）
│   │   ├── encrypt_decrypt.vue  # 对称加密
│   │   ├── rsasm2.vue           # 非对称加密
│   │   ├── encode_decode.vue    # 编码/解码
│   │   ├── hash.vue             # 哈希计算
│   │   ├── message_authCode.vue # 消息认证码
│   │   ├── randompwd.vue        # 随机密码
│   │   ├── file_encrypt.vue     # 文件加密
│   │   ├── file_hash.vue        # 文件哈希
│   │   ├── kdf_tool.vue         # 密钥派生
│   │   ├── hybrid_encrypt.vue   # 数字信封
│   │   ├── jwt_tool.vue         # JWT 工具
│   │   ├── totp_tool.vue        # TOTP 验证码
│   │   ├── uuid_tool.vue        # UUID 生成器
│   │   ├── cert_tools.vue       # 证书生成
│   │   ├── cert_parse.vue       # 证书解析
│   │   ├── cert_chain.vue       # 证书链验证
│   │   ├── cert_compare.vue     # 证书对比
│   │   ├── cert_template_check.vue # 证书模板校验
│   │   ├── format_convert.vue   # 格式转换
│   │   └── about.vue            # 关于页面
│   ├── App.vue                  # 根组件
│   ├── i18n.js                  # 国际化配置
│   ├── main.js                  # 应用入口
│   └── store.js                 # 全局状态
├── index.html                   # HTML 入口
├── vite.config.js               # Vite 构建配置
├── tailwind.config.js           # Tailwind CSS 配置
└── package.json
```

---

## 本地开发

### 环境要求

- Node.js >= 18.x
- npm >= 9.x

### 安装依赖

```sh
npm install
```

### 启动开发服务器

```sh
npm run dev
```

启动后访问：`https://localhost:8099/tools`

> 开发服务器启用了自签名 HTTPS，浏览器会提示证书不受信任，点击"高级 → 继续访问"即可。

### 其他命令

```sh
# 生产构建
npm run build

# 开发模式构建（含 Source Map）
npm run build-dev

# 预览生产构建
npm run preview
```

---

## 构建与部署

### 生产构建

```sh
npm run build
```

构建产物输出至 `dist/` 目录，为纯静态文件，可直接部署至：

- Nginx / Apache / Caddy 等 Web 服务器
- GitHub Pages / GitLab Pages
- 对象存储（OSS / COS / S3）静态托管
- 任意支持静态文件的 CDN

### Nginx 配置示例

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;

    ssl_certificate     /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    root /path/to/crypt-tools/dist;
    index index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }
}
```

> 由于使用了 HTML5 History 路由模式，需配置 fallback 到 `index.html`，否则直接访问子路由会报 404。

---

## 算法支持一览

### 对称加密

| 算法 | 标准 | 密钥长度 | 模式 |
|------|------|---------|------|
| AES-128 | NIST FIPS 197 | 128 bit | GCM / CBC / CFB / OFB / CTR / ECB |
| AES-256 | NIST FIPS 197 | 256 bit | GCM / CBC / CFB / OFB / CTR / ECB |
| SM4 | GB/T 32907-2016 | 128 bit | ECB / CBC |

### 非对称加密与签名

| 算法 | 标准 | 密钥长度 | 功能 |
|------|------|---------|------|
| RSA | PKCS#1 / RFC 3447 | 1024 ～ 4096 bit | 加密、签名 |
| SM2 | GM/T 0003 | 256 bit | 加密、签名 |
| ECDSA | FIPS 186-4 | 256 bit (P-256) | 签名 |
| Ed25519 | RFC 8032 | 256 bit | 签名 |

### 哈希 / 摘要

| 算法 | 标准 | 摘要长度 |
|------|------|---------|
| MD5 | RFC 1321 | 128 bit |
| SHA-1 | FIPS 180-4 | 160 bit |
| SHA-224 / 256 / 384 / 512 | FIPS 180-4 | 224 ～ 512 bit |
| SHA3-256 / 512 | FIPS 202 | 256 / 512 bit |
| SM3 | GB/T 32905-2016 | 256 bit |

### 密钥派生

| 算法 | 标准 | 说明 |
|------|------|------|
| PBKDF2 | RFC 2898 | 基于密码的密钥派生 |
| HKDF | RFC 5869 | 基于 HMAC 的密钥派生 |
| scrypt | RFC 7914 | 内存困难型 KDF |
| Argon2id | RFC 9106 | 现代密码哈希 / 密钥派生 |

### 证书与 PKI

| 格式 / 标准 | 说明 |
|------------|------|
| X.509 v3 | 国际证书标准 |
| GM/T 0015 | 国密 SM2 证书格式规范 |
| PKCS#10 | CSR 格式 |
| PKCS#8 | 私钥封装格式 |
| PKCS#12 | 证书与私钥打包格式（.p12 / .pfx）|
| ASN.1 / DER / PEM | 证书编码格式 |

---

## 安全说明

1. **数据不离本机**：所有密码学运算在浏览器内存中完成，不向任何服务器发送数据，建议在内网或本地环境部署使用。

2. **弱算法提示**：MD5、SHA-1、RSA-1024 已被证明存在安全隐患，工具提供支持仅用于兼容旧系统或学习研究，不建议用于新系统的安全设计。

3. **HTTPS 必要性**：Web Crypto API 及部分浏览器安全特性要求在 HTTPS 环境下运行，建议始终通过 HTTPS 访问本工具。

4. **密钥保管**：工具不持久化任何密钥或私钥数据，刷新页面后数据即清除，用户需自行妥善保管生成的私钥。

5. **自签名证书**：工具生成的自签名证书仅供测试使用，不被浏览器等客户端信任，生产环境请使用受信任 CA 签发的证书。

---

**作者：Nan Jing Ya**
