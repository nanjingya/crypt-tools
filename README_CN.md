# crypt-tools 中文说明

> 完整文档见 [README.md](./README.md)。本页为简要中文索引。

一款基于 Vue 3 的浏览器端密码学工具箱，支持国密与国际算法，运算均在本地完成。

## 主要能力（近期更新）

- **对称加密**：AES / SM4 / XChaCha20，支持随机密钥与 IV
- **文件加密**：AES-256-CBC、SM4-CBC
- **密钥派生**：PBKDF2、HKDF、scrypt、Argon2id
- **密钥交换**：ECDH / X25519
- **JWT**：HS* / RS256 / ES256 / EdDSA
- **TOTP / HOTP**：动态口令与计数器口令（含二维码）
- **SSH 密钥**：OpenSSH 生成与指纹解析
- **证书**：RSA / SM2 自签名、PKCS#12（含 SM2/ECC）、CMS/PKCS#7（RSA）
- **格式转换**：PEM ↔ DER、PKCS#1 ↔ PKCS#8、P12、CMS

## 项目设置

```sh
npm install
npm run dev
npm run build
```

本地开发默认：`https://localhost:8099/tools`（自签名 HTTPS）

自测脚本：

```sh
node scripts/selftest-p1p2.mjs
```
