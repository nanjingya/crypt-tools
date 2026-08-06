# crypt-tools 中文说明

> 完整文档见 [README.md](./README.md)。

一款基于 Vue 3 的浏览器端密码学工具箱，支持国密与国际算法，运算均在本地完成。

## 主要能力

- **对称**：AES / SM4 / ChaCha20 / XChaCha20 / **ZUC**
- **非对称**：RSA（含 OAEP）/ SM2 / ECDSA / Ed25519 / **SM9**
- **抗量子**：ML-KEM-768 / ML-DSA-65 / X25519·SM2 混合
- **密钥交换**：P-256 / P-384 / X25519 / SM2
- **密钥派生**：PBKDF2、HKDF、scrypt、Argon2id
- **证书**：自签名、CRL、PKCS#12（RSA/ECC/SM2）、CMS（RSA）
- **其它**：JWT、TOTP/HOTP、SSH、文件加解密与哈希

## 命令

```sh
npm install
npm run dev
npm run build
npm run test:crypto
```

本地开发：`https://localhost:8099/tools`
