/**
 * SM2自签名证书生成工具
 * 基于纯JavaScript国密算法库的SM2自签名证书前端生成方法
 * 
 * 实现模块：
 * 1. SM2密钥对生成模块
 * 2. 证书信息构造模块
 * 3. 自签名引擎模块（核心创新点）
 * 4. ASN.1编码与组装模块
 * 5. 输出与导出模块
 */

import smCrypto from 'sm-crypto'
const { sm2, sm3 } = smCrypto

/**
 * ASN.1 编码工具
 */
const ASN1 = {
  // ASN.1 标签类型
  TAG: {
    BOOLEAN: 0x01,
    INTEGER: 0x02,
    BIT_STRING: 0x03,
    OCTET_STRING: 0x04,
    NULL: 0x05,
    OBJECT_IDENTIFIER: 0x06,
    UTF8String: 0x0C,
    PrintableString: 0x13,
    IA5String: 0x16,
    UTCTime: 0x17,
    SEQUENCE: 0x30,
    SET: 0x31,
    CONTEXT_SPECIFIC_0: 0xA0,
    CONTEXT_SPECIFIC_3: 0xA3,
  },

  /**
   * 编码长度字段
   */
  encodeLength(length) {
    if (length < 128) {
      return [length];
    }
    const bytes = [];
    let temp = length;
    while (temp > 0) {
      bytes.unshift(temp & 0xFF);
      temp >>= 8;
    }
    return [0x80 | bytes.length, ...bytes];
  },

  /**
   * 编码布尔值
   */
  encodeBoolean(value) {
    return [this.TAG.BOOLEAN, 1, value ? 0xFF : 0x00];
  },

  /**
   * 编码整数
   */
  encodeInteger(value) {
    let bytes = [];
    if (typeof value === 'number') {
      if (value === 0) {
        bytes = [0];
      } else {
        while (value > 0) {
          bytes.unshift(value & 0xFF);
          value >>= 8;
        }
        // 如果最高位是1，需要在前面加0以表示正数
        if (bytes[0] & 0x80) {
          bytes.unshift(0);
        }
      }
    } else if (value instanceof Uint8Array || Array.isArray(value)) {
      bytes = Array.from(value);
      // 如果最高位是1，需要在前面加0以表示正数
      if (bytes.length > 0 && bytes[0] & 0x80) {
        bytes.unshift(0);
      }
    } else if (typeof value === 'string') {
      // 假设是十六进制字符串
      bytes = this.hexToBytes(value);
      if (bytes.length > 0 && bytes[0] & 0x80) {
        bytes.unshift(0);
      }
    }
    
    return [this.TAG.INTEGER, ...this.encodeLength(bytes.length), ...bytes];
  },

  /**
   * 编码位串
   */
  encodeBitString(bytes) {
    const unusedBits = 0; // SM2签名不需要填充位
    return [this.TAG.BIT_STRING, ...this.encodeLength(bytes.length + 1), unusedBits, ...bytes];
  },

  /**
   * 编码八位字节串
   */
  encodeOctetString(bytes) {
    return [this.TAG.OCTET_STRING, ...this.encodeLength(bytes.length), ...bytes];
  },

  /**
   * 编码NULL
   */
  encodeNull() {
    return [this.TAG.NULL, 0];
  },

  /**
   * 编码对象标识符 (OID)
   */
  encodeOID(oid) {
    const parts = oid.split('.').map(Number);
    const bytes = [];
    
    // 第一个字节编码前两个部分
    bytes.push(parts[0] * 40 + parts[1]);
    
    // 编码剩余部分
    for (let i = 2; i < parts.length; i++) {
      let value = parts[i];
      if (value < 128) {
        bytes.push(value);
      } else {
        const temp = [];
        while (value > 0) {
          temp.unshift((value & 0x7F) | (temp.length > 0 ? 0x80 : 0));
          value >>= 7;
        }
        bytes.push(...temp);
      }
    }
    
    return [this.TAG.OBJECT_IDENTIFIER, ...this.encodeLength(bytes.length), ...bytes];
  },

  /**
   * 编码UTF8字符串
   */
  encodeUTF8String(str) {
    const bytes = Array.from(new TextEncoder().encode(str));
    return [this.TAG.UTF8String, ...this.encodeLength(bytes.length), ...bytes];
  },

  /**
   * 编码PrintableString
   */
  encodePrintableString(str) {
    const bytes = Array.from(str).map(c => c.charCodeAt(0));
    return [this.TAG.PrintableString, ...this.encodeLength(bytes.length), ...bytes];
  },

  /**
   * 编码UTCTime (YYMMDDHHMMSSZ)
   */
  encodeUTCTime(date) {
    const year = date.getUTCFullYear().toString().slice(-2);
    const month = String(date.getUTCMonth() + 1).padStart(2, '0');
    const day = String(date.getUTCDate()).padStart(2, '0');
    const hour = String(date.getUTCHours()).padStart(2, '0');
    const minute = String(date.getUTCMinutes()).padStart(2, '0');
    const second = String(date.getUTCSeconds()).padStart(2, '0');
    const timeStr = `${year}${month}${day}${hour}${minute}${second}Z`;
    const bytes = Array.from(timeStr).map(c => c.charCodeAt(0));
    return [this.TAG.UTCTime, ...this.encodeLength(bytes.length), ...bytes];
  },

  /**
   * 编码SEQUENCE
   */
  encodeSequence(elements) {
    const content = elements.flat();
    return [this.TAG.SEQUENCE, ...this.encodeLength(content.length), ...content];
  },

  /**
   * 编码SET
   */
  encodeSet(elements) {
    const content = elements.flat();
    return [this.TAG.SET, ...this.encodeLength(content.length), ...content];
  },

  /**
   * 编码Context Specific标签
   */
  encodeContextSpecific(tag, elements, constructed = true) {
    const tagByte = 0x80 | (constructed ? 0x20 : 0) | tag;
    const content = elements.flat();
    return [tagByte, ...this.encodeLength(content.length), ...content];
  },

  /**
   * 十六进制字符串转字节数组
   */
  hexToBytes(hex) {
    hex = hex.replace(/^0x/, '').replace(/\s/g, '');
    const bytes = [];
    for (let i = 0; i < hex.length; i += 2) {
      bytes.push(parseInt(hex.substr(i, 2), 16));
    }
    return bytes;
  },

  /**
   * 字节数组转十六进制字符串
   */
  bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }
};

/**
 * SM2自签名证书生成器
 */
class SM2SelfSignCert {
  constructor() {
    // SM2和SM3的OID
    this.OID_SM2 = '1.2.156.10197.1.301'; // SM2算法OID
    this.OID_SM3WithSM2 = '1.2.156.10197.1.501'; // SM2withSM3签名算法OID
    this.OID_SM2_PUBLIC_KEY = '1.2.840.10045.2.1'; // EC公钥OID
    this.OID_SM2_CURVE = '1.2.156.10197.1.301'; // SM2曲线OID
    
    // 扩展OID
    this.OID_KEY_USAGE = '2.5.29.15';
    this.OID_BASIC_CONSTRAINTS = '2.5.29.19';
    this.OID_SUBJECT_ALT_NAME = '2.5.29.17';
    this.OID_EXTENDED_KEY_USAGE = '2.5.29.37';
    this.OID_SUBJECT_KEY_IDENTIFIER = '2.5.29.14';
    this.OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35';
  }

  /**
   * 模块1: SM2密钥对生成
   * 利用浏览器密码学安全随机数生成器产生私钥参数
   * 通过椭圆曲线算法推导出公钥，格式化为 04||X||Y 的十六进制字符串形式
   */
  generateSM2KeyPair() {
    try {
      // 使用sm-crypto库生成SM2密钥对
      const keypair = sm2.generateKeyPairHex();
      
      return {
        privateKey: keypair.privateKey,
        publicKey: keypair.publicKey, // 已经是 04||X||Y 格式
        publicKeyHex: keypair.publicKey
      };
    } catch (error) {
      console.error('SM2密钥对生成失败:', error);
      throw new Error('SM2密钥对生成失败: ' + error.message);
    }
  }

  /**
   * 生成SM2密钥对（PEM格式）
   * @returns {Object} 包含PEM格式的公钥、私钥以及十六进制密钥
   */
  generateKeyPair() {
    const keypair = this.generateSM2KeyPair();
    return {
      publicKey: this.exportPublicKeyToPEM(keypair.publicKey),
      privateKey: this.exportPrivateKeyToPEM(keypair.privateKey),
      publicKeyHex: keypair.publicKey,
      privateKeyHex: keypair.privateKey
    };
  }

  /**
   * 构造证书请求信息 (CertificationRequestInfo)
   * 按RFC 2986标准组织CSR的ASN.1结构
   */
  constructCSRInfo(subject, subjectAltNames, publicKeyHex) {
    // version = 0 (v1)
    const version = ASN1.encodeInteger(0);

    // subject 名称
    const subjectName = this.encodeX509Name(subject);

    // 主体公钥信息
    const subjectPublicKeyInfo = this.encodeSM2PublicKey(publicKeyHex);

    const elements = [version, subjectName, subjectPublicKeyInfo];

    // attributes: [0] extensionRequest 携带 SubjectAltName 扩展
    if (subjectAltNames && subjectAltNames.length > 0) {
      const extList = this.encodeExtensions({ subjectAltName: subjectAltNames });
      const attribute = ASN1.encodeSequence([
        ASN1.encodeOID('1.2.840.113549.1.9.14'), // extensionRequest
        ASN1.encodeSet([extList])
      ]);
      elements.push(ASN1.encodeContextSpecific(0, [attribute]));
    }

    return ASN1.encodeSequence(elements);
  }

  /**
   * 生成SM2证书签名请求 (CSR)
   * @param {Object} options - CSR选项
   * @returns {Object} 包含CSR、公钥、私钥
   */
  generateCSR(options) {
    const keypair = options.keypair || this.generateSM2KeyPair();

    const subject = {
      CN: options.commonName || '',
      O: options.organization || '',
      OU: options.organizationUnit || '',
      C: options.country || '',
      ST: options.state || '',
      L: options.locality || '',
      Street: options.street || ''
    };

    const subjectAltNames = options.subjectAltNames || [];

    // 构造CSR信息
    const csrInfo = this.constructCSRInfo(subject, subjectAltNames, keypair.publicKey);

    // 使用SM2私钥签名
    const signatureBytes = this.signTBSCertificate(csrInfo, keypair.privateKey);

    // 组装完整CSR
    const csr = ASN1.encodeSequence([
      csrInfo,
      this.encodeSM2SignatureAlgorithm(),
      ASN1.encodeBitString(signatureBytes)
    ]);

    return {
      csr: this.exportToPEM(csr, 'CERTIFICATE REQUEST'),
      publicKey: this.exportPublicKeyToPEM(keypair.publicKey),
      privateKey: this.exportPrivateKeyToPEM(keypair.privateKey),
      publicKeyHex: keypair.publicKey,
      privateKeyHex: keypair.privateKey
    };
  }

  /**
   * 模块2: 证书信息构造
   * 按RFC 5280标准中定义的TBSCertificate ASN.1结构组织证书信息
   * 
   * @param {Object} certInfo - 证书信息
   * @returns {Array} DER编码的TBSCertificate
   */
  constructTBSCertificate(certInfo) {
    const {
      serialNumber,
      subject,
      issuer,
      notBefore,
      notAfter,
      publicKey,
      extensions = {},
      customDN = []
    } = certInfo;

    // 版本 (v3 = 2)
    const version = ASN1.encodeContextSpecific(0, [ASN1.encodeInteger(2)]);

    // 序列号 (使用crypto.getRandomValues()生成)
    const serial = ASN1.encodeInteger(serialNumber);

    // 签名算法标识符 (SM2withSM3)
    const signatureAlgorithm = this.encodeSM2SignatureAlgorithm();

    // 颁发者名称 (自签名时与主题相同)
    const issuerName = this.encodeX509Name(issuer || subject, customDN);

    // 有效期
    const validity = this.encodeValidity(notBefore, notAfter);

    // 主题名称
    const subjectName = this.encodeX509Name(subject, customDN);

    // 主题公钥信息
    const subjectPublicKeyInfo = this.encodeSM2PublicKey(publicKey);

    // 扩展
    const extensionsEncoded = this.encodeExtensions(extensions);

    // 组装TBSCertificate
    const tbsElements = [
      version,
      serial,
      signatureAlgorithm,
      issuerName,
      validity,
      subjectName,
      subjectPublicKeyInfo
    ];

    if (extensionsEncoded.length > 0) {
      tbsElements.push(ASN1.encodeContextSpecific(3, [extensionsEncoded]));
    }

    return ASN1.encodeSequence(tbsElements);
  }

  /**
   * 编码SM2签名算法标识符
   */
  encodeSM2SignatureAlgorithm() {
    return ASN1.encodeSequence([
      ASN1.encodeOID(this.OID_SM3WithSM2),
      ASN1.encodeNull()
    ]);
  }

  /**
   * 编码X.509名称
   */
  encodeX509Name(subject, customDN = []) {
    const rdnSequence = [];
    
    // X.509名称属性OID
    const nameOIDs = {
      CN: '2.5.4.3',    // Common Name
      O: '2.5.4.10',    // Organization
      OU: '2.5.4.11',   // Organizational Unit
      C: '2.5.4.6',     // Country
      ST: '2.5.4.8',    // State
      L: '2.5.4.7',     // Locality
      Street: '2.5.4.9' // Street
    };

    // 按顺序添加标准属性
    const order = ['C', 'ST', 'L', 'Street', 'O', 'OU', 'CN'];
    order.forEach(key => {
      if (subject[key]) {
        const attrTypeAndValue = ASN1.encodeSequence([
          ASN1.encodeOID(nameOIDs[key]),
          ASN1.encodeUTF8String(subject[key])
        ]);
        rdnSequence.push(ASN1.encodeSet([attrTypeAndValue]));
      }
    });

    // 添加自定义DN属性
    if (customDN && customDN.length > 0) {
      customDN.forEach(item => {
        if (item.oid && item.value) {
          const attrTypeAndValue = ASN1.encodeSequence([
            ASN1.encodeOID(item.oid),
            ASN1.encodeUTF8String(item.value)
          ]);
          rdnSequence.push(ASN1.encodeSet([attrTypeAndValue]));
        }
      });
    }

    return ASN1.encodeSequence(rdnSequence);
  }

  /**
   * 编码有效期
   */
  encodeValidity(notBefore, notAfter) {
    return ASN1.encodeSequence([
      ASN1.encodeUTCTime(notBefore),
      ASN1.encodeUTCTime(notAfter)
    ]);
  }

  /**
   * 编码SM2公钥
   * 格式: SubjectPublicKeyInfo
   */
  encodeSM2PublicKey(publicKeyHex) {
    // 公钥字节 (04||X||Y格式)
    const publicKeyBytes = ASN1.hexToBytes(publicKeyHex);
    
    // 算法标识符
    const algorithm = ASN1.encodeSequence([
      ASN1.encodeOID(this.OID_SM2_PUBLIC_KEY),
      ASN1.encodeOID(this.OID_SM2_CURVE)
    ]);

    // 公钥位串
    const publicKeyBitString = ASN1.encodeBitString(publicKeyBytes);

    return ASN1.encodeSequence([algorithm, publicKeyBitString]);
  }

  /**
   * 编码扩展
   */
  encodeExtensions(extensions) {
    const extList = [];

    // Basic Constraints
    if (extensions.basicConstraints !== undefined) {
      const isCA = extensions.basicConstraints.isCA || false;
      const bcValue = ASN1.encodeSequence([ASN1.encodeBoolean(isCA)]);
      const bcExtension = ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_BASIC_CONSTRAINTS),
        ASN1.encodeBoolean(true), // critical
        ASN1.encodeOctetString(bcValue)
      ]);
      extList.push(bcExtension);
    }

    // Key Usage
    if (extensions.keyUsage) {
      const keyUsageBits = this.encodeKeyUsage(extensions.keyUsage);
      const kuExtension = ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_KEY_USAGE),
        ASN1.encodeBoolean(true), // critical
        ASN1.encodeOctetString(keyUsageBits)
      ]);
      extList.push(kuExtension);
    }

    // Extended Key Usage
    if (extensions.extendedKeyUsage && extensions.extendedKeyUsage.length > 0) {
      const ekuOIDs = extensions.extendedKeyUsage.map(usage => ASN1.encodeOID(usage));
      const ekuValue = ASN1.encodeSequence(ekuOIDs);
      const ekuExtension = ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_EXTENDED_KEY_USAGE),
        ASN1.encodeOctetString(ekuValue)
      ]);
      extList.push(ekuExtension);
    }

    // Subject Alternative Name
    if (extensions.subjectAltName && extensions.subjectAltName.length > 0) {
      const sanValue = this.encodeSubjectAltName(extensions.subjectAltName);
      const sanExtension = ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_SUBJECT_ALT_NAME),
        ASN1.encodeOctetString(sanValue)
      ]);
      extList.push(sanExtension);
    }

    // Subject Key Identifier
    if (extensions.subjectKeyIdentifier) {
      const skiValue = ASN1.encodeOctetString(ASN1.hexToBytes(extensions.subjectKeyIdentifier));
      const skiExtension = ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_SUBJECT_KEY_IDENTIFIER),
        ASN1.encodeOctetString(skiValue)
      ]);
      extList.push(skiExtension);
    }

    // Authority Key Identifier
    if (extensions.authorityKeyIdentifier) {
      const akiValue = ASN1.encodeSequence([
        ASN1.encodeContextSpecific(0, ASN1.hexToBytes(extensions.authorityKeyIdentifier), false)
      ]);
      const akiExtension = ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_AUTHORITY_KEY_IDENTIFIER),
        ASN1.encodeOctetString(akiValue)
      ]);
      extList.push(akiExtension);
    }

    return extList.length > 0 ? ASN1.encodeSequence(extList) : [];
  }

  /**
   * 编码KeyUsage
   */
  encodeKeyUsage(usage) {
    // RFC 5280 KeyUsage BIT STRING（最高位在前）
    // digitalSignature(0) nonRepudiation(1) keyEncipherment(2) dataEncipherment(3)
    // keyAgreement(4) keyCertSign(5) cRLSign(6) encipherOnly(7) decipherOnly(8)
    let bits = 0;
    if (usage.digitalSignature) bits |= 0x8000;
    if (usage.nonRepudiation || usage.contentCommitment) bits |= 0x4000;
    if (usage.keyEncipherment) bits |= 0x2000;
    if (usage.dataEncipherment) bits |= 0x1000;
    if (usage.keyAgreement) bits |= 0x0800;
    if (usage.keyCertSign) bits |= 0x0400;
    if (usage.cRLSign) bits |= 0x0200;
    if (usage.encipherOnly) bits |= 0x0100;
    if (usage.decipherOnly) bits |= 0x0080;

    // 至少写满到最高置位的字节；无标志时写 1 字节 0
    const bytes = bits > 0xFF ? [(bits >> 8) & 0xFF, bits & 0xFF] : [(bits >> 8) & 0xFF];
    // 若仅有第一字节有效且第二字节为 0 且无 decipherOnly，可压成 1 字节
    if (bytes.length === 2 && bytes[1] === 0 && !usage.decipherOnly) {
      return ASN1.encodeBitString([bytes[0]]);
    }
    return ASN1.encodeBitString(bytes);
  }

  /**
   * 编码SubjectAltName
   */
  encodeSubjectAltName(altNames) {
    const nameList = altNames.map(name => {
      // DNS名称 (tag = 2)
      const nameBytes = Array.from(new TextEncoder().encode(name));
      return [0x82, ...ASN1.encodeLength(nameBytes.length), ...nameBytes];
    });
    return ASN1.encodeSequence(nameList);
  }

  /**
   * 模块3: 自签名引擎（核心创新点）
   * 使用SM3计算TBS的哈希值，然后使用SM2私钥签名
   * 
   * @param {Array} tbsBytes - TBS证书的DER编码字节
   * @param {String} privateKeyHex - SM2私钥（十六进制）
   * @returns {Array} DER编码的签名值
   */
  signTBSCertificate(tbsBytes, privateKeyHex) {
    try {
      // 标准 SM2withSM3（GM/T 0003 / 0009）：签名摘要为 e = SM3(Z || TBS)，
      // 其中 Z 由公钥与默认用户标识 1234567812345678 计算，由 sm2.doSignature(hash: true) 完成。
      // 注意：不能先对 TBS 做 SM3 再以 hash: false 签名，否则得到的签名不符合标准，
      // 其它实现（GmSSL、浏览器/服务端验签）将无法验证。
      const signatureHex = sm2.doSignature(Array.from(tbsBytes), privateKeyHex, {
        der: true,  // 输出 DER 编码签名
        hash: true  // 按标准计算 SM3(Z || M)
      });

      // 返回签名字节数组
      return ASN1.hexToBytes(signatureHex);
    } catch (error) {
      console.error('TBS证书签名失败:', error);
      throw new Error('TBS证书签名失败: ' + error.message);
    }
  }

  /**
   * 模块4: ASN.1编码与组装
   * 构建完整的Certificate ASN.1结构
   * 
   * @param {Array} tbsBytes - TBS证书字节
   * @param {Array} signatureBytes - 签名字节
   * @returns {Array} 完整的证书DER编码
   */
  assembleCertificate(tbsBytes, signatureBytes) {
    // Certificate结构包含三部分:
    // 1. tbsCertificate
    // 2. signatureAlgorithm
    // 3. signatureValue
    
    const certificate = ASN1.encodeSequence([
      tbsBytes,                                    // tbsCertificate
      this.encodeSM2SignatureAlgorithm(),         // signatureAlgorithm
      ASN1.encodeBitString(signatureBytes)        // signatureValue
    ]);

    return certificate;
  }

  /**
   * 模块5: 输出与导出
   * 将DER编码转换为PEM格式
   * 
   * @param {Array} derBytes - DER编码的证书字节
   * @returns {String} PEM格式证书
   */
  exportToPEM(derBytes, type = 'CERTIFICATE') {
    // 1. Base64编码
    const base64 = this.base64Encode(derBytes);
    
    // 2. 按64字符换行
    const lines = [];
    for (let i = 0; i < base64.length; i += 64) {
      lines.push(base64.substr(i, 64));
    }
    
    // 3. 添加PEM头尾标签
    return `-----BEGIN ${type}-----\n${lines.join('\n')}\n-----END ${type}-----\n`;
  }

  /**
   * 导出公钥为PEM格式
   */
  exportPublicKeyToPEM(publicKeyHex) {
    const publicKeyInfo = this.encodeSM2PublicKey(publicKeyHex);
    return this.exportToPEM(publicKeyInfo, 'PUBLIC KEY');
  }

  /**
   * 导出私钥为PEM格式 (PKCS#8格式)
   */
  exportPrivateKeyToPEM(privateKeyHex) {
    // PKCS#8 PrivateKeyInfo 结构
    const privateKeyBytes = ASN1.hexToBytes(privateKeyHex);
    
    // ECPrivateKey
    const ecPrivateKey = ASN1.encodeSequence([
      ASN1.encodeInteger(1), // version
      ASN1.encodeOctetString(privateKeyBytes),
      ASN1.encodeContextSpecific(0, [ASN1.encodeOID(this.OID_SM2_CURVE)])
    ]);

    // PrivateKeyInfo
    const privateKeyInfo = ASN1.encodeSequence([
      ASN1.encodeInteger(0), // version
      ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_SM2_PUBLIC_KEY),
        ASN1.encodeOID(this.OID_SM2_CURVE)
      ]),
      ASN1.encodeOctetString(ecPrivateKey)
    ]);

    return this.exportToPEM(privateKeyInfo, 'PRIVATE KEY');
  }

  /**
   * Base64编码
   */
  base64Encode(bytes) {
    const binString = String.fromCharCode(...bytes);
    return btoa(binString);
  }

  /**
   * Base64解码为字节数组
   */
  base64Decode(base64) {
    const binString = atob(base64.replace(/\s+/g, ''));
    const bytes = new Uint8Array(binString.length);
    for (let i = 0; i < binString.length; i++) {
      bytes[i] = binString.charCodeAt(i);
    }
    return Array.from(bytes);
  }

  /**
   * 解析PEM格式为DER字节数组
   */
  parsePEM(pem, type) {
    const match = pem.match(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/);
    if (!match) {
      throw new Error('无效的PEM格式');
    }
    if (type && match[1] !== type) {
      throw new Error('PEM类型不匹配，期望: ' + type + '，实际: ' + match[1]);
    }
    return this.base64Decode(match[2]);
  }

  /**
   * 读取DER字节的TLV头，返回 {tag, value, end}
   */
  readTLV(bytes, offset) {
    const tag = bytes[offset];
    let length = bytes[offset + 1];
    let valueStart = offset + 2;
    if (length & 0x80) {
      const lengthBytes = length & 0x7f;
      length = 0;
      for (let i = 0; i < lengthBytes; i++) {
        length = (length << 8) | bytes[valueStart + i];
      }
      valueStart += lengthBytes;
    }
    return {
      tag,
      value: bytes.slice(valueStart, valueStart + length),
      end: valueStart + length
    };
  }

  /**
   * 递归解码DER结构
   */
  decodeDER(bytes) {
    const tlv = this.readTLV(bytes, 0);
    const node = {
      tag: tlv.tag,
      value: tlv.value,
      children: []
    };
    if (tlv.tag === 0x30 || tlv.tag === 0x31 || (tlv.tag & 0xc0) === 0x80) {
      let offset = 0;
      while (offset < tlv.value.length) {
        const childTLV = this.readTLV(tlv.value, offset);
        node.children.push(this.decodeDER(tlv.value.slice(offset, childTLV.end)));
        offset = childTLV.end;
      }
    }
    return node;
  }

  /**
   * 从DER节点中解码OID
   */
  decodeOID(value) {
    let first = value[0];
    const parts = [Math.floor(first / 40), first % 40];
    let num = 0;
    for (let i = 1; i < value.length; i++) {
      num = (num << 7) | (value[i] & 0x7f);
      if (!(value[i] & 0x80)) {
        parts.push(num);
        num = 0;
      }
    }
    return parts.join('.');
  }

  /**
   * 从DER整数解码为十六进制字符串
   */
  decodeIntegerHex(value) {
    let bytes = value;
    if (bytes[0] === 0) {
      bytes = bytes.slice(1);
    }
    return ASN1.bytesToHex(bytes);
  }

  /**
   * 解析SM2 CSR PEM，提取主体信息、公钥和私钥对应的公钥
   * @param {String} csrPem - CSR PEM字符串
   * @returns {Object} { subject, subjectAltNames, publicKeyHex }
   */
  parseCSR(csrPem) {
    const der = this.parsePEM(csrPem, 'CERTIFICATE REQUEST');
    const root = this.decodeDER(der);
    const csrInfo = root.children[0];

    if (!csrInfo || csrInfo.tag !== 0x30) {
      throw new Error('无效的CSR结构');
    }

    // 提取主体名称
    const subjectNode = csrInfo.children[1];
    const subject = {};
    const nameOIDs = {
      '2.5.4.3': 'CN',
      '2.5.4.10': 'O',
      '2.5.4.11': 'OU',
      '2.5.4.6': 'C',
      '2.5.4.8': 'ST',
      '2.5.4.7': 'L',
      '2.5.4.9': 'Street'
    };
    if (subjectNode && subjectNode.children) {
      for (const rdn of subjectNode.children) {
        const attr = rdn.children[0];
        if (!attr) continue;
        const oid = this.decodeOID(attr.children[0].value);
        const value = String.fromCharCode(...attr.children[1].value);
        if (nameOIDs[oid]) {
          subject[nameOIDs[oid]] = value;
        }
      }
    }

    // 提取公钥 (04||X||Y)
    const spki = csrInfo.children[2];
    const bitString = spki.children[1];
    const publicKeyHex = ASN1.bytesToHex(bitString.value.slice(1)); // 跳过未使用位字节

    // 提取SubjectAltName扩展
    const subjectAltNames = [];
    const attributes = csrInfo.children[3];
    if (attributes && attributes.children) {
      for (const attr of attributes.children) {
        const oid = this.decodeOID(attr.children[0].value);
        if (oid === '1.2.840.113549.1.9.14') {
          const extSet = attr.children[1];
          if (extSet && extSet.children[0]) {
            const extSeq = extSet.children[0];
            for (const ext of extSeq.children) {
              const extOID = this.decodeOID(ext.children[0].value);
              if (extOID === '2.5.29.17') {
                const sans = this.decodeDER(ext.children[1].value);
                for (const san of sans.children) {
                  if ((san.tag & 0x1f) === 2) { // DNS name
                    subjectAltNames.push(String.fromCharCode(...san.value));
                  }
                }
              }
            }
          }
        }
      }
    }

    return { subject, subjectAltNames, publicKeyHex };
  }

  /**
   * 解析SM2私钥PEM，提取十六进制私钥
   * @param {String} pem - PKCS#8格式私钥PEM
   * @returns {String} SM2私钥十六进制
   */
  parsePrivateKey(pem) {
    const der = this.parsePEM(pem, 'PRIVATE KEY');
    const root = this.decodeDER(der);
    const octetString = root.children[2];
    const ecPrivateKey = this.decodeDER(octetString.value);
    // ECPrivateKey: version, privateKey, [0] curve
    const privateKey = ecPrivateKey.children[1];
    return this.decodeIntegerHex(privateKey.value);
  }

  /**
   * 使用现有CSR和私钥生成SM2自签名证书
   * @param {String} csrPem - CSR PEM字符串
   * @param {String} privateKeyPem - 私钥PEM字符串
   * @param {Object} options - 证书选项
   * @returns {Object} 包含证书和密钥的对象
   */
  generateSelfSignedCertificateFromCSR(csrPem, privateKeyPem, options) {
    const parsed = this.parseCSR(csrPem);
    const privateKeyHex = this.parsePrivateKey(privateKeyPem);

    const keypair = {
      privateKey: privateKeyHex,
      publicKey: parsed.publicKeyHex
    };

    const result = this.generateSelfSignedCertificate({
      ...options,
      keypair,
      commonName: options.commonName || parsed.subject.CN,
      organization: options.organization || parsed.subject.O,
      organizationUnit: options.organizationUnit || parsed.subject.OU,
      country: options.country || parsed.subject.C,
      state: options.state || parsed.subject.ST,
      locality: options.locality || parsed.subject.L,
      street: options.street || parsed.subject.Street,
      subjectAltNames: (options.subjectAltNames && options.subjectAltNames.length > 0)
        ? options.subjectAltNames
        : parsed.subjectAltNames
    });

    return result;
  }

  /**
   * 检测CSR是否为SM2算法
   * @param {String} csrPem - CSR PEM字符串
   * @returns {Boolean}
   */
  isSM2CSR(csrPem) {
    try {
      const der = this.parsePEM(csrPem, 'CERTIFICATE REQUEST');
      const root = this.decodeDER(der);
      const algorithm = root.children[1];
      const oid = this.decodeOID(algorithm.children[0].value);
      return oid === this.OID_SM3WithSM2;
    } catch (e) {
      return false;
    }
  }

  /**
   * 检测公钥是否为SM2算法
   * @param {String} publicKeyPem - 公钥PEM字符串
   * @returns {Boolean}
   */
  isSM2PublicKey(publicKeyPem) {
    try {
      const der = this.parsePEM(publicKeyPem, 'PUBLIC KEY');
      const root = this.decodeDER(der);
      const algorithm = root.children[0];
      const oid = this.decodeOID(algorithm.children[0].value);
      return oid === this.OID_SM2_PUBLIC_KEY;
    } catch (e) {
      return false;
    }
  }

  /**
   * 从公钥PEM中提取SM2公钥十六进制
   * @param {String} publicKeyPem - 公钥PEM字符串
   * @returns {String} 04||X||Y格式公钥
   */
  extractPublicKeyHex(publicKeyPem) {
    const der = this.parsePEM(publicKeyPem, 'PUBLIC KEY');
    const root = this.decodeDER(der);
    const bitString = root.children[1];
    return ASN1.bytesToHex(bitString.value.slice(1)); // 跳过未使用位字节
  }

  /**
   * 使用公钥和CA私钥签发证书
   * @param {String} publicKeyPem - 待签发的公钥PEM
   * @param {String} caCertPem - CA证书PEM
   * @param {String} caPrivateKeyPem - CA私钥PEM
   * @param {Object} options - 证书选项（含subject和证书设置）
   * @returns {Object} 签发完成的证书
   */
  issueCertificateFromPublicKey(publicKeyPem, caCertPem, caPrivateKeyPem, options, subject = {}) {
    const caCert = this.parseCertificate(caCertPem);
    const caPrivateKeyHex = this.parsePrivateKey(caPrivateKeyPem);
    const publicKeyHex = this.extractPublicKeyHex(publicKeyPem);

    const now = new Date();
    const notBefore = now;
    const notAfter = new Date(now.getTime() + (options.days || 365) * 24 * 60 * 60 * 1000);

    const keyIdentifier = this.calculateKeyIdentifier(publicKeyHex);

    const certInfo = {
      serialNumber: this.generateSerialNumber(),
      subject: {
        CN: subject.CN || '',
        O: subject.O || '',
        OU: subject.OU || '',
        C: subject.C || '',
        ST: subject.ST || '',
        L: subject.L || '',
        Street: subject.Street || ''
      },
      issuer: caCert.subject,
      notBefore,
      notAfter,
      publicKey: publicKeyHex,
      extensions: {
        basicConstraints: { isCA: !!options.isCA },
        keyUsage: options.keyUsage || { digitalSignature: true, keyEncipherment: true, dataEncipherment: true },
        extendedKeyUsage: (options.extendedKeyUsage && options.extendedKeyUsage.length > 0)
          ? options.extendedKeyUsage
          : ['1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2'],
        subjectAltName: options.subjectAltName || [],
        subjectKeyIdentifier: keyIdentifier,
        authorityKeyIdentifier: caCert.subjectKeyIdentifier || keyIdentifier
      }
    };

    const tbsBytes = this.constructTBSCertificate(certInfo);
    const signatureBytes = this.signTBSCertificate(tbsBytes, caPrivateKeyHex);
    const certificateBytes = this.assembleCertificate(tbsBytes, signatureBytes);

    return {
      cer: this.exportToPEM(certificateBytes, 'CERTIFICATE')
    };
  }

  /**
   * 解析X.509证书PEM，提取主体名称和Subject Key Identifier
   * @param {String} certPem - 证书PEM字符串
   * @returns {Object} { subject, subjectKeyIdentifier }
   */
  parseCertificate(certPem) {
    const der = this.parsePEM(certPem, 'CERTIFICATE');
    const root = this.decodeDER(der);
    const tbs = root.children[0];

    // 提取主体名称
    const subjectNode = tbs.children[5];
    const subject = {};
    const nameOIDs = {
      '2.5.4.3': 'CN',
      '2.5.4.10': 'O',
      '2.5.4.11': 'OU',
      '2.5.4.6': 'C',
      '2.5.4.8': 'ST',
      '2.5.4.7': 'L',
      '2.5.4.9': 'Street'
    };
    if (subjectNode && subjectNode.children) {
      for (const rdn of subjectNode.children) {
        const attr = rdn.children[0];
        if (!attr) continue;
        const oid = this.decodeOID(attr.children[0].value);
        const value = String.fromCharCode(...attr.children[1].value);
        if (nameOIDs[oid]) {
          subject[nameOIDs[oid]] = value;
        }
      }
    }

    // 提取Subject Key Identifier (扩展)
    let subjectKeyIdentifier = null;
    const extensions = tbs.children[7];
    if (extensions && extensions.children) {
      for (const ext of extensions.children) {
        const extOID = this.decodeOID(ext.children[0].value);
        if (extOID === '2.5.29.14') {
          const ski = this.decodeDER(ext.children[1].value);
          subjectKeyIdentifier = ASN1.bytesToHex(ski.value);
        }
      }
    }

    return { subject, subjectKeyIdentifier };
  }

  /**
   * 使用CA证书和CA私钥签发CSR对应的证书
   * @param {String} csrPem - 待签发的CSR PEM
   * @param {String} caCertPem - CA证书PEM
   * @param {String} caPrivateKeyPem - CA私钥PEM
   * @param {Object} options - 证书选项
   * @returns {Object} 签发完成的证书
   */
  issueCertificate(csrPem, caCertPem, caPrivateKeyPem, options) {
    const parsed = this.parseCSR(csrPem);
    const caCert = this.parseCertificate(caCertPem);
    const caPrivateKeyHex = this.parsePrivateKey(caPrivateKeyPem);

    const now = new Date();
    const notBefore = now;
    const notAfter = new Date(now.getTime() + (options.days || 365) * 24 * 60 * 60 * 1000);

    const keyIdentifier = this.calculateKeyIdentifier(parsed.publicKeyHex);

    const certInfo = {
      serialNumber: this.generateSerialNumber(),
      subject: {
        CN: parsed.subject.CN || '',
        O: parsed.subject.O || '',
        OU: parsed.subject.OU || '',
        C: parsed.subject.C || '',
        ST: parsed.subject.ST || '',
        L: parsed.subject.L || '',
        Street: parsed.subject.Street || ''
      },
      issuer: caCert.subject,
      notBefore,
      notAfter,
      publicKey: parsed.publicKeyHex,
      customDN: options.customDN || [],
      extensions: {
        basicConstraints: { isCA: !!options.isCA },
        keyUsage: options.keyUsage || { digitalSignature: true, keyEncipherment: true, dataEncipherment: true },
        extendedKeyUsage: (options.extendedKeyUsage && options.extendedKeyUsage.length > 0)
          ? options.extendedKeyUsage
          : ['1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2'],
        subjectAltName: (options.subjectAltName && options.subjectAltName.length > 0)
          ? options.subjectAltName
          : (parsed.subjectAltNames || []),
        subjectKeyIdentifier: keyIdentifier,
        authorityKeyIdentifier: caCert.subjectKeyIdentifier || keyIdentifier
      }
    };

    if (options.notBefore instanceof Date) certInfo.notBefore = options.notBefore;
    if (options.notAfter instanceof Date) certInfo.notAfter = options.notAfter;
    if (options.serialNumberHex) {
      try {
        const hex = String(options.serialNumberHex).replace(/[\s:]/g, '');
        if (hex && hex.length % 2 === 0) certInfo.serialNumber = ASN1.hexToBytes(hex);
      } catch (e) { /* keep random */ }
    }

    const tbsBytes = this.constructTBSCertificate(certInfo);
    const signatureBytes = this.signTBSCertificate(tbsBytes, caPrivateKeyHex);
    const certificateBytes = this.assembleCertificate(tbsBytes, signatureBytes);

    return {
      cer: this.exportToPEM(certificateBytes, 'CERTIFICATE')
    };
  }

  /**
   * 生成随机序列号
   */
  generateSerialNumber() {
    const array = new Uint8Array(16);
    crypto.getRandomValues(array);
    // 确保是正数
    array[0] = array[0] & 0x7F;
    return Array.from(array);
  }

  /**
   * 将KeyUsage名称映射为OID
   */
  extendedKeyUsageOID(name) {
    const map = {
      ServerAuth: '1.3.6.1.5.5.7.3.1',
      ClientAuth: '1.3.6.1.5.5.7.3.2',
      CodeSigning: '1.3.6.1.5.5.7.3.3',
      EmailProtection: '1.3.6.1.5.5.7.3.4',
      IpsecEndSystem: '1.3.6.1.5.5.7.3.5',
      IpsecTunnel: '1.3.6.1.5.5.7.3.6',
      IpsecUser: '1.3.6.1.5.5.7.3.7',
      TimeStamping: '1.3.6.1.5.5.7.3.8',
      OCSPSigning: '1.3.6.1.5.5.7.3.9',
      Wireless: '1.3.6.1.5.5.7.3.19'
    };
    return map[name] || name;
  }

  /**
   * 将KeyUsage名称数组转换为位图对象
   * 将界面中的大写名称（如 DigitalSignature、KeyCertSign、CrlSign）映射为
   * encodeKeyUsage 期望的驼峰键名（如 digitalSignature、keyCertSign、cRLSign）
   */
  toKeyUsage(usageList) {
    const normalize = {
      DigitalSignature: 'digitalSignature',
      NonRepudiation: 'nonRepudiation',
      KeyEncipherment: 'keyEncipherment',
      DataEncipherment: 'dataEncipherment',
      KeyAgreement: 'keyAgreement',
      KeyCertSign: 'keyCertSign',
      CrlSign: 'cRLSign',
      EncipherOnly: 'encipherOnly',
      DecipherOnly: 'decipherOnly',
      digitalSignature: 'digitalSignature',
      nonRepudiation: 'nonRepudiation',
      contentCommitment: 'nonRepudiation',
      keyEncipherment: 'keyEncipherment',
      dataEncipherment: 'dataEncipherment',
      keyAgreement: 'keyAgreement',
      keyCertSign: 'keyCertSign',
      cRLSign: 'cRLSign',
      encipherOnly: 'encipherOnly',
      decipherOnly: 'decipherOnly'
    };
    const usage = {};
    usageList.forEach(name => {
      usage[normalize[name] || name] = true;
    });
    return usage;
  }

  /**
   * 计算公钥的SHA-1哈希作为Subject Key Identifier
   */
  calculateKeyIdentifier(publicKeyHex) {
    // 简化版本：使用SM3计算（实际应该使用SHA-1，但这里用SM3代替）
    const hash = sm3(publicKeyHex);
    return hash.substring(0, 40); // 取前20字节
  }

  /**
   * 完整的自签名证书生成流程
   * 
   * @param {Object} options - 证书选项
   * @returns {Object} 包含证书和密钥的对象
   */
  generateSelfSignedCertificate(options) {
    try {
      // 1. 生成或复用SM2密钥对
      console.log('步骤1: 生成SM2密钥对...');
      const keypair = options.keypair || this.generateSM2KeyPair();

      // 2. 准备证书信息
      console.log('步骤2: 构造证书信息...');
      const now = new Date();
      const notBefore = options.notBefore instanceof Date && !Number.isNaN(options.notBefore.getTime())
        ? options.notBefore
        : now;
      const notAfter = options.notAfter instanceof Date && !Number.isNaN(options.notAfter.getTime())
        ? options.notAfter
        : new Date(notBefore.getTime() + (options.days || 365) * 24 * 60 * 60 * 1000);

      // 计算密钥标识符
      const keyIdentifier = this.calculateKeyIdentifier(keypair.publicKey);

      let serialNumber = this.generateSerialNumber();
      if (options.serialNumberHex) {
        try {
          const hex = String(options.serialNumberHex).replace(/[\s:]/g, '');
          if (hex && hex.length % 2 === 0) serialNumber = ASN1.hexToBytes(hex);
        } catch (e) { /* keep random */ }
      }

      const certInfo = {
        serialNumber,
        customDN: options.customDN || [],
        subject: {
          CN: options.commonName || 'SM2 Test Certificate',
          O: options.organization || '',
          OU: options.organizationUnit || '',
          C: options.country || '',
          ST: options.state || '',
          L: options.locality || '',
          Street: options.street || '',
          E: options.email || ''
        },
        notBefore,
        notAfter,
        publicKey: keypair.publicKey,
        extensions: {
          basicConstraints: {
            isCA: options.isCA || false
          },
          keyUsage: options.keyUsage || {
            digitalSignature: true,
            keyEncipherment: true,
            dataEncipherment: true
          },
          extendedKeyUsage: options.extendedKeyUsage || [
            '1.3.6.1.5.5.7.3.1', // serverAuth
            '1.3.6.1.5.5.7.3.2'  // clientAuth
          ],
          subjectAltName: options.subjectAltName || [],
          subjectKeyIdentifier: keyIdentifier,
          authorityKeyIdentifier: keyIdentifier // 自签名，相同
        }
      };

      // 3. 构造TBSCertificate
      console.log('步骤3: 编码TBSCertificate...');
      const tbsBytes = this.constructTBSCertificate(certInfo);

      // 4. 签名TBSCertificate (核心步骤)
      console.log('步骤4: 使用SM2私钥签名...');
      const signatureBytes = this.signTBSCertificate(tbsBytes, keypair.privateKey);

      // 5. 组装完整证书
      console.log('步骤5: 组装完整证书...');
      const certificateBytes = this.assembleCertificate(tbsBytes, signatureBytes);

      // 6. 导出为PEM格式
      console.log('步骤6: 导出PEM格式...');
      const certificatePEM = this.exportToPEM(certificateBytes, 'CERTIFICATE');
      const publicKeyPEM = this.exportPublicKeyToPEM(keypair.publicKey);
      const privateKeyPEM = this.exportPrivateKeyToPEM(keypair.privateKey);

      console.log('✓ SM2自签名证书生成成功！');

      return {
        certificate: certificatePEM,
        publicKey: publicKeyPEM,
        privateKey: privateKeyPEM,
        publicKeyHex: keypair.publicKey,
        privateKeyHex: keypair.privateKey,
        serialNumber: ASN1.bytesToHex(certInfo.serialNumber),
        notBefore: notBefore.toISOString(),
        notAfter: notAfter.toISOString()
      };
    } catch (error) {
      console.error('SM2自签名证书生成失败:', error);
      throw error;
    }
  }
  /**
   * 生成 X.509 CRL（SM2withSM3）
   * @param {String} caCertPem
   * @param {String} caPrivateKeyPem
   * @param {Object} options
   * @param {Array<{serial:string, date?:Date|string, reason?:number}>} options.revoked
   * @param {Date} [options.thisUpdate]
   * @param {Date} [options.nextUpdate]
   * @param {number|string} [options.crlNumber]
   * @returns {{ crl: string, revokedCount: number }}
   */
  generateCRL(caCertPem, caPrivateKeyPem, options = {}) {
    const caCert = this.parseCertificate(caCertPem);
    const caPrivateKeyHex = this.parsePrivateKey(caPrivateKeyPem);
    const now = new Date();
    const thisUpdate = options.thisUpdate instanceof Date ? options.thisUpdate : now;
    const nextUpdate = options.nextUpdate instanceof Date
      ? options.nextUpdate
      : new Date(thisUpdate.getTime() + (options.nextUpdateDays || 30) * 24 * 60 * 60 * 1000);

    const tbsBytes = this.constructTBSCertList({
      issuer: caCert.subject,
      thisUpdate,
      nextUpdate,
      revoked: options.revoked || [],
      crlNumber: options.crlNumber,
      authorityKeyIdentifier: caCert.subjectKeyIdentifier
    });

    const signatureBytes = this.signTBSCertificate(tbsBytes, caPrivateKeyHex);
    const crlBytes = ASN1.encodeSequence([
      tbsBytes,
      this.encodeSM2SignatureAlgorithm(),
      ASN1.encodeBitString(signatureBytes)
    ]);

    return {
      crl: this.exportToPEM(crlBytes, 'X509 CRL'),
      revokedCount: (options.revoked || []).length,
      thisUpdate: thisUpdate.toISOString(),
      nextUpdate: nextUpdate.toISOString()
    };
  }

  /**
   * TBSCertList ::= SEQUENCE {
   *   version Version OPTIONAL, -- v2(1)
   *   signature AlgorithmIdentifier,
   *   issuer Name,
   *   thisUpdate Time,
   *   nextUpdate Time OPTIONAL,
   *   revokedCertificates SEQUENCE OF SEQUENCE {...} OPTIONAL,
   *   crlExtensions [0] EXPLICIT Extensions OPTIONAL
   * }
   */
  constructTBSCertList({ issuer, thisUpdate, nextUpdate, revoked = [], crlNumber, authorityKeyIdentifier }) {
    const elements = [];
    // version v2 = 1（有扩展时需要）
    elements.push(ASN1.encodeInteger(1));
    elements.push(this.encodeSM2SignatureAlgorithm());
    elements.push(this.encodeX509Name(issuer));
    elements.push(ASN1.encodeUTCTime(thisUpdate));
    if (nextUpdate) elements.push(ASN1.encodeUTCTime(nextUpdate));

    if (revoked.length > 0) {
      const entries = revoked.map(item => this.encodeRevokedEntry(item));
      elements.push(ASN1.encodeSequence(entries));
    }

    const extList = [];
    if (crlNumber !== undefined && crlNumber !== null && crlNumber !== '') {
      let num = crlNumber;
      if (typeof num === 'string') {
        const hex = num.replace(/[\s:]/g, '');
        num = hex.match(/^[0-9a-fA-F]+$/) && /[a-fA-F]/.test(hex)
          ? ASN1.hexToBytes(hex)
          : parseInt(hex, 10);
      }
      const crlNumValue = ASN1.encodeInteger(num);
      extList.push(ASN1.encodeSequence([
        ASN1.encodeOID('2.5.29.20'), // cRLNumber
        ASN1.encodeOctetString(crlNumValue)
      ]));
    }
    if (authorityKeyIdentifier) {
      const akiValue = ASN1.encodeSequence([
        ASN1.encodeContextSpecific(0, ASN1.hexToBytes(authorityKeyIdentifier), false)
      ]);
      extList.push(ASN1.encodeSequence([
        ASN1.encodeOID(this.OID_AUTHORITY_KEY_IDENTIFIER),
        ASN1.encodeOctetString(akiValue)
      ]));
    }
    if (extList.length > 0) {
      elements.push(ASN1.encodeContextSpecific(0, [ASN1.encodeSequence(extList)]));
    }

    return ASN1.encodeSequence(elements);
  }

  encodeRevokedEntry(item) {
    const serialHex = String(item.serial || '').replace(/[\s:]/g, '');
    if (!serialHex) throw new Error('吊销条目缺少序列号');
    const serialBytes = ASN1.hexToBytes(serialHex.length % 2 ? '0' + serialHex : serialHex);
    const revDate = item.date instanceof Date
      ? item.date
      : (item.date ? new Date(item.date) : new Date());
    if (Number.isNaN(revDate.getTime())) throw new Error(`无效的吊销时间: ${item.serial}`);

    const parts = [
      ASN1.encodeInteger(serialBytes),
      ASN1.encodeUTCTime(revDate)
    ];

    if (item.reason != null && item.reason !== '' && !Number.isNaN(Number(item.reason))) {
      const reasonEnum = [0x0a, 0x01, Number(item.reason) & 0xff]; // ENUMERATED
      const reasonExt = ASN1.encodeSequence([
        ASN1.encodeOID('2.5.29.21'),
        ASN1.encodeOctetString(reasonEnum)
      ]);
      parts.push(ASN1.encodeSequence([reasonExt]));
    }

    return ASN1.encodeSequence(parts);
  }

  /** 粗判是否为 SM2 证书（看 OID） */
  isSM2Certificate(certPem) {
    try {
      const upper = String(certPem || '');
      return upper.includes('1.2.156.10197.1.501')
        || upper.includes('1.2.156.10197.1.301')
        || /BEGIN CERTIFICATE/.test(upper) && this._certHasSm2Oid(certPem);
    } catch (e) {
      return false;
    }
  }

  _certHasSm2Oid(certPem) {
    try {
      const der = this.parsePEM(certPem, 'CERTIFICATE');
      const hex = ASN1.bytesToHex(der);
      // SM2withSM3 OID DER 片段粗匹配
      return hex.includes('2a811ccf55018375') || hex.includes('2a811ccf550101301');
    } catch (e) {
      return false;
    }
  }
}

// 导出工具类和实例
const sm2SelfSignCert = new SM2SelfSignCert();

export default sm2SelfSignCert;
export { SM2SelfSignCert, ASN1 };

