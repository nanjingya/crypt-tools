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

import { sm2, sm3 } from 'sm-crypto';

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
      notBefore,
      notAfter,
      publicKey,
      extensions = {}
    } = certInfo;

    // 版本 (v3 = 2)
    const version = ASN1.encodeContextSpecific(0, [ASN1.encodeInteger(2)]);

    // 序列号 (使用crypto.getRandomValues()生成)
    const serial = ASN1.encodeInteger(serialNumber);

    // 签名算法标识符 (SM2withSM3)
    const signatureAlgorithm = this.encodeSM2SignatureAlgorithm();

    // 颁发者名称 (自签名，与主题相同)
    const issuer = this.encodeX509Name(subject);

    // 有效期
    const validity = this.encodeValidity(notBefore, notAfter);

    // 主题名称
    const subjectName = this.encodeX509Name(subject);

    // 主题公钥信息
    const subjectPublicKeyInfo = this.encodeSM2PublicKey(publicKey);

    // 扩展
    const extensionsEncoded = this.encodeExtensions(extensions);

    // 组装TBSCertificate
    const tbsElements = [
      version,
      serial,
      signatureAlgorithm,
      issuer,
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
  encodeX509Name(subject) {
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

    // 按顺序添加属性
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
    // KeyUsage位图
    let bits = 0;
    if (usage.digitalSignature) bits |= 0x80;
    if (usage.nonRepudiation) bits |= 0x40;
    if (usage.keyEncipherment) bits |= 0x20;
    if (usage.dataEncipherment) bits |= 0x10;
    if (usage.keyAgreement) bits |= 0x08;
    if (usage.keyCertSign) bits |= 0x04;
    if (usage.cRLSign) bits |= 0x02;
    
    return ASN1.encodeBitString([bits]);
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
      // 1. 将TBS数据转换为十六进制字符串
      const tbsHex = ASN1.bytesToHex(tbsBytes);
      
      // 2. 计算SM3哈希值
      const hashHex = sm3(tbsHex);
      
      // 3. 使用SM2私钥对哈希值进行签名
      // sm2.doSignature 返回 DER 编码的签名
      const signatureHex = sm2.doSignature(hashHex, privateKeyHex, {
        der: true,  // 要求输出DER编码格式
        hash: false // 已经是哈希值，不需要再次哈希
      });
      
      // 4. 返回签名字节数组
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
      // 1. 生成SM2密钥对
      console.log('步骤1: 生成SM2密钥对...');
      const keypair = this.generateSM2KeyPair();

      // 2. 准备证书信息
      console.log('步骤2: 构造证书信息...');
      const now = new Date();
      const notBefore = now;
      const notAfter = new Date(now.getTime() + (options.days || 365) * 24 * 60 * 60 * 1000);

      // 计算密钥标识符
      const keyIdentifier = this.calculateKeyIdentifier(keypair.publicKey);

      const certInfo = {
        serialNumber: this.generateSerialNumber(),
        subject: {
          CN: options.commonName || 'SM2 Test Certificate',
          O: options.organization || '',
          OU: options.organizationUnit || '',
          C: options.country || '',
          ST: options.state || '',
          L: options.locality || '',
          Street: options.street || ''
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
}

// 导出工具类和实例
const sm2SelfSignCert = new SM2SelfSignCert();

export default sm2SelfSignCert;
export { SM2SelfSignCert };

