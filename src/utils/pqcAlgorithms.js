/**
 * 抗量子算法注册表：OID、参数集与 @noble/post-quantum 实现的映射。
 * 供证书/CSR 生成（pqcCert.js）与 X.509 验签（x509Native.js）共同使用。
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js'
import { falcon512, falcon1024 } from '@noble/post-quantum/falcon.js'
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256s,
  slh_dsa_sha2_256f,
  slh_dsa_shake_128s,
  slh_dsa_shake_128f,
  slh_dsa_shake_192s,
  slh_dsa_shake_192f,
  slh_dsa_shake_256s,
  slh_dsa_shake_256f,
} from '@noble/post-quantum/slh-dsa.js'

export const PQC_OIDS = {
  // NIST FIPS 204 - ML-DSA
  ML_DSA_44: '2.16.840.1.101.3.4.3.17',
  ML_DSA_65: '2.16.840.1.101.3.4.3.18',
  ML_DSA_87: '2.16.840.1.101.3.4.3.19',

  // NIST FIPS 203 - ML-KEM
  ML_KEM_512: '2.16.840.1.101.3.4.4.1',
  ML_KEM_768: '2.16.840.1.101.3.4.4.2',
  ML_KEM_1024: '2.16.840.1.101.3.4.4.3',

  // NIST FIPS 205 - SLH-DSA
  SLH_DSA_SHA2_128S: '2.16.840.1.101.3.4.3.20',
  SLH_DSA_SHA2_128F: '2.16.840.1.101.3.4.3.21',
  SLH_DSA_SHA2_192S: '2.16.840.1.101.3.4.3.22',
  SLH_DSA_SHA2_192F: '2.16.840.1.101.3.4.3.23',
  SLH_DSA_SHA2_256S: '2.16.840.1.101.3.4.3.24',
  SLH_DSA_SHA2_256F: '2.16.840.1.101.3.4.3.25',
  SLH_DSA_SHAKE_128S: '2.16.840.1.101.3.4.3.26',
  SLH_DSA_SHAKE_128F: '2.16.840.1.101.3.4.3.27',
  SLH_DSA_SHAKE_192S: '2.16.840.1.101.3.4.3.28',
  SLH_DSA_SHAKE_192F: '2.16.840.1.101.3.4.3.29',
  SLH_DSA_SHAKE_256S: '2.16.840.1.101.3.4.3.30',
  SLH_DSA_SHAKE_256F: '2.16.840.1.101.3.4.3.31',

  // Falcon (FN-DSA Draft OIDs)
  FALCON_512: '1.3.9999.3.6',
  FALCON_1024: '1.3.9999.3.9',

  // Traditional algorithms
  EC_PUBLIC_KEY: '1.2.840.10045.2.1',
  SM2_CURVE: '1.2.156.10197.1.301',
  SM2_WITH_SM3: '1.2.156.10197.1.501',
  RSA_ENCRYPTION: '1.2.840.113549.1.1.1',
  SHA1_WITH_RSA: '1.2.840.113549.1.1.5',
  SHA256_WITH_RSA: '1.2.840.113549.1.1.11',

  // XuanKey / BJCA Gaia PQC Hybrid CSR Attributes
  DELTA_CERT_REQUEST: '1.2.156.112562.2.3.2.1',
  DELTA_CERT_REQUEST_SIG: '1.2.156.112562.2.3.2.2',
  PQC_EXT_PROTECTION_KEY: '1.2.156.112562.2.3.2.3',

  // ITU-T X.509 Catalyst Hybrid Certificate Extensions
  SUBJECT_ALT_PUBLIC_KEY_INFO: '2.5.29.72',
  ALT_SIGNATURE_ALGORITHM: '2.5.29.73',
  ALT_SIGNATURE_VALUE: '2.5.29.74',

  // Standard X.509 Extensions
  BASIC_CONSTRAINTS: '2.5.29.19',
  KEY_USAGE: '2.5.29.15',
  SUBJECT_ALT_NAME: '2.5.29.17',
  EXT_KEY_USAGE: '2.5.29.37',
  PKCS9_EXTENSION_REQUEST: '1.2.840.113549.1.9.14',
}

export const PQC_OID_LABELS = {
  [PQC_OIDS.ML_DSA_44]: 'ML-DSA-44 (FIPS 204)',
  [PQC_OIDS.ML_DSA_65]: 'ML-DSA-65 (FIPS 204)',
  [PQC_OIDS.ML_DSA_87]: 'ML-DSA-87 (FIPS 204)',
  [PQC_OIDS.ML_KEM_512]: 'ML-KEM-512 (FIPS 203)',
  [PQC_OIDS.ML_KEM_768]: 'ML-KEM-768 (FIPS 203)',
  [PQC_OIDS.ML_KEM_1024]: 'ML-KEM-1024 (FIPS 203)',
  [PQC_OIDS.SLH_DSA_SHA2_128S]: 'SLH-DSA-SHA2-128s (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHA2_128F]: 'SLH-DSA-SHA2-128f (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHA2_192S]: 'SLH-DSA-SHA2-192s (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHA2_192F]: 'SLH-DSA-SHA2-192f (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHA2_256S]: 'SLH-DSA-SHA2-256s (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHA2_256F]: 'SLH-DSA-SHA2-256f (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHAKE_128S]: 'SLH-DSA-SHAKE-128s (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHAKE_128F]: 'SLH-DSA-SHAKE-128f (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHAKE_192S]: 'SLH-DSA-SHAKE-192s (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHAKE_192F]: 'SLH-DSA-SHAKE-192f (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHAKE_256S]: 'SLH-DSA-SHAKE-256s (FIPS 205)',
  [PQC_OIDS.SLH_DSA_SHAKE_256F]: 'SLH-DSA-SHAKE-256f (FIPS 205)',
  [PQC_OIDS.FALCON_512]: 'Falcon-512 (FN-DSA Draft)',
  [PQC_OIDS.FALCON_1024]: 'Falcon-1024 (FN-DSA Draft)',
  [PQC_OIDS.DELTA_CERT_REQUEST]: '抗量子混合 Delta 证书请求 (DeltaCertificateRequest)',
  [PQC_OIDS.DELTA_CERT_REQUEST_SIG]: '抗量子混合 Delta 请求签名 (DeltaCertificateRequestSignature)',
  [PQC_OIDS.PQC_EXT_PROTECTION_KEY]: '抗量子双证书加密公钥 (PQC Protection Key / ML-KEM)',
  [PQC_OIDS.SUBJECT_ALT_PUBLIC_KEY_INFO]: '备用主体公钥信息 (SubjectAltPublicKeyInfo)',
  [PQC_OIDS.ALT_SIGNATURE_ALGORITHM]: '备用签名算法 (AltSignatureAlgorithm)',
  [PQC_OIDS.ALT_SIGNATURE_VALUE]: '备用签名值 (AltSignatureValue)',
}

export const PQC_SIGN_PROFILES = {
  mldsa: {
    label: 'ML-DSA (FIPS 204)',
    defaultParam: '65',
    params: [
      { value: '44', label: 'ML-DSA-44 (128-bit)', oid: PQC_OIDS.ML_DSA_44, impl: ml_dsa44 },
      { value: '65', label: 'ML-DSA-65 (192-bit, 推荐)', oid: PQC_OIDS.ML_DSA_65, impl: ml_dsa65 },
      { value: '87', label: 'ML-DSA-87 (256-bit)', oid: PQC_OIDS.ML_DSA_87, impl: ml_dsa87 },
    ],
  },
  falcon: {
    label: 'Falcon (FN-DSA Draft)',
    defaultParam: '512',
    params: [
      { value: '512', label: 'Falcon-512 (128-bit)', oid: PQC_OIDS.FALCON_512, impl: falcon512 },
      { value: '1024', label: 'Falcon-1024 (256-bit)', oid: PQC_OIDS.FALCON_1024, impl: falcon1024 },
    ],
  },
  'slh-dsa': {
    label: 'SLH-DSA (FIPS 205)',
    defaultParam: 'SHA2-F/128',
    params: [
      { value: 'SHA2-F/128', label: 'SLH-DSA-SHA2-128f (快)', oid: PQC_OIDS.SLH_DSA_SHA2_128F, impl: slh_dsa_sha2_128f },
      { value: 'SHA2-S/128', label: 'SLH-DSA-SHA2-128s (小签名)', oid: PQC_OIDS.SLH_DSA_SHA2_128S, impl: slh_dsa_sha2_128s },
      { value: 'SHA2-F/192', label: 'SLH-DSA-SHA2-192f (快)', oid: PQC_OIDS.SLH_DSA_SHA2_192F, impl: slh_dsa_sha2_192f },
      { value: 'SHA2-S/192', label: 'SLH-DSA-SHA2-192s (小签名)', oid: PQC_OIDS.SLH_DSA_SHA2_192S, impl: slh_dsa_sha2_192s },
      { value: 'SHA2-F/256', label: 'SLH-DSA-SHA2-256f (快)', oid: PQC_OIDS.SLH_DSA_SHA2_256F, impl: slh_dsa_sha2_256f },
      { value: 'SHA2-S/256', label: 'SLH-DSA-SHA2-256s (小签名)', oid: PQC_OIDS.SLH_DSA_SHA2_256S, impl: slh_dsa_sha2_256s },
      { value: 'SHAKE-F/128', label: 'SLH-DSA-SHAKE-128f (快)', oid: PQC_OIDS.SLH_DSA_SHAKE_128F, impl: slh_dsa_shake_128f },
      { value: 'SHAKE-S/128', label: 'SLH-DSA-SHAKE-128s (小签名)', oid: PQC_OIDS.SLH_DSA_SHAKE_128S, impl: slh_dsa_shake_128s },
      { value: 'SHAKE-F/192', label: 'SLH-DSA-SHAKE-192f (快)', oid: PQC_OIDS.SLH_DSA_SHAKE_192F, impl: slh_dsa_shake_192f },
      { value: 'SHAKE-S/192', label: 'SLH-DSA-SHAKE-192s (小签名)', oid: PQC_OIDS.SLH_DSA_SHAKE_192S, impl: slh_dsa_shake_192s },
      { value: 'SHAKE-F/256', label: 'SLH-DSA-SHAKE-256f (快)', oid: PQC_OIDS.SLH_DSA_SHAKE_256F, impl: slh_dsa_shake_256f },
      { value: 'SHAKE-S/256', label: 'SLH-DSA-SHAKE-256s (小签名)', oid: PQC_OIDS.SLH_DSA_SHAKE_256S, impl: slh_dsa_shake_256s },
    ],
  },
}

export const PQC_KEM_PROFILES = [
  { value: '512', label: 'ML-KEM-512 (128-bit)', oid: PQC_OIDS.ML_KEM_512, impl: ml_kem512 },
  { value: '768', label: 'ML-KEM-768 (192-bit, 推荐)', oid: PQC_OIDS.ML_KEM_768, impl: ml_kem768 },
  { value: '1024', label: 'ML-KEM-1024 (256-bit)', oid: PQC_OIDS.ML_KEM_1024, impl: ml_kem1024 },
]

/** OID → 签名参数集（用于验签） */
export const OID_TO_PQC_SIGNER = new Map()
for (const family of Object.values(PQC_SIGN_PROFILES)) {
  for (const p of family.params) OID_TO_PQC_SIGNER.set(p.oid, p)
}

export function getSignProfile(family, param) {
  const fam = PQC_SIGN_PROFILES[family]
  if (!fam) throw new Error(`不支持的抗量子签名算法族: ${family}`)
  const found = fam.params.find((p) => p.value === String(param))
  if (!found) throw new Error(`不支持的 ${family} 参数: ${param}`)
  return found
}

export function getKemProfile(bits) {
  const found = PQC_KEM_PROFILES.find((p) => p.value === String(bits))
  if (!found) throw new Error(`不支持的 ML-KEM 参数: ${bits}`)
  return found
}
