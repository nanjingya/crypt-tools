/**
 * P1/P2 核心逻辑自测（纯 Node ESM）
 */
import forge from 'node-forge'
import CryptoJS from 'crypto-js'
import smCrypto from 'sm-crypto'
import sm2SelfSignCert from '../src/utils/sm2SelfSignCert.js'
import { createPkcs12 } from '../src/utils/certCrl.js'
import { generateSshKeyPair, parseOpenSshPublicKey } from '../src/utils/sshKey.js'
import { cmsSignDetached, cmsVerify } from '../src/utils/cmsSign.js'

const { sm4 } = smCrypto

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assert failed')
}

try {
  console.log('=== 1. SM2 PKCS#12 ===')
  const result = sm2SelfSignCert.generateSelfSignedCertificate({
    commonName: 'Test SM2',
    organization: 'TestOrg',
    country: 'CN',
    days: 30,
    keyUsage: { digitalSignature: true },
    extendedKeyUsage: []
  })
  assert(result.certificate.includes('BEGIN CERTIFICATE'), 'sm2 cert')
  assert(result.privateKey.includes('BEGIN PRIVATE KEY'), 'sm2 key pkcs8')
  const p12 = await createPkcs12({
    certPem: result.certificate,
    keyPem: result.privateKey,
    password: 'test123',
    friendlyName: 'sm2'
  })
  assert(p12.length > 100, 'p12 size')
  const bin = String.fromCharCode(...p12)
  const p12Obj = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(bin), false, 'test123')
  const certBags = p12Obj.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag]
  const keyBags = p12Obj.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag]
  assert(certBags?.length >= 1, 'cert bag')
  assert(keyBags?.length >= 1, 'key bag')
  console.log('SM2 P12 OK', p12.length, 'bytes')

  console.log('=== 2. RSA PKCS#12 ===')
  const keys = forge.pki.rsa.generateKeyPair(1024)
  const cert = forge.pki.createCertificate()
  cert.publicKey = keys.publicKey
  cert.serialNumber = '01'
  cert.validity.notBefore = new Date()
  cert.validity.notAfter = new Date(Date.now() + 86400000)
  const attrs = [{ name: 'commonName', value: 'RSA Test' }]
  cert.setSubject(attrs)
  cert.setIssuer(attrs)
  cert.sign(keys.privateKey)
  const rsaCertPem = forge.pki.certificateToPem(cert)
  const rsaKeyPem = forge.pki.privateKeyToPem(keys.privateKey)
  const rsaP12 = await createPkcs12({
    certPem: rsaCertPem,
    keyPem: rsaKeyPem,
    password: 'rsa',
    friendlyName: 'rsa'
  })
  assert(rsaP12.length > 100, 'rsa p12')
  console.log('RSA P12 OK', rsaP12.length, 'bytes')

  console.log('=== 3. SSH keys ===')
  const ed = await generateSshKeyPair('ed25519', 'test@local')
  assert(ed.publicKey.startsWith('ssh-ed25519 '), 'ed pubkey')
  const parsedEd = await parseOpenSshPublicKey(ed.publicKey)
  assert(parsedEd.type === 'ssh-ed25519', 'ed type')
  const rsa = await generateSshKeyPair('rsa2048', 'rsa@local')
  const parsedRsa = await parseOpenSshPublicKey(rsa.publicKey)
  assert(parsedRsa.type === 'ssh-rsa', 'rsa type')
  console.log('SSH OK', ed.fingerprint.slice(0, 24), 'rsa bits', parsedRsa.bits)

  console.log('=== 4. SM4 chunk roundtrip ===')
  const keyHex = CryptoJS.SHA256('password').toString().slice(0, 32)
  const ivHex = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex)
  const plain = 'hello-sm4-file-test-数据'
  const enc = sm4.encrypt(plain, keyHex, { mode: 'cbc', iv: ivHex, padding: 'pkcs#7' })
  const dec = sm4.decrypt(enc, keyHex, { mode: 'cbc', iv: ivHex, padding: 'pkcs#7' })
  assert(dec === plain, 'sm4 roundtrip')
  console.log('SM4 OK')

  console.log('=== 5. HOTP RFC4226 vector ===')
  const secretAscii = '12345678901234567890'
  const encBytes = new TextEncoder().encode(secretAscii)
  const key = await crypto.subtle.importKey('raw', encBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign'])
  const counter = 0
  const counterBytes = new Uint8Array(8)
  let tmp = counter
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = tmp & 0xff
    tmp = Math.floor(tmp / 256)
  }
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes))
  const offset = hmac[hmac.length - 1] & 0x0f
  const code = (
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff)
  ) % 1000000
  const hotp = String(code).padStart(6, '0')
  assert(hotp === '755224', `hotp got ${hotp}`)
  console.log('HOTP OK', hotp)

  console.log('=== 6. CMS/PKCS#7 RSA ===')
  const content = 'CMS sign test 中文'
  const p7 = cmsSignDetached(content, rsaCertPem, rsaKeyPem)
  assert(p7.includes('BEGIN PKCS7') || p7.includes('BEGIN CMS'), 'p7 pem')
  const verified = cmsVerify(p7)
  assert(verified.valid, 'cms verify')
  assert(verified.content === content, 'cms content')
  console.log('CMS OK', verified.signerCertSubject || '(no CN)')

  console.log('\nALL TESTS PASSED')
} catch (e) {
  console.error('\nFAILED:', e)
  process.exitCode = 1
}
