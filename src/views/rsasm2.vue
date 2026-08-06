<template>
    <div class="tool-container" v-loading="loading" element-loading-text="生成中，请稍等...">
        <el-tabs type="border-card">
            <el-tab-pane :label="$t('rsasm2.tabs.keyGenerate')">
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('rsasm2.keyGenerate.generateKeys') }}</span>
                        </div>
                    </template>
                    <el-form>
                        <el-form-item label="Algorithm">
                            <el-radio-group v-model="keyGenMethod">
                                <el-radio value="rsa-1024">RSA-1024</el-radio>
                                <el-radio value="rsa-2048">RSA-2048</el-radio>
                                <el-radio value="rsa-3072">RSA-3072</el-radio>
                                <el-radio value="rsa-4096">RSA-4096</el-radio>
                                <el-radio value="sm2-256">SM2-256</el-radio>
                                <el-radio value="sm2-zip">SM2-zip</el-radio>
                                <el-radio value="ecdsa-secp256k1-256">{{$t('rsasm2.keyGenerate.ecdsaTitle')}}</el-radio>
                                <el-radio value="ed-25519">ED-25519</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item>
                            <el-button type="primary" class="encode-btn" :disabled="isGenerating" @click="generateKeys">{{ $t('rsasm2.keyGenerate.generateButton') }}</el-button>
                            <span class="validAdress-wrap">{{$t('rsasm2.keyGenerate.VerifyLink')}}: <span class="validAdress" @click="link('https://lapo.it/asn1js/')">https://lapo.it/asn1js/</span></span>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('rsasm2.keyGenerate.generatedKeys') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('rsasm2.keyGenerate.publicKey')">
                            <CopyTextarea v-model="generatedPublicKey" placeholder="" type="textarea" :rows="5" readonly />
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.keyGenerate.privateKey')">
                            <CopyTextarea v-model="generatedPrivateKey"  placeholder=""  type="textarea" :rows="5" readonly>
                            </CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>
            </el-tab-pane>
            <el-tab-pane :label="$t('rsasm2.tabs.encrypt')">
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('rsasm2.encryption.encryption') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('rsasm2.encryption.encryptionMethod')">
                            <el-radio-group v-model="encryptionMethod">
                                <el-radio value="rsa">RSA</el-radio>
                                <el-radio value="sm2">SM2</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item v-if="encryptionMethod === 'rsa'" label="RSA Padding">
                            <el-radio-group v-model="rsaPadding">
                                <el-radio value="PKCS1">PKCS#1 v1.5</el-radio>
                                <el-radio value="OAEP">RSA-OAEP (SHA-256)</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.encryption.publicKey')">
                            <el-input v-model="pkPublicKey" type="textarea" :rows="4"
                                :placeholder="$t('rsasm2.encryption.placeholder_pk')"></el-input>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.encryption.message')">
                            <CopyTextarea v-model="plaintext" type="textarea" :rows="4"
                            :placeholder="$t('rsasm2.encryption.placeholder_msg')">
                            </CopyTextarea>
                        </el-form-item>
                        <el-form-item>
                            <div class="buttons-wrapper">
                                <el-button type="primary"  class="encode-btn" @click="encrypt" :icon="Lock">{{ $t('rsasm2.encryption.encryptButton')}}</el-button>
                            </div>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.encryption.encryptedMessage')">
                            <CopyTextarea v-model="encryptedText" type="textarea" :rows="4" placeholder="" readonly></CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>
                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('rsasm2.decryption.decryption') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('rsasm2.decryption.decryptionMethod')">
                            <el-radio-group v-model="decryptionMethod">
                                <el-radio value="rsa">RSA</el-radio>
                                <el-radio value="sm2">SM2</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item v-if="decryptionMethod === 'rsa'" label="RSA Padding">
                            <el-radio-group v-model="rsaPadding">
                                <el-radio value="PKCS1">PKCS#1 v1.5</el-radio>
                                <el-radio value="OAEP">RSA-OAEP (SHA-256)</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.decryption.privateKey')">
                            <el-input v-model="pkPrivateKey" type="textarea" :rows="4"
                                :placeholder="$t('rsasm2.decryption.placeholder_prik')"></el-input>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.decryption.encryptedMessage')">
                            <CopyTextarea v-model="encryptedInput" type="textarea" :rows="4"
                            :placeholder="$t('rsasm2.decryption.placeholder_msg')">
                            </CopyTextarea>
                        </el-form-item>
                        <el-form-item>
                            <div class="buttons-wrapper">
                                <el-button type="success" class="decode-btn" @click="decrypt" :icon="Unlock">{{ $t('rsasm2.decryption.decryptButton') }}</el-button>
                            </div>

                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.decryption.decryptedMessage')">
                            <CopyTextarea v-model="decryptedText" :placeholder="$t('rsasm2.decryption.placeholder_decryptedMessage')" type="textarea" :rows="4" readonly>
                            </CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>

            </el-tab-pane>

            <el-tab-pane :label="$t('rsasm2.tabs.signature')">

                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('rsasm2.signature.signature') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('rsasm2.signature.signatureMethod')">
                            <el-radio-group v-model="encryptionMethod">
                                <el-radio value="rsa">RSA</el-radio>
                                <el-radio value="sm2">SM2</el-radio>
                                <el-radio value="ecdsa-secp256k1-256">{{$t('rsasm2.keyGenerate.ecdsaTitle')}}</el-radio>
                                <el-radio value="ed-25519">ED-25519</el-radio>
                            </el-radio-group>
                        </el-form-item>
                        <el-form-item :label="$t('privateKey')">
                            <el-input v-model="pkPrivateKey" type="textarea" :rows="4"
                                :placeholder="$t('rsasm2.signature.placeholder_prik')"></el-input>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.signature.message')">
                            <CopyTextarea v-model="message" type="textarea" :rows="4" :placeholder="$t('rsasm2.signature.placeholder_msg')">
                            </CopyTextarea>
                        </el-form-item>
                        <el-form-item>
                            <div class="buttons-wrapper">
                                <el-button type="primary" class="encode-btn" :icon="Lock" @click="signature">{{ $t('rsasm2.signature.signatureButton') }}</el-button>
                            </div>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.signature.signatureMessage')">
                            <CopyTextarea v-model="signaturedMessage" placeholder="" type="textarea" :rows="4" readonly>
                            </CopyTextarea>
                        </el-form-item>
                    </el-form>
                </el-card>

                <el-card>
                    <template #header>
                        <div class="card-header">
                            <span>{{ $t('rsasm2.verification.verification') }}</span>
                        </div>
                    </template>
                    <el-form label-position="top">
                        <el-form-item :label="$t('rsasm2.verification.verificationMethod')">
                            <el-select v-model="decryptionMethod" placeholder="Select method">
                                <el-option label="SM2" value="sm2"></el-option>
                                <el-option label="RSA" value="rsa"></el-option>
                                <el-option :label="$t('rsasm2.keyGenerate.ecdsaTitle')" value="ecdsa-secp256k1-256"></el-option>
                                <el-option label="ed-25519" value="ED-25519"></el-option>
                            </el-select>
                        </el-form-item>
                        <el-form-item :label="$t('publicKey')">
                            <el-input v-model="pkPublicKey" type="textarea" :rows="4"
                                :placeholder="$t('rsasm2.verification.placeholder_pk')"></el-input>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.verification.message') ">
                            <el-input v-model="messageInput" type="textarea" :rows="4"
                               :placeholder="$t('rsasm2.verification.placeholder_msg')"></el-input>
                        </el-form-item>

                        <el-form-item :label="$t('rsasm2.verification.signatureMessage') ">
                            <el-input v-model="signaturedMessageInput" type="textarea" :rows="4"
                                :placeholder="$t('rsasm2.verification.placeholder_signatureMessage')"></el-input>
                        </el-form-item>
                        <el-form-item>
                            <div class="buttons-wrapper">
                                <el-button type="success" class="decode-btn" :icon="Unlock"
                                    @click="verifySignature">{{ $t('rsasm2.verification.verifySignatureButton') }}</el-button>
                            </div>
                        </el-form-item>
                        <el-form-item :label="$t('rsasm2.verification.verificationResults') ">
                            <el-input v-model="verificationMessage" type="textarea" :rows="1" readonly></el-input>
                            <div v-if="verificationMessage" style="width: 100%;">
                                <el-alert v-if="verificationResults" :title="$t('rsasm2.verification.validSignature')" type="success" show-icon
                                    effect="dark" />
                                <el-alert v-else :title="$t('rsasm2.verification.invalidSignature')" type="error" effect="dark" show-icon />
                            </div>
                        </el-form-item>
                    </el-form>
                </el-card>

            </el-tab-pane>

        </el-tabs>

    </div>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import { Lock, Unlock } from '@element-plus/icons-vue'
import CopyTextarea from './component/copy_textarea.vue';
import { trackEvent } from '@/utils/use-analytics';
import { useI18n } from 'vue-i18n'; // Add this import
const {t} = useI18n();
// Import encryption libraries (you'll need to add these to your project)
import { sm2 } from 'sm-crypto'
import CryptoJS from 'crypto-js';
import JSEncrypt from 'jsencrypt'
import elliptic from 'elliptic';
import * as nacl from 'tweetnacl';
import forge from 'node-forge'

// Loading
const loading = ref(false)

const keyGenMethod = ref('rsa-1024')
const generatedPublicKey = ref('')
const generatedPrivateKey = ref('')

const encryptionMethod = ref('rsa')
const rsaPadding = ref('PKCS1')
const decryptionMethod = ref('rsa')
const plaintext = ref('')
const encryptedText = ref('')
const encryptedInput = ref('')
const decryptedText = ref('')
const pkPublicKey = ref('')
const pkPrivateKey = ref('')

const message = ref('')
const signaturedMessage = ref('')

const messageInput = ref('')
const signaturedMessageInput = ref('')

const verificationMessage = ref('')
const verificationResults = ref('false')

const isGenerating = ref(false); // Add a loading state
const logWithTimestamp = (message) => {
    const timestamp = new Date().toISOString(); // Get current timestamp in ISO format
    console.log(`[${timestamp}] ${message}`);
};

/**
 * link 
 */
const link = (url) => {
    window.open(url)
}

/**
 * bytesToHex
 * @param {Array} bytes - bytes type.
 * @returns {String} padding String.
 */
const bytesToHex = (bytes) => {
    let hex = [];
    for (let i = 0; i < bytes.length; i++) {
    hex.push((bytes[i] >>> 0).toString(16).padStart(2, '0'));
    }
    return hex.join('');
}

/**
 * StringToUint8Array
 * @param {String} String - string type.
 * @returns {Array} padding Uint8Array.
 */
 const stringToArray = (str) => {
    const encoder = new TextEncoder();
    const text = encoder.encode(str)
    return text
}

/**
 * 16 进制串转字节数组
*/
const hexToArray = (str) => {
    const arr = [];
    for (let i = 0, len = str.length; i < len; i += 2) {
        arr.push(parseInt(str.substr(i, 2), 16))
    }
    const uint8Arr = new Uint8Array(arr);
    return uint8Arr;
}

const generateKeys = () => {
    if (isGenerating.value) {
        ElMessage.warning('Key generation is already in progress. Please wait.'); // Alert the user
        return; // Prevent further execution
    }
    loading.value = true
    setTimeout(() => {
        trackEvent('Buttons', 'ToggleClick', 'generateKeys');
        isGenerating.value = true; // Set loading state to true
        // Use setTimeout to simulate async behavior
        try {
            if (keyGenMethod.value === 'sm2-256') {
                // Implement SM2 key generation
                const { publicKey, privateKey } = sm2.generateKeyPairHex();
                generatedPublicKey.value = publicKey;
                generatedPrivateKey.value = privateKey;
    
            }else if (keyGenMethod.value === 'sm2-zip') {
                // Implement SM2 key generation
                const { publicKey, privateKey } = sm2.generateKeyPairHex();
                generatedPrivateKey.value = privateKey;
                const compressedPublicKey = sm2.compressPublicKeyHex(publicKey) // compressedPublicKey 和 publicKey 等价
                generatedPublicKey.value = compressedPublicKey;
    
            } else if(keyGenMethod.value.includes('rsa')){
                // Implement RSA key generation
                if(keyGenMethod.value == 'rsa-1024'){
                    const jsEncrypt = new JSEncrypt({ default_key_size: 1024 });
                    generatedPublicKey.value = jsEncrypt.getPublicKey();
                    generatedPrivateKey.value = jsEncrypt.getPrivateKey();
                }else if(keyGenMethod.value == 'rsa-2048'){
                    const jsEncrypt2048 = new JSEncrypt({ default_key_size: 2048 });
                    generatedPublicKey.value = jsEncrypt2048.getPublicKey();
                    generatedPrivateKey.value = jsEncrypt2048.getPrivateKey();
                }else if(keyGenMethod.value == 'rsa-3072'){
                    const jsEncrypt3072 = new JSEncrypt({ default_key_size: 3072 });
                    generatedPublicKey.value = jsEncrypt3072.getPublicKey();
                    generatedPrivateKey.value = jsEncrypt3072.getPrivateKey();
                }else if(keyGenMethod.value == 'rsa-4096'){
                    const jsEncrypt4096 = new JSEncrypt({ default_key_size: 4096 });
                    generatedPublicKey.value = jsEncrypt4096.getPublicKey();
                    generatedPrivateKey.value = jsEncrypt4096.getPrivateKey();
                }
            }else if(keyGenMethod.value == 'ecdsa-secp256k1-256'){
                // Implement ECDSA-256 key generation
                const EC = elliptic.ec;
                const ec = new EC('secp256k1');
                const key = ec.genKeyPair();
                generatedPublicKey.value = key.getPublic('hex');   // 公钥（未压缩，十六进制字符串）
                generatedPrivateKey.value = key.getPrivate('hex'); // 私钥（十六进制字符串）
                
            }else if(keyGenMethod.value == 'ed-25519'){
                 // Generate 
                const keyPair = nacl.sign.keyPair();
                const publicKey = keyPair.publicKey;
                const privateKey = keyPair.secretKey;
                generatedPublicKey.value = bytesToHex(publicKey);
                generatedPrivateKey.value = bytesToHex(privateKey);
            }
            pkPublicKey.value = generatedPublicKey.value;
            pkPrivateKey.value = generatedPrivateKey.value;
            encryptionMethod.value = keyGenMethod.value.includes('rsa') ? 'rsa' : keyGenMethod.value.includes('sm2') ? 'sm2' : keyGenMethod.value;
            decryptionMethod.value = keyGenMethod.value.includes('rsa') ? 'rsa' : keyGenMethod.value.includes('sm2') ? 'sm2' : keyGenMethod.value;
            ElMessage.success(t('rsasm2.keyGenerate.elmsg_succ'));
        } catch (error) {
            ElMessage.error('Key generation failed: ' + error.message);
        } finally {
            loading.value = false
            setTimeout(() => {
                isGenerating.value = false; // Reset loading state
            }, 3000)
        }
    },500)
}

const encrypt = () => {
    try {
        if (encryptionMethod.value === 'sm2') {
            // Implement SM2 encryption
            encryptedText.value = sm2.doEncrypt(plaintext.value, pkPublicKey.value)
            // encryptedText.value = 'SM2 Encrypted: ' + plaintext.value // Placeholder
        } else if(encryptionMethod.value === 'rsa'){
            if (rsaPadding.value === 'OAEP') {
                const pub = forge.pki.publicKeyFromPem(pkPublicKey.value)
                const encrypted = pub.encrypt(plaintext.value, 'RSA-OAEP', {
                    md: forge.md.sha256.create(),
                    mgf1: { md: forge.md.sha256.create() },
                })
                encryptedText.value = forge.util.encode64(encrypted)
            } else {
                const encrypt = new JSEncrypt()
                encrypt.setPublicKey(pkPublicKey.value)
                encryptedText.value = encrypt.encrypt(plaintext.value)
            }
        }
        ElMessage.success('Encryption successful')
    } catch (error) {
        ElMessage.error('Encryption failed: ' + error.message)
    }
    trackEvent('Buttons', 'ToggleClick', encryptionMethod.value + ' encrypt');
}

const signature = () => {
    try {
        if (encryptionMethod.value === 'sm2') {
            // Implement SM2 signing
            // Note: sm2.doSignature requires a private key for signing
            const signatureResult = sm2.doSignature(message.value, pkPrivateKey.value);
            signaturedMessage.value = signatureResult;
        } else if(encryptionMethod.value === 'rsa'){
            // Implement RSA signing
            const sign = new JSEncrypt();
            sign.setPrivateKey(pkPrivateKey.value);
            const signatureResult = sign.sign(message.value, CryptoJS.SHA256, "sha256");
            signaturedMessage.value = signatureResult;
        }else if(encryptionMethod.value === 'ecdsa-secp256k1-256'){
            // Implement ECDSA-256 signing (hash then sign)
            const EC = elliptic.ec;
            const ec = new EC('secp256k1');
            const key = ec.keyFromPrivate(pkPrivateKey.value,'hex');
            const msgHash = CryptoJS.SHA256(message.value).toString(CryptoJS.enc.Hex);
            var signature = key.sign(msgHash);
            var derSign = signature.toDER();
            signaturedMessage.value = bytesToHex(derSign);
        }else if(encryptionMethod.value === 'ed-25519'){
            // Implement ED-25519 signing
            // Uint8Array
            const text = stringToArray(message.value); 
            const pkPrivateText = hexToArray(pkPrivateKey.value)
            // sign Data
            const signature = nacl.sign.detached(text, pkPrivateText);
            signaturedMessage.value = bytesToHex(signature);
        }
        ElMessage.success('Signature successful');
    } catch (error) {
        ElMessage.error('Signature failed: ' + error.message);
    }
    trackEvent('Buttons', 'ToggleClick', encryptionMethod.value + ' signature');
};

// Add a new function for signature verification
const verifySignature = () => {
    try {
        if (decryptionMethod.value === 'sm2') {
            // Implement SM2 signature verification
            verificationResults.value = sm2.doVerifySignature(messageInput.value, signaturedMessageInput.value, pkPublicKey.value);
            verificationMessage.value = verificationResults.value ? "Signature is valid" : "Signature is invalid";
        } else if(decryptionMethod.value === 'rsa'){
            // Implement RSA signature verification
            const verify = new JSEncrypt();
            verify.setPublicKey(pkPublicKey.value);
            verificationResults.value = verify.verify(messageInput.value, signaturedMessageInput.value, CryptoJS.SHA256);
            verificationMessage.value = verificationResults.value ? "Signature is valid" : "Signature is invalid";
        }else if(decryptionMethod.value === 'ecdsa-secp256k1-256'){
            // Implement ECDSA-256 signature verification (hash then verify)
            const EC = elliptic.ec;
            const ec = new EC('secp256k1');
            const key = ec.keyFromPublic(pkPublicKey.value, 'hex');
            const msgHash = CryptoJS.SHA256(messageInput.value).toString(CryptoJS.enc.Hex);
            var signature = key.verify(msgHash, signaturedMessageInput.value);
            verificationResults.value = signature;
            verificationMessage.value = signature ? "Signature is valid" : "Signature is invalid";
        }else if(decryptionMethod.value === 'ed-25519'){
            // Implement ED-25519 signature verification
            var signature = nacl.sign.detached.verify(stringToArray(messageInput.value), hexToArray(signaturedMessageInput.value), hexToArray(pkPublicKey.value));
            verificationResults.value = signature;
            verificationMessage.value = signature ? "Signature is valid" : "Signature is invalid";
        }
        ElMessage.success('Verification completed');
    } catch (error) {
        ElMessage.error('Verification failed: ' + error.message);
    }
    trackEvent('Buttons', 'ToggleClick', encryptionMethod.value + ' verifySignature');
};


const decrypt = () => {
    try {
        if (decryptionMethod.value === 'sm2') {
            decryptedText.value = sm2.doDecrypt(encryptedInput.value, pkPrivateKey.value)
        } else if (rsaPadding.value === 'OAEP') {
            const priv = forge.pki.privateKeyFromPem(pkPrivateKey.value)
            const decrypted = priv.decrypt(forge.util.decode64(encryptedInput.value), 'RSA-OAEP', {
                md: forge.md.sha256.create(),
                mgf1: { md: forge.md.sha256.create() },
            })
            decryptedText.value = decrypted
        } else {
            const decrypt = new JSEncrypt()
            decrypt.setPrivateKey(pkPrivateKey.value)
            decryptedText.value = decrypt.decrypt(encryptedInput.value)
        }
        ElMessage.success('Decryption successful')
    } catch (error) {
        ElMessage.error('Decryption failed: ' + error.message)
    }
    trackEvent('Buttons', 'ToggleClick', encryptionMethod.value + ' decrypt');
}
</script>

<style scoped>
.validAdress-wrap {
  display: inline-block;
  margin-left: 20px;
  cursor: pointer;
}
.validAdress {
  display: inline-block;
  color: blue;
  text-decoration: underline;
}
</style>