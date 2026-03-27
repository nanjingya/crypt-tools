// improved-aes-gcm.js

const AES_GCM = {
    /**
     * Standardizes the key to ensure it's always 16 or 32 bytes.
     * @param {string} keyLen - The input key length.
     * @param {string} key - The input key hex string.
     * @returns {Uint8Array} A 16-byte key.
     */
    standardizeKey(keyLen, key) {

        // const encoder = new TextEncoder();
        // const encodedKey = encoder.encode(key);
        
        // if (encodedKey.length === 32) {
        //     return encodedKey;
        // } else if (encodedKey.length < 32) {
        //     const paddedKey = new Uint8Array(32);
        //     paddedKey.set(encodedKey);
        //     return paddedKey;
        // } else {
        //     return encodedKey.slice(0, 32);
        // }
        keyLen = (keyLen/8)*2;
        while(keyLen === 32 && key.length < 32){
            key += '0';
        }
        while(keyLen === 64 && key.length < 64){
            key += '0';
        }

        return this.hexToArray(key);
    },
    /**
     * 16 进制串转字节数组
     */
    hexToArray(str) {
        const arr = [];
        for (let i = 0, len = str.length; i < len; i += 2) {
            arr.push(parseInt(str.substr(i, 2), 16))
        }
        const uint8Arr = new Uint8Array(arr);
        return uint8Arr;
    },

    /**
     * Encrypts plainText using AES-GCM mode.
     * @param {string} keyMethod - key alg and length
     * @param {string} plainText - The text to encrypt.
     * @param {string} secretKey - The secret key used for encryption.
     * @returns {Promise<string>} Base64 encoded string containing IV + ciphertext.
     */
    async encrypt(keyMethod, plainText, secretKey) {
        const keyLen = keyMethod.split("-")[1];
        try {
            const encoder = new TextEncoder();
            const standardizedKey = this.standardizeKey(keyLen, secretKey);
            
            const key = await crypto.subtle.importKey(
                'raw',
                standardizedKey,
                { name: 'AES-GCM' },
                false,
                ['encrypt']
            );

            const iv = crypto.getRandomValues(new Uint8Array(12));
            const encrypted = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv },
                key,
                encoder.encode(plainText)
            );

            // Combine IV and encrypted data
            const result = new Uint8Array(iv.length + encrypted.byteLength);
            result.set(iv, 0);
            result.set(new Uint8Array(encrypted), iv.length);

            // Return as Base64
            return btoa(String.fromCharCode.apply(null, result));
        } catch (error) {
            //console.error('Encryption error:', error);
            throw error;
        }
    },

    /**
     * Decrypts the encrypted data using AES-GCM mode.
     * @param {string} keyMethod - key alg and length
     * @param {string} encryptedData - Base64 encoded string containing IV + ciphertext.
     * @param {string} secretKey - The secret key used for decryption.
     * @returns {Promise<string>} The decrypted plain text.
     */
    async decrypt(keyMethod, encryptedData, secretKey) {
        const keyLen = keyMethod.split[1];
        try {
            const standardizedKey = this.standardizeKey(keyLen, secretKey);
            
            const key = await crypto.subtle.importKey(
                'raw',
                standardizedKey,
                { name: 'AES-GCM' },
                false,
                ['decrypt']
            );

            // Decode the Base64 input
            const encryptedArray = Uint8Array.from(atob(encryptedData), c => c.charCodeAt(0));

            // Extract IV and ciphertext
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const ciphertext = encryptedArray.slice(12);

            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv },
                key,
                ciphertext
            );

            return new TextDecoder().decode(decrypted);
        } catch (error) {
            //console.error('Decryption error:', error);
            throw error;
        }
    },
};

export default AES_GCM;