/* 
* @Author: wangzhengnan  
* @Date: 2024-11-21 15:29:22  
 * @Last Modified by: wangzhengnan
 * @Last Modified time: 2024-11-21 15:41:39
* @Description: 编码工具 
*/
const encodeTool = {
    // base64转字符串
    base64ToUtf8(base64String) {
        const binaryString = atob(base64String);
        const len = binaryString.length;
        const bytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }     
        const decoder = new TextDecoder('utf-8');
        return decoder.decode(bytes);
    },
    // hex转字符串
    hexToString(hexString) {
        if (hexString.length % 2 !== 0) {
            throw new Error('Invalid hex string length');
        }
        const bytes = [];
        for (let i = 0; i < hexString.length; i += 2) {
            const byte = parseInt(hexString.substr(i, 2), 16);
            bytes.push(byte);
        }
        const decoder = new TextDecoder('utf-8');
        return decoder.decode(new Uint8Array(bytes));
    },
    // base64转hex
    base64ToHex(base64) {
        const binaryString = atob(base64);
        let hexString = '';
        for (let i = 0; i < binaryString.length; i++) {
            const byte = binaryString.charCodeAt(i);
            hexString += byte.toString(16).padStart(2, '0');
        }
        return hexString;
    },
    // hex转base64
    hexToBase64(hexString) {
        if (hexString.length % 2 !== 0) {
            throw new Error('Invalid hex string length');
        }
        const bytes = [];
        for (let i = 0; i < hexString.length; i += 2) {
            const byte = parseInt(hexString.substr(i, 2), 16);
            bytes.push(byte);
        }
        const binaryString = String.fromCharCode(...bytes);
        const base64String = btoa(binaryString);
        return base64String;
    }    
}

export default encodeTool;