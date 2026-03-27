/*
 * @Author: wangzhengnan
 * @Date: 2025-01-03 09:43:42
 * @LastEditTime: 2025-10-11 17:06:04
 * @LastEditors: wangzhengnan
 * @FilePath: \crypt-tools\src\utils\crypto.js
 * @Description: 
 */
// ../utils/crypto.js
import CryptoJS from 'crypto-js';
import { sm3 } from 'sm-crypto';



export const useCrypto = () => {
  return {
    md5: (text) => {
      return CryptoJS.MD5(text).toString();
    },
    sha1: (text) => {
      return CryptoJS.SHA1(text).toString();
    },
    sha256: (text) => {
      return CryptoJS.SHA256(text).toString();
    },
    sha224: (text) => {
      return CryptoJS.SHA224(text).toString();
    },
    sha3: (text) => {
      return CryptoJS.SHA3(text).toString();
    },
    sha512: (text) => {
      return CryptoJS.SHA512(text).toString();
    },
    sm3: (text) => {
      // SM3 implementation can be added here
      return sm3(text).toString();
    }, 
    HmacSM3:(text,key) => {
      return sm3(text, {
          key: key,
      })
    },
    HmacMD5:(text,key) => {
      return CryptoJS.HmacMD5(text, key).toString();
    },
    HmacSHA1:(text,key) => {
      return CryptoJS.HmacSHA1(text, key).toString();
    },
    HmacSHA256:(text,key) => {
      return CryptoJS.HmacSHA256(text, key).toString();
    },
    HmacSHA224:(text,key) => {
      return CryptoJS.HmacSHA224(text, key).toString();
    },
    HmacSHA512:(text,key) => {
      return CryptoJS.HmacSHA512(text, key).toString();
    },
    HmacSHA384:(text,key) => {
      return CryptoJS.HmacSHA384(text, key).toString();
    },
    HmacSHA3:(text,key) => {
      return CryptoJS.HmacSHA3(text, key).toString();
    },
    HmacRIPEMD160:(text,key) => {
      return CryptoJS.HmacRIPEMD160(text, key).toString();
    },
  };
};