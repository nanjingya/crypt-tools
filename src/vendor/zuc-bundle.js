var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};

// node_modules/@lryncloud/crypto/src/zuc/constants.cjs
var require_constants = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/constants.cjs"(exports, module) {
    "use strict";
    var ZUC_MOD31 = 2147483647;
    var ZUC_D = [
      17623,
      9916,
      25195,
      4958,
      22409,
      13794,
      28981,
      2479,
      19832,
      12051,
      27588,
      6897,
      24102,
      15437,
      30874,
      18348
    ];
    var ZUC_S0 = [
      62,
      114,
      91,
      71,
      202,
      224,
      0,
      51,
      4,
      209,
      84,
      152,
      9,
      185,
      109,
      203,
      123,
      27,
      249,
      50,
      175,
      157,
      106,
      165,
      184,
      45,
      252,
      29,
      8,
      83,
      3,
      144,
      77,
      78,
      132,
      153,
      228,
      206,
      217,
      145,
      221,
      182,
      133,
      72,
      139,
      41,
      110,
      172,
      205,
      193,
      248,
      30,
      115,
      67,
      105,
      198,
      181,
      189,
      253,
      57,
      99,
      32,
      212,
      56,
      118,
      125,
      178,
      167,
      207,
      237,
      87,
      197,
      243,
      44,
      187,
      20,
      33,
      6,
      85,
      155,
      227,
      239,
      94,
      49,
      79,
      127,
      90,
      164,
      13,
      130,
      81,
      73,
      95,
      186,
      88,
      28,
      74,
      22,
      213,
      23,
      168,
      146,
      36,
      31,
      140,
      255,
      216,
      174,
      46,
      1,
      211,
      173,
      59,
      75,
      218,
      70,
      235,
      201,
      222,
      154,
      143,
      135,
      215,
      58,
      128,
      111,
      47,
      200,
      177,
      180,
      55,
      247,
      10,
      34,
      19,
      40,
      124,
      204,
      60,
      137,
      199,
      195,
      150,
      86,
      7,
      191,
      126,
      240,
      11,
      43,
      151,
      82,
      53,
      65,
      121,
      97,
      166,
      76,
      16,
      254,
      188,
      38,
      149,
      136,
      138,
      176,
      163,
      251,
      192,
      24,
      148,
      242,
      225,
      229,
      233,
      93,
      208,
      220,
      17,
      102,
      100,
      92,
      236,
      89,
      66,
      117,
      18,
      245,
      116,
      156,
      170,
      35,
      14,
      134,
      171,
      190,
      42,
      2,
      231,
      103,
      230,
      68,
      162,
      108,
      194,
      147,
      159,
      241,
      246,
      250,
      54,
      210,
      80,
      104,
      158,
      98,
      113,
      21,
      61,
      214,
      64,
      196,
      226,
      15,
      142,
      131,
      119,
      107,
      37,
      5,
      63,
      12,
      48,
      234,
      112,
      183,
      161,
      232,
      169,
      101,
      141,
      39,
      26,
      219,
      129,
      179,
      160,
      244,
      69,
      122,
      25,
      223,
      238,
      120,
      52,
      96
    ];
    var ZUC_S1 = [
      85,
      194,
      99,
      113,
      59,
      200,
      71,
      134,
      159,
      60,
      218,
      91,
      41,
      170,
      253,
      119,
      140,
      197,
      148,
      12,
      166,
      26,
      19,
      0,
      227,
      168,
      22,
      114,
      64,
      249,
      248,
      66,
      68,
      38,
      104,
      150,
      129,
      217,
      69,
      62,
      16,
      118,
      198,
      167,
      139,
      57,
      67,
      225,
      58,
      181,
      86,
      42,
      192,
      109,
      179,
      5,
      34,
      102,
      191,
      220,
      11,
      250,
      98,
      72,
      221,
      32,
      17,
      6,
      54,
      201,
      193,
      207,
      246,
      39,
      82,
      187,
      105,
      245,
      212,
      135,
      127,
      132,
      76,
      210,
      156,
      87,
      164,
      188,
      79,
      154,
      223,
      254,
      214,
      141,
      122,
      235,
      43,
      83,
      216,
      92,
      161,
      20,
      23,
      251,
      35,
      213,
      125,
      48,
      103,
      115,
      8,
      9,
      238,
      183,
      112,
      63,
      97,
      178,
      25,
      142,
      78,
      229,
      75,
      147,
      143,
      93,
      219,
      169,
      173,
      241,
      174,
      46,
      203,
      13,
      252,
      244,
      45,
      70,
      110,
      29,
      151,
      232,
      209,
      233,
      77,
      55,
      165,
      117,
      94,
      131,
      158,
      171,
      130,
      157,
      185,
      28,
      224,
      205,
      73,
      137,
      1,
      182,
      189,
      88,
      36,
      162,
      95,
      56,
      120,
      153,
      21,
      144,
      80,
      184,
      149,
      228,
      208,
      145,
      199,
      206,
      237,
      15,
      180,
      111,
      160,
      204,
      240,
      2,
      74,
      121,
      195,
      222,
      163,
      239,
      234,
      81,
      230,
      107,
      24,
      236,
      27,
      44,
      128,
      247,
      116,
      231,
      255,
      33,
      90,
      106,
      84,
      30,
      65,
      49,
      146,
      53,
      196,
      51,
      7,
      10,
      186,
      126,
      14,
      52,
      136,
      177,
      152,
      124,
      243,
      61,
      96,
      108,
      123,
      202,
      211,
      31,
      50,
      101,
      4,
      40,
      100,
      190,
      133,
      155,
      47,
      89,
      138,
      215,
      176,
      37,
      172,
      175,
      18,
      3,
      226,
      242
    ];
    module.exports = {
      ZUC_D,
      ZUC_MOD31,
      ZUC_S0,
      ZUC_S1
    };
  }
});

// node_modules/@lryncloud/crypto/src/common/encoding.cjs
var require_encoding = __commonJS({
  "node_modules/@lryncloud/crypto/src/common/encoding.cjs"(exports, module) {
    "use strict";
    var HEX_REGEX = /^[0-9a-f]+$/i;
    var HEX_CHARS = "0123456789abcdef";
    function utf8ToBytes(value) {
      return new TextEncoder().encode(value);
    }
    function bytesToHex(bytes) {
      let out = "";
      for (let i = 0; i < bytes.length; i++) {
        out += HEX_CHARS[bytes[i] >>> 4] + HEX_CHARS[bytes[i] & 15];
      }
      return out;
    }
    function hexToBytes(hex) {
      if (typeof hex !== "string") throw new TypeError("hex must be a string");
      const normalized = hex.toLowerCase();
      if (normalized.length % 2 !== 0 || !HEX_REGEX.test(normalized)) {
        throw new TypeError("hex must contain an even number of hexadecimal chars");
      }
      const out = new Uint8Array(normalized.length / 2);
      for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(normalized[i * 2], 16) << 4 | parseInt(normalized[i * 2 + 1], 16);
      }
      return out;
    }
    function base64ToBytes(value) {
      if (typeof value !== "string") throw new TypeError("base64 must be a string");
      const normalized = value.replace(/\s+/g, "");
      if (typeof atob === "function") {
        let binary;
        try {
          binary = atob(normalized);
        } catch {
          throw new TypeError("Invalid Base64 input");
        }
        const reencoded = btoa(binary).replace(/=+$/, "");
        if (reencoded !== normalized.replace(/=+$/, "")) throw new TypeError("Invalid Base64 input");
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
      }
      const decoded = Buffer.from(normalized, "base64");
      if (decoded.length === 0 || decoded.toString("base64").replace(/=+$/, "") !== normalized.replace(/=+$/, "")) {
        throw new TypeError("Invalid Base64 input");
      }
      return new Uint8Array(decoded);
    }
    function bytesToBase64(bytes) {
      if (typeof btoa === "function") {
        let binary = "";
        for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary);
      }
      return Buffer.from(bytes).toString("base64");
    }
    function toBytes(input) {
      if (input instanceof Uint8Array) return input;
      if (typeof input === "string") return utf8ToBytes(input);
      throw new TypeError("input must be string or Uint8Array");
    }
    module.exports = {
      base64ToBytes,
      bytesToBase64,
      bytesToHex,
      hexToBytes,
      toBytes,
      utf8ToBytes
    };
  }
});

// node_modules/@lryncloud/crypto/src/zuc/utils.cjs
var require_utils = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/utils.cjs"(exports, module) {
    "use strict";
    var { bytesToBase64, bytesToHex, hexToBytes, toBytes } = require_encoding();
    var { ZUC_MOD31 } = require_constants();
    function rotl32(x, n) {
      return (x << n | x >>> 32 - n) >>> 0;
    }
    function rotl31(x, k) {
      const v = x & ZUC_MOD31;
      return ((v << k | v >>> 31 - k) & ZUC_MOD31) >>> 0;
    }
    function addMod31(a, b) {
      let c = (a >>> 0) + (b >>> 0);
      c = (c & ZUC_MOD31) + (c >>> 31);
      return (c & ZUC_MOD31) >>> 0;
    }
    function normalizeMod31(x) {
      let v = x & ZUC_MOD31;
      if (v === 0) v = ZUC_MOD31;
      return v >>> 0;
    }
    function normalize16Bytes(value, name) {
      const bytes = typeof value === "string" ? hexToBytes(value) : value instanceof Uint8Array ? value : null;
      if (!bytes) throw new TypeError(`${name} must be hex string or Uint8Array`);
      if (bytes.length !== 16) throw new TypeError(`${name} must be 16 bytes`);
      return bytes;
    }
    function normalizeMessage(input, inputHex) {
      if (inputHex && typeof input === "string") return hexToBytes(input);
      return toBytes(input);
    }
    function encodeBytes(bytes, output) {
      if (output === "bytes") return bytes;
      if (output === "base64") return bytesToBase64(bytes);
      return bytesToHex(bytes);
    }
    function getBitMsb(bytes, bitIndex) {
      const byte = bytes[bitIndex >>> 3];
      const shift = 7 - (bitIndex & 7);
      return byte >>> shift & 1;
    }
    function wordsToBytesBE(words) {
      const out = new Uint8Array(words.length * 4);
      for (let i = 0; i < words.length; i += 1) {
        const w = words[i] >>> 0;
        const off = i * 4;
        out[off] = w >>> 24 & 255;
        out[off + 1] = w >>> 16 & 255;
        out[off + 2] = w >>> 8 & 255;
        out[off + 3] = w & 255;
      }
      return out;
    }
    module.exports = {
      addMod31,
      encodeBytes,
      getBitMsb,
      normalize16Bytes,
      normalizeMessage,
      normalizeMod31,
      rotl31,
      rotl32,
      wordsToBytesBE
    };
  }
});

// node_modules/@lryncloud/crypto/src/zuc/core.cjs
var require_core = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/core.cjs"(exports, module) {
    "use strict";
    var { ZUC_D, ZUC_S0, ZUC_S1 } = require_constants();
    var { addMod31, normalizeMod31, rotl31, rotl32 } = require_utils();
    function l1(x) {
      return (x ^ rotl32(x, 2) ^ rotl32(x, 10) ^ rotl32(x, 18) ^ rotl32(x, 24)) >>> 0;
    }
    function l2(x) {
      return (x ^ rotl32(x, 8) ^ rotl32(x, 14) ^ rotl32(x, 22) ^ rotl32(x, 30)) >>> 0;
    }
    function sTransform(x) {
      const b0 = ZUC_S0[x >>> 24 & 255];
      const b1 = ZUC_S1[x >>> 16 & 255];
      const b2 = ZUC_S0[x >>> 8 & 255];
      const b3 = ZUC_S1[x & 255];
      return (b0 << 24 | b1 << 16 | b2 << 8 | b3) >>> 0;
    }
    function createZucState(key, iv) {
      const s = new Array(16);
      for (let i = 0; i < 16; i += 1) {
        s[i] = ((key[i] << 23 | ZUC_D[i] << 8 | iv[i]) & 2147483647) >>> 0;
      }
      return { s, r1: 0, r2: 0 };
    }
    function bitReconstruction(state) {
      const s = state.s;
      const x0 = ((s[15] & 2147450880) << 1 | s[14] & 65535) >>> 0;
      const x1 = ((s[11] & 65535) << 16 | s[9] >>> 15) >>> 0;
      const x2 = ((s[7] & 65535) << 16 | s[5] >>> 15) >>> 0;
      const x3 = ((s[2] & 65535) << 16 | s[0] >>> 15) >>> 0;
      return { x0, x1, x2, x3 };
    }
    function fFunction(state, x) {
      const w = (x.x0 ^ state.r1) + state.r2 >>> 0;
      const w1 = state.r1 + x.x1 >>> 0;
      const w2 = (state.r2 ^ x.x2) >>> 0;
      const u = l1(((w1 & 65535) << 16 | w2 >>> 16) >>> 0);
      const v = l2(((w2 & 65535) << 16 | w1 >>> 16) >>> 0);
      state.r1 = sTransform(u);
      state.r2 = sTransform(v);
      return w;
    }
    function lfsrFeedback(s) {
      let v = 0;
      v = addMod31(v, rotl31(s[15], 15));
      v = addMod31(v, rotl31(s[13], 17));
      v = addMod31(v, rotl31(s[10], 21));
      v = addMod31(v, rotl31(s[4], 20));
      v = addMod31(v, rotl31(s[0], 8));
      v = addMod31(v, s[0]);
      return normalizeMod31(v);
    }
    function lfsrInitMode(state, u) {
      const v = lfsrFeedback(state.s);
      let s16 = addMod31(v, u & 2147483647);
      s16 = normalizeMod31(s16);
      state.s.shift();
      state.s.push(s16);
    }
    function lfsrWorkMode(state) {
      const s16 = lfsrFeedback(state.s);
      state.s.shift();
      state.s.push(s16);
    }
    function zucInitialize(state) {
      for (let i = 0; i < 32; i += 1) {
        const x = bitReconstruction(state);
        const w = fFunction(state, x);
        lfsrInitMode(state, w >>> 1);
      }
    }
    function zucNextWord(state) {
      const x = bitReconstruction(state);
      const z = (fFunction(state, x) ^ x.x3) >>> 0;
      lfsrWorkMode(state);
      return z;
    }
    function zucStart(key, iv) {
      const state = createZucState(key, iv);
      zucInitialize(state);
      const x = bitReconstruction(state);
      fFunction(state, x);
      lfsrWorkMode(state);
      return state;
    }
    module.exports = {
      bitReconstruction,
      createZucState,
      fFunction,
      l1,
      l2,
      lfsrFeedback,
      lfsrInitMode,
      lfsrWorkMode,
      sTransform,
      zucInitialize,
      zucNextWord,
      zucStart
    };
  }
});

// node_modules/@lryncloud/crypto/src/zuc/keystream.cjs
var require_keystream = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/keystream.cjs"(exports, module) {
    "use strict";
    var { zucNextWord, zucStart } = require_core();
    var { normalize16Bytes, wordsToBytesBE } = require_utils();
    var { bytesToHex } = require_encoding();
    function zucGenerateKeystreamWords(key, iv, options) {
      if (!options || !Number.isInteger(options.wordCount) || options.wordCount < 0) {
        throw new TypeError("wordCount must be a non-negative integer");
      }
      const keyBytes = normalize16Bytes(key, "key");
      const ivBytes = normalize16Bytes(iv, "iv");
      const state = zucStart(keyBytes, ivBytes);
      const words = new Array(options.wordCount);
      for (let i = 0; i < words.length; i += 1) {
        words[i] = zucNextWord(state);
      }
      return words;
    }
    function zucGenerateKeystream(key, iv, options) {
      if (!options || !Number.isInteger(options.byteLength) || options.byteLength < 0) {
        throw new TypeError("byteLength must be a non-negative integer");
      }
      const output = options.output || "hex";
      if (output !== "hex" && output !== "bytes") {
        throw new TypeError("output must be 'hex' or 'bytes'");
      }
      const wordCount = Math.ceil(options.byteLength / 4);
      const words = zucGenerateKeystreamWords(key, iv, { wordCount });
      const bytes = wordsToBytesBE(words).subarray(0, options.byteLength);
      if (output === "bytes") return bytes;
      return bytesToHex(bytes);
    }
    module.exports = {
      zucGenerateKeystream,
      zucGenerateKeystreamWords
    };
  }
});

// node_modules/@lryncloud/crypto/src/zuc/eea3.cjs
var require_eea3 = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/eea3.cjs"(exports, module) {
    "use strict";
    var { zucGenerateKeystreamWords } = require_keystream();
    var { encodeBytes, getBitMsb, normalize16Bytes, normalizeMessage } = require_utils();
    function zucEea3BuildIv(count, bearer, direction) {
      const iv = new Uint8Array(16);
      iv[0] = count >>> 24 & 255;
      iv[1] = count >>> 16 & 255;
      iv[2] = count >>> 8 & 255;
      iv[3] = count & 255;
      iv[4] = (bearer & 31) << 3 | (direction & 1) << 2;
      iv[5] = 0;
      iv[6] = 0;
      iv[7] = 0;
      iv[8] = iv[0];
      iv[9] = iv[1];
      iv[10] = iv[2];
      iv[11] = iv[3];
      iv[12] = iv[4];
      iv[13] = iv[5];
      iv[14] = iv[6];
      iv[15] = iv[7];
      return iv;
    }
    function validateEea3Args(count, bearer, direction, bitLength) {
      if (!Number.isInteger(count) || count < 0 || count > 4294967295) {
        throw new TypeError("count must be a uint32 integer");
      }
      if (!Number.isInteger(bearer) || bearer < 0 || bearer > 31) {
        throw new TypeError("bearer must be a 5-bit integer");
      }
      if (!Number.isInteger(direction) || direction !== 0 && direction !== 1) {
        throw new TypeError("direction must be 0 or 1");
      }
      if (!Number.isInteger(bitLength) || bitLength < 0) {
        throw new TypeError("bitLength must be a non-negative integer");
      }
    }
    function zucEea3Crypt(input, ck, options) {
      if (!options) throw new TypeError("options is required");
      const {
        count,
        bearer,
        direction,
        bitLength,
        inputHex = false,
        output = "hex"
      } = options;
      validateEea3Args(count, bearer, direction, bitLength);
      if (output !== "hex" && output !== "bytes" && output !== "base64") {
        throw new TypeError("output must be 'hex', 'base64', or 'bytes'");
      }
      const ckBytes = normalize16Bytes(ck, "ck");
      const inBytes = normalizeMessage(input, inputHex);
      const byteLength = Math.ceil(bitLength / 8);
      if (inBytes.length < byteLength) {
        throw new TypeError("input bytes are shorter than bitLength");
      }
      const msg = inBytes.subarray(0, byteLength);
      const iv = zucEea3BuildIv(count, bearer, direction);
      const wordCount = Math.ceil(bitLength / 32);
      const ksWords = zucGenerateKeystreamWords(ckBytes, iv, { wordCount });
      const out = new Uint8Array(byteLength);
      for (let i = 0; i < bitLength; i += 1) {
        const inBit = getBitMsb(msg, i);
        const kw = ksWords[i / 32 | 0];
        const shift = 31 - (i & 31);
        const ksBit = kw >>> shift & 1;
        const outBit = inBit ^ ksBit;
        out[i >>> 3] |= outBit << 7 - (i & 7);
      }
      return encodeBytes(out, output);
    }
    module.exports = {
      zucEea3BuildIv,
      zucEea3Crypt
    };
  }
});

// node_modules/@lryncloud/crypto/src/zuc/eia3.cjs
var require_eia3 = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/eia3.cjs"(exports, module) {
    "use strict";
    var { zucGenerateKeystreamWords } = require_keystream();
    var { getBitMsb, normalize16Bytes, normalizeMessage } = require_utils();
    var { bytesToHex } = require_encoding();
    function zucEia3BuildIv(count, bearer, direction) {
      const iv = new Uint8Array(16);
      iv[0] = count >>> 24 & 255;
      iv[1] = count >>> 16 & 255;
      iv[2] = count >>> 8 & 255;
      iv[3] = count & 255;
      iv[4] = (bearer & 31) << 3;
      iv[5] = 0;
      iv[6] = 0;
      iv[7] = 0;
      iv[8] = iv[0] ^ (direction & 1) << 7;
      iv[9] = iv[1];
      iv[10] = iv[2];
      iv[11] = iv[3];
      iv[12] = iv[4];
      iv[13] = iv[5];
      iv[14] = iv[6] ^ (direction & 1) << 7;
      iv[15] = iv[7];
      return iv;
    }
    function getWindow32(words, bitIndex) {
      const w = bitIndex >>> 5;
      const off = bitIndex & 31;
      const hi = words[w] >>> 0;
      if (off === 0) return hi;
      const lo = w + 1 < words.length ? words[w + 1] >>> 0 : 0;
      return (hi << off | lo >>> 32 - off) >>> 0;
    }
    function validateEia3Args(count, bearer, direction, bitLength) {
      if (!Number.isInteger(count) || count < 0 || count > 4294967295) {
        throw new TypeError("count must be a uint32 integer");
      }
      if (!Number.isInteger(bearer) || bearer < 0 || bearer > 31) {
        throw new TypeError("bearer must be a 5-bit integer");
      }
      if (!Number.isInteger(direction) || direction !== 0 && direction !== 1) {
        throw new TypeError("direction must be 0 or 1");
      }
      if (!Number.isInteger(bitLength) || bitLength < 0) {
        throw new TypeError("bitLength must be a non-negative integer");
      }
    }
    function zucEia3Mac(message, ik, options) {
      if (!options) throw new TypeError("options is required");
      const {
        count,
        bearer,
        direction,
        bitLength,
        inputHex = false,
        output = "hex"
      } = options;
      validateEia3Args(count, bearer, direction, bitLength);
      if (output !== "hex" && output !== "bytes" && output !== "number") {
        throw new TypeError("output must be 'hex', 'bytes' or 'number'");
      }
      const ikBytes = normalize16Bytes(ik, "ik");
      const msgBytesRaw = normalizeMessage(message, inputHex);
      const msgBytesLength = Math.ceil(bitLength / 8);
      if (msgBytesRaw.length < msgBytesLength) {
        throw new TypeError("message bytes are shorter than bitLength");
      }
      const msg = msgBytesRaw.subarray(0, msgBytesLength);
      const l = Math.ceil(bitLength / 32) + 2;
      const iv = zucEia3BuildIv(count, bearer, direction);
      const ksWords = zucGenerateKeystreamWords(ikBytes, iv, { wordCount: l });
      let t = 0;
      for (let i = 0; i < bitLength; i += 1) {
        if (getBitMsb(msg, i) === 1) {
          t ^= getWindow32(ksWords, i);
        }
      }
      t ^= getWindow32(ksWords, bitLength);
      t ^= ksWords[l - 1] >>> 0;
      t >>>= 0;
      if (output === "number") return t;
      const macBytes = new Uint8Array([
        t >>> 24 & 255,
        t >>> 16 & 255,
        t >>> 8 & 255,
        t & 255
      ]);
      if (output === "bytes") return macBytes;
      return bytesToHex(macBytes);
    }
    module.exports = {
      getWindow32,
      zucEia3BuildIv,
      zucEia3Mac
    };
  }
});

// node_modules/@lryncloud/crypto/src/zuc/index.cjs
var require_zuc = __commonJS({
  "node_modules/@lryncloud/crypto/src/zuc/index.cjs"(exports, module) {
    var { zucGenerateKeystream, zucGenerateKeystreamWords } = require_keystream();
    var { zucEea3BuildIv, zucEea3Crypt } = require_eea3();
    var { zucEia3BuildIv, zucEia3Mac } = require_eia3();
    module.exports = {
      zucEea3BuildIv,
      zucEea3Crypt,
      zucEia3BuildIv,
      zucEia3Mac,
      zucGenerateKeystream,
      zucGenerateKeystreamWords
    };
  }
});
export default require_zuc();
