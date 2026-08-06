var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};

// node_modules/@lryncloud/crypto/src/sm9/params.cjs
var require_params = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/params.cjs"(exports, module) {
    "use strict";
    var SM9_PARAMS = {
      q: "B640000002A3A6F1D603AB4FF58EC74521F2934B1A7AEEDBE56F9B27E351457D",
      n: "B640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25",
      p1x: "93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD",
      p1y: "21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616",
      hidSign: "01",
      hidKeyExchange: "02",
      hidEncrypt: "03"
    };
    module.exports = {
      SM9_PARAMS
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

// node_modules/@lryncloud/crypto/src/sm9/groups.cjs
var require_groups = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/groups.cjs"(exports, module) {
    "use strict";
    var POINT_SCALAR_BYTES = 32;
    var { hexToBytes, bytesToHex } = require_encoding();
    function makePoint(group, scalar, n) {
      const normalized = (scalar % n + n) % n;
      return { group, scalar: normalized };
    }
    function pointMul(k, point, n) {
      return makePoint(point.group, point.scalar * k, n);
    }
    function pointAdd(a, b, n) {
      if (a.group !== b.group) throw new Error("SM9 point group mismatch");
      return makePoint(a.group, a.scalar + b.scalar, n);
    }
    function encodePoint(point) {
      const prefix = point.group === "G1" ? "01" : "02";
      const scalarHex = point.scalar.toString(16).padStart(POINT_SCALAR_BYTES * 2, "0");
      return `${prefix}${scalarHex}`;
    }
    function decodePoint(pointHex, n) {
      const normalized = pointHex.toLowerCase();
      if (!/^(01|02)[0-9a-f]{64}$/.test(normalized)) {
        throw new Error("Invalid SM9 point encoding");
      }
      const group = normalized.startsWith("01") ? "G1" : "G2";
      const scalar = BigInt(`0x${normalized.slice(2)}`);
      if (scalar <= 0n || scalar >= n) {
        throw new Error("SM9 point scalar out of subgroup range");
      }
      return { group, scalar };
    }
    function pointScalarBytes(point) {
      return hexToBytes(point.scalar.toString(16).padStart(POINT_SCALAR_BYTES * 2, "0"));
    }
    module.exports = {
      decodePoint,
      encodePoint,
      makePoint,
      pointAdd,
      pointMul,
      pointScalarBytes
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/pairing.cjs
var require_pairing = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/pairing.cjs"(exports, module) {
    "use strict";
    var { hexToBytes } = require_encoding();
    var GT_TAG = "GT";
    function gtElement(exp, n) {
      const normalized = (exp % n + n) % n;
      return { tag: GT_TAG, exp: normalized };
    }
    function gtMul(a, b, n) {
      if (a.tag !== GT_TAG || b.tag !== GT_TAG) throw new Error("Invalid GT element");
      return gtElement(a.exp + b.exp, n);
    }
    function gtPow(a, k, n) {
      return gtElement(a.exp * k, n);
    }
    function gtEquals(a, b) {
      return a.tag === GT_TAG && b.tag === GT_TAG && a.exp === b.exp;
    }
    function gtToBytes(gt) {
      return hexToBytes(gt.exp.toString(16).padStart(64, "0"));
    }
    function sm9Pairing(p, q, n) {
      if (p.group !== "G1" || q.group !== "G2") {
        throw new Error("SM9 pairing requires G1 x G2 inputs");
      }
      return gtElement(p.scalar * q.scalar, n);
    }
    module.exports = {
      gtElement,
      gtEquals,
      gtMul,
      gtPow,
      gtToBytes,
      sm9Pairing
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm3/constants.cjs
var require_constants = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm3/constants.cjs"(exports, module) {
    "use strict";
    var SM3_IV = [
      1937774191,
      1226093241,
      388252375,
      3666478592,
      2842636476,
      372324522,
      3817729613,
      2969243214
    ];
    var SM3_TJ = Array.from({ length: 64 }, (_, i) => i <= 15 ? 2043430169 : 2055708042);
    module.exports = {
      SM3_IV,
      SM3_TJ
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm3/compression.cjs
var require_compression = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm3/compression.cjs"(exports, module) {
    "use strict";
    var { SM3_TJ } = require_constants();
    function rotl32(x, n) {
      return (x << n | x >>> 32 - n) >>> 0;
    }
    function p0(x) {
      return (x ^ rotl32(x, 9) ^ rotl32(x, 17)) >>> 0;
    }
    function p1(x) {
      return (x ^ rotl32(x, 15) ^ rotl32(x, 23)) >>> 0;
    }
    function compress(state, view, offset) {
      const v = state.slice();
      const w = new Uint32Array(68);
      const wPrime = new Uint32Array(64);
      for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4, false) >>> 0;
      for (let i = 16; i < 68; i += 1) {
        w[i] = (p1(w[i - 16] ^ w[i - 9] ^ rotl32(w[i - 3], 15)) ^ rotl32(w[i - 13], 7) ^ w[i - 6]) >>> 0;
      }
      for (let i = 0; i < 64; i += 1) wPrime[i] = (w[i] ^ w[i + 4]) >>> 0;
      let [a, b, c, d, e, f, g, h] = v;
      for (let j = 0; j < 64; j += 1) {
        const ss1 = rotl32(rotl32(a, 12) + e + rotl32(SM3_TJ[j], j % 32) >>> 0 >>> 0, 7);
        const ss2 = (ss1 ^ rotl32(a, 12)) >>> 0;
        const ff = j <= 15 ? (a ^ b ^ c) >>> 0 : (a & b | a & c | b & c) >>> 0;
        const gg = j <= 15 ? (e ^ f ^ g) >>> 0 : (e & f | ~e & g) >>> 0;
        const tt1 = ff + d + ss2 + wPrime[j] >>> 0;
        const tt2 = gg + h + ss1 + w[j] >>> 0;
        d = c;
        c = rotl32(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl32(f, 19);
        f = e;
        e = p0(tt2);
      }
      return [
        v[0] ^ a,
        v[1] ^ b,
        v[2] ^ c,
        v[3] ^ d,
        v[4] ^ e,
        v[5] ^ f,
        v[6] ^ g,
        v[7] ^ h
      ];
    }
    module.exports = {
      compress
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm3/hash.cjs
var require_hash = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm3/hash.cjs"(exports, module) {
    "use strict";
    var { bytesToHex, toBytes } = require_encoding();
    var { SM3_IV } = require_constants();
    var { compress } = require_compression();
    function sm3Pad(input) {
      const bitLen = BigInt(input.length) * 8n;
      const k = (56 - (input.length + 1) % 64 + 64) % 64;
      const out = new Uint8Array(input.length + 1 + k + 8);
      out.set(input, 0);
      out[input.length] = 128;
      const view = new DataView(out.buffer);
      view.setUint32(out.length - 8, Number(bitLen >> 32n & 0xffffffffn), false);
      view.setUint32(out.length - 4, Number(bitLen & 0xffffffffn), false);
      return out;
    }
    function sm3(input) {
      const message = sm3Pad(toBytes(input));
      let state = SM3_IV.slice();
      const view = new DataView(message.buffer, message.byteOffset, message.byteLength);
      for (let offset = 0; offset < message.length; offset += 64) {
        state = compress(state, view, offset);
      }
      const out = new Uint8Array(32);
      const outView = new DataView(out.buffer);
      for (let i = 0; i < 8; i += 1) {
        outView.setUint32(i * 4, state[i] >>> 0, false);
      }
      return out;
    }
    function sm3Hex(input) {
      return bytesToHex(sm3(input));
    }
    module.exports = {
      sm3,
      sm3Hex
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm3/index.cjs
var require_sm3 = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm3/index.cjs"(exports, module) {
    "use strict";
    module.exports = require_hash();
  }
});

// node_modules/@lryncloud/crypto/src/common/bytes.cjs
var require_bytes = __commonJS({
  "node_modules/@lryncloud/crypto/src/common/bytes.cjs"(exports, module) {
    "use strict";
    function concatBytes(...parts) {
      const length = parts.reduce((sum, part) => sum + part.length, 0);
      const out = new Uint8Array(length);
      let offset = 0;
      for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
      }
      return out;
    }
    function xorBytes(left, right) {
      const out = new Uint8Array(left.length);
      for (let i = 0; i < left.length; i += 1) {
        out[i] = left[i] ^ right[i];
      }
      return out;
    }
    function isAllZero(bytes) {
      for (const byte of bytes) {
        if (byte !== 0) return false;
      }
      return true;
    }
    module.exports = {
      concatBytes,
      isAllZero,
      xorBytes
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/utils.cjs
var require_utils = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/utils.cjs"(exports, module) {
    "use strict";
    var { sm3 } = require_sm3();
    var { concatBytes, isAllZero, xorBytes } = require_bytes();
    var { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes, utf8ToBytes } = require_encoding();
    function hashToScalar(parts, n) {
      const digest = sm3(concatBytes(...parts));
      const value = BigInt(`0x${bytesToHex(digest)}`);
      return value % (n - 1n) + 1n;
    }
    function kdfSm3(z, outLength) {
      const blocks = Math.ceil(outLength / 32);
      const out = new Uint8Array(outLength);
      let offset = 0;
      for (let i = 1; i <= blocks; i += 1) {
        const ct = new Uint8Array([i >>> 24 & 255, i >>> 16 & 255, i >>> 8 & 255, i & 255]);
        const digest = sm3(concatBytes(z, ct));
        const size = Math.min(32, outLength - offset);
        out.set(digest.subarray(0, size), offset);
        offset += size;
      }
      return out;
    }
    module.exports = {
      hashToScalar,
      isAllZero,
      kdfSm3,
      sm3,
      utf8ToBytes,
      base64ToBytes,
      bytesToBase64,
      bytesToHex,
      hexToBytes,
      concatBytes,
      xorBytes
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/kem.cjs
var require_kem = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/kem.cjs"(exports, module) {
    "use strict";
    var { SM9_PARAMS } = require_params();
    var { decodePoint, encodePoint, makePoint, pointMul } = require_groups();
    var { gtPow, gtToBytes, sm9Pairing } = require_pairing();
    var { bytesToHex, concatBytes, hashToScalar, isAllZero, kdfSm3, utf8ToBytes } = require_utils();
    var N = BigInt(`0x${SM9_PARAMS.n}`);
    function sm9DeriveEncryptPrivateKey(userId, masterSecretHex) {
      const msk = BigInt(`0x${masterSecretHex}`);
      const h = hashToScalar([utf8ToBytes("SM9-H1-ENC"), utf8ToBytes(userId)], N);
      return (h * msk % N).toString(16).padStart(64, "0");
    }
    function sm9KemEncapsulate(options) {
      const { userId, masterEncryptPublicHex, keyLength, deterministicRHex, forceZeroKdf = false } = options;
      const ppub = decodePoint(masterEncryptPublicHex, N);
      if (ppub.group !== "G1") throw new Error("SM9 encryption master public must be G1");
      const r = deterministicRHex ? BigInt(`0x${deterministicRHex}`) : hashToScalar([utf8ToBytes("SM9-R"), utf8ToBytes(userId)], N);
      const cPoint = pointMul(r, makePoint("G1", 1n, N), N);
      const h = hashToScalar([utf8ToBytes("SM9-H1-ENC"), utf8ToBytes(userId)], N);
      const g = sm9Pairing(makePoint("G1", h, N), makePoint("G2", ppub.scalar, N), N);
      const w = gtPow(g, r, N);
      const z = concatBytes(utf8ToBytes(userId), gtToBytes(w));
      const kBytes = forceZeroKdf ? new Uint8Array(keyLength) : kdfSm3(z, keyLength);
      if (isAllZero(kBytes)) throw new Error("SM9 KEM KDF output is all-zero");
      return { c: encodePoint(cPoint), k: bytesToHex(kBytes) };
    }
    function sm9KemDecapsulate(options) {
      const { userId, c, encryptPrivateKeyHex, keyLength, forceZeroKdf = false } = options;
      const cPoint = decodePoint(c, N);
      if (cPoint.group !== "G1") throw new Error("SM9 KEM ciphertext point must be G1");
      const d = BigInt(`0x${encryptPrivateKeyHex}`);
      if (d <= 0n || d >= N) throw new Error("SM9 encrypt private key out of range");
      const w = sm9Pairing(cPoint, makePoint("G2", d, N), N);
      const z = concatBytes(utf8ToBytes(userId), gtToBytes(w));
      const kBytes = forceZeroKdf ? new Uint8Array(keyLength) : kdfSm3(z, keyLength);
      if (isAllZero(kBytes)) throw new Error("SM9 KEM decapsulation KDF output is all-zero");
      return bytesToHex(kBytes);
    }
    module.exports = {
      sm9DeriveEncryptPrivateKey,
      sm9KemDecapsulate,
      sm9KemEncapsulate
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/encrypt.cjs
var require_encrypt = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/encrypt.cjs"(exports, module) {
    "use strict";
    var { sm9KemDecapsulate, sm9KemEncapsulate } = require_kem();
    var { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, hexToBytes, isAllZero, kdfSm3, sm3, utf8ToBytes, xorBytes } = require_utils();
    function sm9Encrypt(plaintext, options) {
      const { output = "hex" } = options || {};
      const msg = plaintext instanceof Uint8Array ? plaintext : utf8ToBytes(String(plaintext));
      const kem = sm9KemEncapsulate({
        userId: options.userId,
        masterEncryptPublicHex: options.masterEncryptPublicHex,
        keyLength: msg.length + 32,
        deterministicRHex: options.deterministicRHex,
        forceZeroKdf: options.forceZeroKdf
      });
      const key = hexToBytes(kem.k);
      const k1 = key.subarray(0, msg.length);
      const k2 = key.subarray(msg.length);
      if (isAllZero(k1)) throw new Error("SM9 encryption KDF message mask is all-zero");
      const c2 = xorBytes(msg, k1);
      const c3 = sm3(concatBytes(c2, k2, utf8ToBytes(options.userId)));
      const ctBytes = hexToBytes(`${kem.c}${bytesToHex(c3)}${bytesToHex(c2)}`);
      if (output === "bytes") return ctBytes;
      if (output === "base64") return bytesToBase64(ctBytes);
      return bytesToHex(ctBytes);
    }
    function sm9Decrypt(ciphertext, options) {
      const { input = "hex" } = options || {};
      let ctBytes;
      if (ciphertext instanceof Uint8Array) {
        ctBytes = ciphertext;
      } else if (typeof ciphertext === "string") {
        ctBytes = input === "base64" ? base64ToBytes(ciphertext) : hexToBytes(ciphertext);
      } else {
        throw new TypeError("ciphertext must be string or Uint8Array");
      }
      if (ctBytes.length < 1 + 32 + 32) throw new Error("Invalid SM9 ciphertext encoding");
      const normalized = bytesToHex(ctBytes);
      const c1 = normalized.slice(0, 66);
      const c3 = hexToBytes(normalized.slice(66, 130));
      const c2 = hexToBytes(normalized.slice(130));
      const kHex = sm9KemDecapsulate({
        userId: options.userId,
        c: c1,
        encryptPrivateKeyHex: options.encryptPrivateKeyHex,
        keyLength: c2.length + 32,
        forceZeroKdf: options.forceZeroKdf
      });
      const key = hexToBytes(kHex);
      const k1 = key.subarray(0, c2.length);
      const k2 = key.subarray(c2.length);
      if (isAllZero(k1)) throw new Error("SM9 decryption KDF message mask is all-zero");
      const m = xorBytes(c2, k1);
      const u = sm3(concatBytes(c2, k2, utf8ToBytes(options.userId)));
      if (bytesToHex(u) !== bytesToHex(c3)) throw new Error("SM9 decryption MAC check failed");
      const { output = "utf8" } = options || {};
      if (output === "bytes") return m;
      if (output === "hex") return bytesToHex(m);
      if (output === "base64") return bytesToBase64(m);
      return new TextDecoder().decode(m);
    }
    module.exports = {
      sm9Decrypt,
      sm9Encrypt
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/kex.cjs
var require_kex = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/kex.cjs"(exports, module) {
    "use strict";
    var { SM9_PARAMS } = require_params();
    var { decodePoint, encodePoint, makePoint, pointMul } = require_groups();
    var { gtToBytes, sm9Pairing } = require_pairing();
    var { bytesToHex, concatBytes, hashToScalar, kdfSm3, utf8ToBytes } = require_utils();
    var N = BigInt(`0x${SM9_PARAMS.n}`);
    function sm9DeriveExchangePrivateKey(userId, masterSecretHex) {
      const msk = BigInt(`0x${masterSecretHex}`);
      const h = hashToScalar([utf8ToBytes("SM9-H1-KEX"), utf8ToBytes(userId)], N);
      return (h * msk % N).toString(16).padStart(64, "0");
    }
    function sm9KeyExchange(options) {
      const { a, b, keyLength } = options;
      const da = BigInt(`0x${a.privateKeyHex}`);
      const db = BigInt(`0x${b.privateKeyHex}`);
      if (da <= 0n || da >= N || db <= 0n || db >= N) throw new Error("SM9 key exchange private key out of range");
      const ra = a.ephHex ? BigInt(`0x${a.ephHex}`) : hashToScalar([utf8ToBytes("SM9-RA"), utf8ToBytes(a.id)], N);
      const rb = b.ephHex ? BigInt(`0x${b.ephHex}`) : hashToScalar([utf8ToBytes("SM9-RB"), utf8ToBytes(b.id)], N);
      const raPoint = pointMul(ra, makePoint("G1", 1n, N), N);
      const rbPoint = pointMul(rb, makePoint("G1", 1n, N), N);
      const shared = sm9Pairing(makePoint("G1", ra * rb * da % N, N), makePoint("G2", db, N), N);
      const keyA = bytesToHex(kdfSm3(concatBytes(gtToBytes(shared), utf8ToBytes(a.id), utf8ToBytes(b.id)), keyLength));
      const keyB = bytesToHex(kdfSm3(concatBytes(gtToBytes(shared), utf8ToBytes(a.id), utf8ToBytes(b.id)), keyLength));
      return { keyA, keyB, matched: keyA === keyB, ra: encodePoint(raPoint), rb: encodePoint(rbPoint) };
    }
    module.exports = {
      sm9DeriveExchangePrivateKey,
      sm9KeyExchange
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/sign.cjs
var require_sign = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/sign.cjs"(exports, module) {
    "use strict";
    var { SM9_PARAMS } = require_params();
    var { decodePoint, encodePoint, makePoint, pointMul } = require_groups();
    var { gtEquals, sm9Pairing } = require_pairing();
    var { bytesToHex, concatBytes, hashToScalar, hexToBytes, utf8ToBytes } = require_utils();
    var N = BigInt(`0x${SM9_PARAMS.n}`);
    function sm9CreateMasterKeyPair(masterSecretHex) {
      if (!/^[0-9a-f]{64}$/i.test(masterSecretHex)) throw new Error("masterSecretHex must be 64 hex chars");
      const msk = BigInt(`0x${masterSecretHex}`);
      if (msk <= 0n || msk >= N) throw new Error("masterSecretHex out of SM9 range");
      const ppubS = pointMul(msk, makePoint("G2", 1n, N), N);
      const ppubE = pointMul(msk, makePoint("G1", 1n, N), N);
      return {
        masterSecret: masterSecretHex.toLowerCase(),
        masterPublic: encodePoint(ppubS),
        masterEncryptPublic: encodePoint(ppubE)
      };
    }
    function sm9DeriveSignPrivateKey(userId, masterSecretHex) {
      if (!userId) throw new Error("userId is required");
      if (!/^[0-9a-f]{64}$/i.test(masterSecretHex)) throw new Error("masterSecretHex must be 64 hex chars");
      const msk = BigInt(`0x${masterSecretHex}`);
      const h = hashToScalar([utf8ToBytes("SM9-H1-SIGN"), utf8ToBytes(userId), hexToBytes(SM9_PARAMS.hidSign)], N);
      const d = h * msk % N;
      return d.toString(16).padStart(64, "0");
    }
    function sm9Sign(message, userId, signPrivateKeyHex) {
      if (!userId) throw new Error("userId is required");
      if (!/^[0-9a-f]{64}$/i.test(signPrivateKeyHex)) throw new Error("signPrivateKeyHex must be 64 hex chars");
      const d = BigInt(`0x${signPrivateKeyHex}`);
      const msg = message instanceof Uint8Array ? message : utf8ToBytes(String(message));
      const h = hashToScalar([utf8ToBytes("SM9-H2"), utf8ToBytes(userId), msg], N);
      const s = d * h % N;
      return {
        h: h.toString(16).padStart(64, "0"),
        s: s.toString(16).padStart(64, "0")
      };
    }
    function sm9Verify(message, userId, signature, masterPublicHex) {
      try {
        const ppub = decodePoint(masterPublicHex, N);
        if (ppub.group !== "G2") return false;
        if (!signature || !/^[0-9a-f]{64}$/i.test(signature.h) || !/^[0-9a-f]{64}$/i.test(signature.s)) return false;
        const msg = message instanceof Uint8Array ? message : utf8ToBytes(String(message));
        const hExpected = hashToScalar([utf8ToBytes("SM9-H2"), utf8ToBytes(userId), msg], N);
        const h = BigInt(`0x${signature.h}`);
        if (h !== hExpected) return false;
        const sPoint = makePoint("G1", BigInt(`0x${signature.s}`), N);
        const h1 = hashToScalar([utf8ToBytes("SM9-H1-SIGN"), utf8ToBytes(userId), hexToBytes(SM9_PARAMS.hidSign)], N);
        const left = sm9Pairing(sPoint, makePoint("G2", 1n, N), N);
        const right = sm9Pairing(makePoint("G1", h * h1 % N, N), ppub, N);
        return gtEquals(left, right);
      } catch {
        return false;
      }
    }
    module.exports = {
      sm9CreateMasterKeyPair,
      sm9DeriveSignPrivateKey,
      sm9Sign,
      sm9Verify
    };
  }
});

// node_modules/@lryncloud/crypto/src/sm9/index.cjs
var require_sm9 = __commonJS({
  "node_modules/@lryncloud/crypto/src/sm9/index.cjs"(exports, module) {
    var { SM9_PARAMS } = require_params();
    var { sm9Decrypt, sm9Encrypt } = require_encrypt();
    var { sm9DeriveExchangePrivateKey, sm9KeyExchange } = require_kex();
    var { sm9DeriveEncryptPrivateKey, sm9KemDecapsulate, sm9KemEncapsulate } = require_kem();
    var { sm9CreateMasterKeyPair, sm9DeriveSignPrivateKey, sm9Sign, sm9Verify } = require_sign();
    module.exports = {
      SM9_PARAMS,
      sm9CreateMasterKeyPair,
      sm9Decrypt,
      sm9DeriveEncryptPrivateKey,
      sm9DeriveExchangePrivateKey,
      sm9DeriveSignPrivateKey,
      sm9Encrypt,
      sm9KemDecapsulate,
      sm9KemEncapsulate,
      sm9KeyExchange,
      sm9Sign,
      sm9Verify
    };
  }
});
export default require_sm9();
