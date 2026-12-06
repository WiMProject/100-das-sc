/*!
 * Wim Shield — Lua Protector
 * Client-side multi-layer packer for Lua/Luau scripts.
 * No network calls. No server. Everything runs in the browser.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.WimCrypt = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_LOOKUP = (function () {
    const m = Object.create(null);
    for (let i = 0; i < B64.length; i++) m[B64[i]] = i;
    return m;
  })();

  function randomBytes(n) {
    const out = new Uint8Array(n);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      crypto.getRandomValues(out);
    } else {
      for (let i = 0; i < n; i++) out[i] = Math.floor(Math.random() * 256);
    }
    return out;
  }

  function randomInt(min, max) {
    const span = max - min + 1;
    const limit = Math.floor(0x100000000 / span) * span;
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      const buf = new Uint32Array(1);
      for (;;) {
        crypto.getRandomValues(buf);
        if (buf[0] < limit) return min + (buf[0] % span);
      }
    }
    return min + Math.floor(Math.random() * span);
  }

  function toHex(bytes) {
    const out = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i].toString(16).padStart(2, "0");
    return out.join("");
  }

  function fromHex(hex) {
    const clean = String(hex).replace(/[^0-9a-fA-F]/g, "");
    if (clean.length === 0 || clean.length % 2 !== 0) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }

  function utf8Encode(str) {
    return new TextEncoder().encode(str);
  }

  function utf8Decode(bytes) {
    return new TextDecoder().decode(bytes);
  }

  function base64Encode(bytes) {
    let out = "";
    const len = bytes.length;
    let i = 0;
    for (; i + 2 < len; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
    }
    if (i < len) {
      const rem = len - i;
      const n = (bytes[i] << 16) | (rem === 2 ? bytes[i + 1] << 8 : 0);
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
      out += rem === 2 ? B64[(n >> 6) & 63] : "=";
      out += "=";
    }
    return out;
  }

  function base64Decode(str) {
    const clean = String(str).replace(/[^A-Za-z0-9+/=]/g, "");
    let pad = 0;
    if (clean.endsWith("=")) pad++;
    if (clean.endsWith("==")) pad++;

    const out = new Uint8Array(Math.floor((clean.length * 3) / 4) - pad);
    let p = 0;
    for (let i = 0; i < clean.length; i += 4) {
      const a = B64_LOOKUP[clean[i]] || 0;
      const b = B64_LOOKUP[clean[i + 1]] || 0;
      const c = B64_LOOKUP[clean[i + 2]] || 0;
      const d = B64_LOOKUP[clean[i + 3]] || 0;
      const v = (a << 18) | (b << 12) | (c << 6) | d;
      if (p < out.length) out[p++] = (v >> 16) & 255;
      if (p < out.length) out[p++] = (v >> 8) & 255;
      if (p < out.length) out[p++] = v & 255;
    }
    return out;
  }

  function xorBytes(bytes, key) {
    const out = new Uint8Array(bytes.length);
    const klen = key.length;
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ key[i % klen];
    return out;
  }

  function caesarBytes(bytes, shift) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = (bytes[i] + shift) & 255;
    return out;
  }

  function unCaesarBytes(bytes, shift) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = ((bytes[i] - shift) % 256 + 256) % 256;
    return out;
  }

  function reverseBytes(bytes) {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i];
    return out;
  }

  function checksum(bytes) {
    // polynomial hash kept well below 2^31 so it is identical on
    // double-based Luau and on 32-bit integer Lua builds alike
    let sig = 0;
    for (let i = 0; i < bytes.length; i++) sig = (sig * 131 + bytes[i]) % 1000003;
    return sig;
  }

  const PRESETS = {
    light: { xor: true, caesar: false, reverse: false, label: "Light" },
    standard: { xor: true, caesar: true, reverse: false, label: "Standard" },
    heavy: { xor: true, caesar: true, reverse: true, label: "Heavy" },
  };

  function layerList(layers) {
    const list = [];
    if (layers.xor) list.push("xor");
    if (layers.caesar) list.push("caesar");
    if (layers.reverse) list.push("reverse");
    list.push("chunk");
    list.push("base64");
    return list;
  }

  function makeBuildId() {
    const bytes = randomBytes(4);
    return toHex(bytes);
  }

  function encrypt(source, options) {
    options = options || {};
    const preset = options.preset || "heavy";
    let layers = options.layers;
    if (!layers) {
      layers = PRESETS[preset] || PRESETS.heavy;
      layers = { xor: layers.xor, caesar: layers.caesar, reverse: layers.reverse };
    }
    if (!layers.xor && !layers.caesar && !layers.reverse) {
      layers = { xor: true, caesar: false, reverse: false };
    }

    let key;
    if (options.key instanceof Uint8Array && options.key.length > 0) {
      key = options.key;
    } else if (typeof options.keyHex === "string" && options.keyHex.length > 0) {
      key = fromHex(options.keyHex);
      if (!key || key.length === 0) key = randomBytes(32);
    } else {
      key = randomBytes(32);
    }
    if (key.length > 64) key = key.subarray(0, 64);

    const shift = layers.caesar ? randomInt(1, 255) : 0;
    const original = utf8Encode(source);

    let data = original;
    if (layers.xor) data = xorBytes(data, key);
    if (layers.caesar) data = caesarBytes(data, shift);
    if (layers.reverse) data = reverseBytes(data);

    const sig = checksum(data);

    const chunkCount = Math.max(2, Math.min(7, Math.ceil(data.length / 12000) || 2));
    const chunks = splitChunks(data, chunkCount);
    const packed = chunks.map(function (chunk) {
      return base64Encode(chunk);
    });

    const order = packed.map(function (_, i) {
      return i + 1;
    });
    for (let i = order.length - 1; i > 0; i--) {
      const j = randomInt(0, i);
      const tmp = order[i];
      order[i] = order[j];
      order[j] = tmp;
    }

    const entries = order.map(function (idx) {
      return { index: idx, data: packed[idx - 1] };
    });

    const build = {
      buildId: makeBuildId(),
      key: key,
      keyHex: toHex(key),
      shift: shift,
      sig: sig,
      layers: layers,
      chunkCount: chunks.length,
      entries: entries,
      watermark: options.watermark !== false,
      createdAt: new Date().toISOString(),
    };

    build.lua = renderLua(build);
    build.selfTest = verifyRoundtrip(source, build);
    build.inputBytes = original.length;
    build.outputBytes = build.lua.length;
    build.layerNames = layerList(layers);
    return build;
  }

  function splitChunks(bytes, count) {
    const total = bytes.length;
    if (total === 0) return [bytes];
    const n = Math.max(1, Math.min(count, total));
    const base = Math.floor(total / n);
    let extra = total % n;
    const out = [];
    let offset = 0;
    for (let i = 0; i < n; i++) {
      let size = base + (extra > 0 ? 1 : 0);
      if (extra > 0) extra--;
      if (i === n - 1) size = total - offset;
      out.push(bytes.subarray(offset, offset + size));
      offset += size;
    }
    return out;
  }

  function renderLua(build) {
    const keyList = Array.from(build.key)
      .map(function (b) {
        return "0x" + b.toString(16).toUpperCase().padStart(2, "0");
      })
      .join(", ");

    const entryLines = build.entries
      .map(function (e) {
        return '    { ' + e.index + ', "' + e.data + '" },';
      })
      .join("\n");

    const header = build.watermark
      ? "--[[\n" +
        "    Wim Shield - protected build\n" +
        "    id  : " + build.buildId + "\n" +
        "    date: " + build.createdAt.slice(0, 19).replace("T", " ") + " UTC\n" +
        "    note: generated client-side, no source leaves the browser\n" +
        "]]\n"
      : "";

    return (
      header +
      "local K = { " + keyList + " }\n" +
      "local SHIFT = " + build.shift + "\n" +
      "local N = " + build.chunkCount + "\n" +
      "local SIG = " + build.sig + "\n" +
      "local REV = " + (build.layers.reverse ? "true" : "false") + "\n" +
      "local CAE = " + (build.layers.caesar ? "true" : "false") + "\n" +
      "local B64 = \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\"\n" +
      "local IDX = {}\n" +
      "for i = 1, #B64 do IDX[B64:sub(i, i)] = i - 1 end\n" +
      "\n" +
      "local function b64d(s)\n" +
      "    s = s:gsub(\"[^%w%+/=]\", \"\")\n" +
      "    local pad = 0\n" +
      "    if s:sub(-1) == \"=\" then pad = pad + 1 end\n" +
      "    if s:sub(-2, -2) == \"=\" then pad = pad + 1 end\n" +
      "    local out = {}\n" +
      "    for i = 1, #s, 4 do\n" +
      "        local a = IDX[s:sub(i, i)] or 0\n" +
      "        local b = IDX[s:sub(i + 1, i + 1)] or 0\n" +
      "        local c = IDX[s:sub(i + 2, i + 2)] or 0\n" +
      "        local d = IDX[s:sub(i + 3, i + 3)] or 0\n" +
      "        local v = a * 262144 + b * 4096 + c * 64 + d\n" +
      "        out[#out + 1] = string.char(math.floor(v / 65536) % 256)\n" +
      "        out[#out + 1] = string.char(math.floor(v / 256) % 256)\n" +
      "        out[#out + 1] = string.char(v % 256)\n" +
      "    end\n" +
      "    local r = table.concat(out)\n" +
      "    if pad > 0 then r = r:sub(1, #r - pad) end\n" +
      "    return r\n" +
      "end\n" +
      "\n" +
      "local function bxor(a, b)\n" +
      "    if bit32 and bit32.bxor then return bit32.bxor(a, b) end\n" +
      "    local r, p, x, y = 0, 1, a, b\n" +
      "    for _ = 1, 8 do\n" +
      "        if (x % 2) ~= (y % 2) then r = r + p end\n" +
      "        x = math.floor(x / 2)\n" +
      "        y = math.floor(y / 2)\n" +
      "        p = p * 2\n" +
      "    end\n" +
      "    return r\n" +
      "end\n" +
      "\n" +
      "local D = {\n" +
      entryLines + "\n" +
      "}\n" +
      "\n" +
      "local part = {}\n" +
      "for _, e in ipairs(D) do part[e[1]] = e[2] end\n" +
      "\n" +
      "local raw = {}\n" +
      "for i = 1, N do raw[#raw + 1] = b64d(part[i] or \"\") end\n" +
      "raw = table.concat(raw)\n" +
      "\n" +
      "local n = #raw\n" +
      "local bytes = {}\n" +
      "for i = 1, n do bytes[i] = string.byte(raw, i) end\n" +
      "\n" +
      "local sig = 0\n" +
      "for i = 1, n do sig = (sig * 131 + bytes[i]) % 1000003 end\n" +
      "if sig ~= SIG then\n" +
      "    return warn(\"[Wim Shield] build integrity check failed\")\n" +
      "end\n" +
      "\n" +
      "if REV then\n" +
      "    for i = 1, math.floor(n / 2) do\n" +
      "        local j = n - i + 1\n" +
      "        bytes[i], bytes[j] = bytes[j], bytes[i]\n" +
      "    end\n" +
      "end\n" +
      "\n" +
      "if CAE then\n" +
      "    for i = 1, n do bytes[i] = (bytes[i] - SHIFT) % 256 end\n" +
      "end\n" +
      "\n" +
      "do\n" +
      "    local klen = #K\n" +
      "    for i = 1, n do bytes[i] = bxor(bytes[i], K[((i - 1) % klen) + 1]) end\n" +
      "end\n" +
      "\n" +
      "local chars = {}\n" +
      "for i = 1, n do chars[i] = string.char(bytes[i]) end\n" +
      "local source = table.concat(chars)\n" +
      "\n" +
      "local chunk, err = loadstring(source)\n" +
      "if not chunk then chunk, err = load(source) end\n" +
      "if not chunk then return warn(\"[Wim Shield] load failed: \" .. tostring(err)) end\n" +
      "\n" +
      "return chunk()\n"
    );
  }

  function verifyRoundtrip(source, build) {
    const parts = [];
    build.entries.forEach(function (e) {
      parts[e.index - 1] = base64Decode(e.data);
    });
    let total = 0;
    parts.forEach(function (p) {
      total += p.length;
    });
    const joined = new Uint8Array(total);
    let off = 0;
    parts.forEach(function (p) {
      joined.set(p, off);
      off += p.length;
    });

    if (checksum(joined) !== build.sig) return false;

    let data = joined;
    if (build.layers.reverse) data = reverseBytes(data);
    if (build.layers.caesar) data = unCaesarBytes(data, build.shift);
    if (build.layers.xor) data = xorBytes(data, build.key);

    return utf8Decode(data) === source;
  }

  return {
    encrypt: encrypt,
    verifyRoundtrip: verifyRoundtrip,
    base64Encode: base64Encode,
    base64Decode: base64Decode,
    toHex: toHex,
    fromHex: fromHex,
    randomBytes: randomBytes,
    randomInt: randomInt,
    checksum: checksum,
    PRESETS: PRESETS,
    layerList: layerList,
  };
});
