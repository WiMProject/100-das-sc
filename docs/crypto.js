/*!
 * Wim Shield v2 — Compact Lua Protector
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.WimCrypt = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function randomBytes(n) {
    const out = new Uint8Array(n);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) crypto.getRandomValues(out);
    else for (let i = 0; i < n; i++) out[i] = Math.floor(Math.random() * 256);
    return out;
  }

  function randomInt(min, max) {
    const span = max - min + 1;
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      const buf = new Uint32Array(1);
      for (;;) { crypto.getRandomValues(buf); if (buf[0] < (0x100000000 / span) * span) return min + (buf[0] % span); }
    }
    return min + Math.floor(Math.random() * span);
  }

  function toHex(b) { return Array.from(b).map(x => x.toString(16).padStart(2, "0")).join(""); }

  function fromHex(s) {
    const c = String(s).replace(/[^0-9a-fA-F]/g, "");
    if (c.length === 0 || c.length % 2) return null;
    const out = new Uint8Array(c.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16);
    return out;
  }

  function base64Encode(b) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < b.length; i += chunk) {
      bin += String.fromCharCode.apply(null, b.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function base64Decode(s) {
    const clean = String(s).replace(/[^A-Za-z0-9+/=]/g, "");
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function xorBytes(d, k) {
    const o = new Uint8Array(d.length);
    const L = k.length;
    for (let i = 0; i < d.length; i++) o[i] = d[i] ^ k[i % L];
    return o;
  }

  function caesarEncrypt(d, s) { return d.map(x => (x + s) & 255); }
  function caesarDecrypt(d, s) { return d.map(x => ((x - s) & 255)); }

  function reverseBytes(d) {
    const o = new Uint8Array(d.length);
    for (let i = 0; i < d.length; i++) o[i] = d[d.length - 1 - i];
    return o;
  }

  function checksum(d) { let s = 0; for (let i = 0; i < d.length; i++) s = ((s * 31 + d[i]) % 1000003) | 0; return s; }

  function chunkString(s, n) {
    const len = s.length, base = Math.floor(len / n), out = [];
    let off = 0, rem = len % n;
    for (let i = 0; i < n; i++) {
      const sz = base + (rem > 0 ? 1 : 0), r = s.slice(off, off + sz);
      out.push(r); off += sz; if (rem > 0) rem--;
    }
    return out;
  }

  const PRESETS = {
    light: { xor: true, caesar: false, reverse: false },
    standard: { xor: true, caesar: true, reverse: false },
    heavy: { xor: true, caesar: true, reverse: true },
  };

  function layerList(l) {
    const r = [];
    if (l.xor) r.push("xor");
    if (l.caesar) r.push("caesar");
    if (l.reverse) r.push("reverse");
    r.push("chunk"); r.push("base64");
    return r;
  }

  function encrypt(source, opts) {
    opts = opts || {};
    let layers = opts.layers || PRESETS[opts.preset || "heavy"];
    if (!layers) layers = PRESETS.heavy;
    layers = { xor: !!layers.xor, caesar: !!layers.caesar, reverse: !!layers.reverse };

    const key = opts.keyHex ? fromHex(opts.keyHex) || randomBytes(32) : randomBytes(32);
    const shift = layers.caesar ? randomInt(1, 254) : 0;

    const plain = new TextEncoder().encode(source);
    let data = plain.slice();
    if (layers.xor) data = xorBytes(data, key);
    if (layers.caesar) data = caesarEncrypt(data, shift);
    if (layers.reverse) data = reverseBytes(data);

    const sig = checksum(data);
    const b64 = base64Encode(data);
    
    const nChunks = Math.max(2, Math.min(7, Math.ceil(b64.length / 500)));
    const chunks = chunkString(b64, nChunks);
    const order = [];
    for (let i = 0; i < chunks.length; i++) order.push(i + 1);
    // No shuffling - chunks stored in order

    const buildId = "a" + toHex(randomBytes(4));
    const lua = renderLua({ buildId, entries: chunks, order, keyHex: toHex(key), shift, sig, layers });
    const selfTest = verifyRoundtrip(source, lua);

    return { buildId, lua, selfTest, keyHex: toHex(key), shift, sig, layers, layerNames: layerList(layers), inputBytes: plain.length, outputBytes: lua.length };
  }

  function renderLua(build) {
    const layers = build.layers;
    const L = [];
    const push = (s) => L.push(s);

    push("--[[");
    push("  Wim Shield - protected build");
    push("  id: " + build.buildId);
    push("  layers: " + layerList(layers).join(" / "));
    push("]]");
    push("");

    push("local D = {");
    for (let i = 0; i < build.entries.length; i++) {
      push("    [" + (i + 1) + "] = [=[" + build.entries[i] + "]=],");
    }
    push("}");
    push("");

    push("local SIG = " + build.sig);
    push("local KEY = '" + build.keyHex + "'");
    push("local SHIFT = " + (layers.caesar ? build.shift : 0));
    push("local REVERSE = " + (layers.reverse ? "true" : "false"));
    push("");
    push("local ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'");
    push("");

    push("local function unb64(s)");
    push("    local map = {}");
    push("    for i = 1, #ALPHA do");
    push("        map[ALPHA:sub(i, i)] = i - 1");
    push("    end");
    push("    local pad = 0");
    push("    if s:sub(-2) == '==' then");
    push("        pad = 2");
    push("    elseif s:sub(-1) == '=' then");
    push("        pad = 1");
    push("    end");
    push("    local out = {}");
    push("    for i = 1, #s, 4 do");
    push("        local a = map[s:sub(i, i)] or 0");
    push("        local b = map[s:sub(i + 1, i + 1)] or 0");
    push("        local c = map[s:sub(i + 2, i + 2)] or 0");
    push("        local d = map[s:sub(i + 3, i + 3)] or 0");
    push("        local v = a * 262144 + b * 4096 + c * 64 + d");
    push("        out[#out + 1] = string.char(math.floor(v / 65536) % 256)");
    push("        out[#out + 1] = string.char(math.floor(v / 256) % 256)");
    push("        out[#out + 1] = string.char(v % 256)");
    push("    end");
    push("    return table.concat(out):sub(1, -1 - pad)");
    push("end");
    push("");

    push("local function bxor(a, b)");
    push("    if bit32 then");
    push("        return bit32.bxor(a, b)");
    push("    end");
    push("    local r, m = 0, 1");
    push("    while a > 0 or b > 0 do");
    push("        local x = a % 2");
    push("        local y = b % 2");
    push("        if x ~= y then");
    push("            r = r + m");
    push("        end");
    push("        a = math.floor(a / 2)");
    push("        b = math.floor(b / 2)");
    push("        m = m * 2");
    push("    end");
    push("    return r");
    push("end");
    push("");

    push("local function decode()");
    push("    local raw = unb64(table.concat(D))");
    push("    local n = #raw");
    push("    if n == 0 then");
    push("        return nil, 'empty payload'");
    push("    end");
    push("");
    push("    local b = {}");
    push("    for i = 1, n do");
    push("        b[i] = string.byte(raw, i)");
    push("    end");
    push("");
    push("    local sig = 0");
    push("    for i = 1, n do");
    push("        sig = (sig * 31 + b[i]) % 1000003");
    push("    end");
    push("    if sig ~= SIG then");
    push("        return nil, 'integrity check failed'");
    push("    end");
    push("");
    if (layers.reverse) {
      push("    for i = 1, math.floor(n / 2) do");
      push("        local j = n - i + 1");
      push("        b[i], b[j] = b[j], b[i]");
      push("    end");
      push("");
    }
    if (layers.caesar) {
      push("    for i = 1, n do");
      push("        b[i] = (b[i] - SHIFT) % 256");
      push("    end");
      push("");
    }
    if (layers.xor) {
      push("    local k = {}");
      push("    for i = 1, #KEY, 2 do");
      push("        k[#k + 1] = tonumber(KEY:sub(i, i + 1), 16)");
      push("    end");
      push("    local kn = #k");
      push("    for i = 1, n do");
      push("        b[i] = bxor(b[i], k[(i - 1) % kn + 1])");
      push("    end");
      push("");
    }
    push("    local out = {}");
    push("    for i = 1, n do");
    push("        out[i] = string.char(b[i])");
    push("    end");
    push("    return table.concat(out)");
    push("end");
    push("");

    push("local say = warn or print");
    push("local src, err = decode()");
    push("if not src then");
    push("    return say('[Wim Shield] ' .. tostring(err))");
    push("end");
    push("");
    push("local loader = loadstring or load");
    push("local fn = loader(src)");
    push("if not fn then");
    push("    return say('[Wim Shield] chunk failed to load')");
    push("end");
    push("return fn()");

    return L.join("\n") + "\n";
  }

  function verifyRoundtrip(original, luaStr) {
    const chunks = [];
    const dIdx = luaStr.indexOf("local D");
    if (dIdx === -1) return false;
    const open = luaStr.indexOf("{", dIdx);
    if (open === -1) return false;
    let braceCount = 1, pos = open + 1;
    while (pos < luaStr.length && braceCount) {
      if (luaStr[pos] === "{") braceCount++;
      if (luaStr[pos] === "}") braceCount--;
      pos++;
    }
    const Dblock = luaStr.slice(open + 1, pos - 1);

    // Parse chunks from [=[data]=] format - each chunk has format: [N] = [=[DATA]=]
    const re = /\[\s*(\d+)\s*\]\s*=\s*\[=/g;
    let m;
    while ((m = re.exec(Dblock)) !== null) {
      const start = m.index + m[0].length;
      // Skip the third [ in [=[
      let dataStart = start;
      if (Dblock[start] === "[") dataStart = start + 1;
      
      // Find ]=] closing marker
      let endIdx = Dblock.indexOf("]=]", dataStart);
      if (endIdx === -1) {
        endIdx = Dblock.indexOf("]", dataStart);
        if (endIdx === -1) continue;
      }
      const idx = parseInt(m[1], 10) - 1; // convert to 0-indexed
      const data = Dblock.slice(dataStart, endIdx).trim();
      if (idx >= 0 && data.length) chunks[idx] = data;
    }

    const blobB64 = chunks.join("");
    try {
      let data = base64Decode(blobB64);

      const sigMatch = luaStr.match(/local SIG = (\d+)/);
      if (!sigMatch) return false;
      if (checksum(data) !== parseInt(sigMatch[1], 10)) return false;

      if (/local REVERSE = true/.test(luaStr)) data = reverseBytes(data);

      const shiftMatch = luaStr.match(/local SHIFT = (\d+)/);
      if (!shiftMatch) return false;
      const shift = parseInt(shiftMatch[1], 10);
      if (shift > 0) data = caesarDecrypt(data, shift);

      if (/local KEY = '/.test(luaStr)) {
        const keyMatch = luaStr.match(/local KEY = '([0-9a-fA-F]+)'/);
        if (!keyMatch) return false;
        data = xorBytes(data, fromHex(keyMatch[1]));
      }

      const decoded = new TextDecoder("utf-8").decode(data);
      return decoded === original;
    } catch (e) { return false; }
  }

  return { encrypt, checksum, base64Encode, base64Decode, toHex, fromHex, randomBytes, randomInt, xorBytes, caesarEncrypt, caesarDecrypt, reverseBytes, layerList, PRESETS };
});