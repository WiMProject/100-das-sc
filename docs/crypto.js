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
    let out = "--[[ Wim Shield - protected build\n  id: " + build.buildId + "\n]]\n";
    
    // Store chunks in their original order, with order info for obfuscation
    const chunks = [];
    for (let i = 0; i < build.entries.length; i++) {
      chunks.push("    [" + (i + 1) + "] = [=[" + build.entries[i] + "]=]");
    }
    out += "local D={ " + chunks.join(",\n") + " }\n";
    
    out += "local T={}\n";
    out += "for _,v in ipairs(D) do T[v[1]]=v[2] end\n";
    out += "local R='' for i=1," + build.entries.length + " do R=R..T[i] end\n";
    
    // B64 decoder function
    out += "local function B64D(s)local o={},i={},b='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'for j=1,64 do i[b:sub(j,j)]=j-1 end local l=#s local pad=0 if s:sub(l-1,l)=='=='then pad=2 elseif s:sub(l,l)=='='then pad=1 end local function c(v)return v%256 end for j=1,l,4 do local a=i[s:sub(j,j)]or 0 local b1=i[s:sub(j+1,j+1)]or 0 local c1=i[s:sub(j+2,j+2)]or 0 local d=i[s:sub(j+3,j+3)]or 0 local v=(a*262144)+(b1*4096)+(c1*64)+d o[#o+1]=string.char(c(v>>16))o[#o+1]=string.char(c(v>>8))o[#o+1]=string.char(c(v))end local r=table.concat(o)return r:sub(1,#r-pad)end\n";
    
    out += "local RAW=B64D(R)\n";
    out += "local Ln=#RAW local BYTES={}for i=1,Ln do BYTES[i]=string.byte(RAW,i)end\n";
    
    // XOR
    out += "do local K='" + build.keyHex + "' local KLEN=#K for i=1,Ln do BYTES[i]=(K:byte(((i-1)%%KLEN)+1)~BYTES[i])end end\n";
    
    // Caesar (comes before reverse in JS encrypt order)
    if (build.layers.caesar) {
      out += "for I=1,Ln do BYTES[I]=(BYTES[I]-(" + build.shift + "))%256 end\n";
    }
    
    // Reverse (comes last in JS encrypt order)
    if (build.layers.reverse) {
      out += "for I=1,math.floor(Ln/2)do local J=Ln-I+1 BYTES[I],BYTES[J]=BYTES[J],BYTES[I]end\n";
    }
    
    // Checksum
    out += "local SIG=" + build.sig + " local sig=0 for I=1,Ln do sig=(sig*31+BYTES[I])%1000003 end if sig~=SIG then return warn'integrity check failed'end\n";
    
    out += "local SRC='' for I=1,Ln do SRC=SRC..string.char(BYTES[I])end\n";
    out += "local CHUNK=loadstring(SRC)or load(SRC)\n";
    out += "if not CHUNK then return warn'load failed'end\n";
    out += "return CHUNK()\n";
    
    return out;
  }

  function verifyRoundtrip(original, luaStr) {
    const chunks = [];
    const dIdx = luaStr.indexOf("local D={");
    if (dIdx === -1) return false;
    const tIdx = luaStr.indexOf("local T={}", dIdx);
    if (tIdx === -1) return false;
    let braceCount = 1, pos = dIdx + "local D={".length;
    while (pos < luaStr.length && braceCount) {
      if (luaStr[pos] === "{") braceCount++;
      if (luaStr[pos] === "}") braceCount--;
      pos++;
    }
    const Dblock = luaStr.slice(dIdx + "local D={".length, pos - 1);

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
      const keyMatch = luaStr.match(/local K='([^']{64})'/);
      if (!keyMatch) return false;
      const key = fromHex(keyMatch[1]);

      // Reverse first (undo last transform in encrypt)
      if (luaStr.includes("for I=1,math.floor(Ln/2)")) {
        data = reverseBytes(data);
      }
      // Caesar (undo second transform)
      if (luaStr.includes("BYTES[I]=(BYTES[I]-")) {
        const sm = luaStr.match(/-\((\d+)\)/);
        if (!sm) return false;
        data = caesarDecrypt(data, parseInt(sm[1], 10));
      }
      // XOR last (undo first transform)
      data = xorBytes(data, key);

      const decoded = new TextDecoder("utf-8").decode(data);
      return decoded === original;
    } catch (e) { return false; }
  }

  return { encrypt, checksum, base64Encode, base64Decode, toHex, fromHex, randomBytes, randomInt, xorBytes, caesarEncrypt, caesarDecrypt, reverseBytes, layerList, PRESETS };
});