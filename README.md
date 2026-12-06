# 100 Days at Sea — Wim Hub

Script hub untuk **100 Days at Sea** + **Wim Shield**, tool web untuk protect script Lua/Luau.

## Load script

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/WiMProject/100-das-sc/main/dist/main.lua"))()
```

Tekan **RightShift** di dalam game untuk buka/tutup window.

## Wim Shield — Lua Protector

Web app static, jalan 100% di browser: **https://wimproject.github.io/100-das-sc/**

- Paste script atau drop file `.lua`
- Pilih preset **Light / Standard / Heavy / Custom** (XOR · Caesar · Reverse · chunk split · base64)
- Key acak 32 byte per build, bisa dikunci untuk reuse
- Output: satu file Lua self-contained + tombol copy/download
- Integrity signature: payload yang diubah manual nolak jalan
- Stub punya fallback XOR murni, jadi tetap jalan di executor tanpa `bit32`

Tidak ada server, tidak ada akun, tidak ada upload. Source script kamu tidak pernah keluar dari tab browser.

> Ini deterrence client-side, setara tool sejenis: menaikkan biaya copy-paste, bukan membuat kode mustahil dibaca. Logika sensitif tetap di server.

## Fitur hub

| Tab | Isi |
| --- | --- |
| Teleport | Creature, chest, bonfire, merchant, fisherman, player, station |
| Bring | Tarik item ke sekitar kamu, atau langsung ke grinder / bonfire |
| Combat | Click-kill, auto-kill, instant interact |
| ESP | Item, chest, dan player highlight |
| Misc | Walkspeed, fly, walk on water, no knockback, no AFK |
| Farm | Auto collect, auto kill, auto process |
| Config | Theme, simpan / load config |
| Diag | Snapshot server dan object yang terdeteksi |

## Struktur

```
100-DAS-sc/
├── README.md
├── docs/              # Wim Shield web app (GitHub Pages)
│   ├── index.html
│   ├── style.css
│   ├── crypto.js      # encryptor + stub generator
│   ├── app.js
│   └── favicon.svg
└── dist/
    └── main.lua       # loader build (encrypted payload)
```

`dist/main.lua` dibuat dari source asli lewat `crypto.js` (preset Heavy). Source plain sengaja tidak dipublikasikan.

## Deploy web app

GitHub Pages: **Settings → Pages → Source: Deploy from a branch → `main` / `docs` → Save**.

## Requirements

- Game **100 Days at Sea**
- Executor dengan `loadstring`, `HttpGet` (Luau)
- Browser modern untuk web app

---

*Wim Project*
