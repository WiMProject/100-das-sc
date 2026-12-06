# 100 Days at Sea — Wim Hub

Script hub untuk **100 Days at Sea**. Semua fitur berjalan client-side.

## Load

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/WiMProject/100-das-sc/main/dist/main.lua"))()
```

Tekan **RightShift** di dalam game untuk buka/tutup window.

## Fitur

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
└── dist/
    └── main.lua       # loader build (encrypted payload)
```

`dist/main.lua` adalah satu file — decryptor + payload terenkripsi di dalamnya. Cukup satu baris `loadstring` di atas untuk jalan.

> Source plain sengaja tidak dipublikasikan.

## Requirements

- Game **100 Days at Sea**
- Executor dengan `loadstring`, `HttpGet`, dan `bit32`

---

*Wim Project*
