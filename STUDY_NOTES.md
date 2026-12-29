# Roblox / Apex Video Cache & Encrypted Asset Study Notes

## 1. Apex Storage & Workspace Locations

- **Account `rbx-storage` cache**:
  `/home/methaw/.local/share/apex/roblox/accounts/44f9d6987c132dd4cf79c7fcb99f580e/appData/rbx-storage` (4,383 cached `RBXH` v2 files observed)
- **Video decoder stats**:
  `/home/methaw/.local/share/apex/roblox/accounts/44f9d6987c132dd4cf79c7fcb99f580e/appData/videos/stats`
  - Observed codec entry: `RV_CODEC_ID_VP9` (`DecodeTimeUs: 4667`, `Rebuffering: 0`)
- **Apex workspace**:
  `/home/methaw/.local/share/apex/workspace/`
  - `start_concert_and_hook_keys.luau`
  - `video_dumper_companion.luau`
  - `test_encrypted_asset.luau`
  - `[❄️] Travis Scott Apresenta_ Astronômico V3.rbxl`
  - `Casa na Árvore Noturna.rbxl`

---

## 2. `RBXH` v2 Cache Structure & Dumper Output

From `/home/methaw/roblox-video-dumper/rbx_dumper.py`:
- Each cached entry in `rbx-storage` starts with a **37-byte `RBXH` v2 header** (`RBXH\x02...`), with the little-endian `uint32` payload size at byte offset `25..29`.
- Detected payload signatures:
  - **WebM** (`.webm`): `\x1a\x45\xdf\xa3` (EBML header)
  - **Ogg** (`.ogg`): `OggS`
  - **MP4** (`.mp4`): `ftyp` at offset 4
  - **Encrypted video blobs** (`.rbxenc`): `\x04\x9b\xdc\xc4\x3b\x6d\x12\xf2`

### Extracted Media Summary (`/home/methaw/roblox-video-dumper/dumped_videos/`)
Indexed in `/home/methaw/roblox-video-dumper/dumped_videos/manifest.json`:
- **Unencrypted WebM**: `webm/84af3f7a1ccd8a58.webm` (`2.2 MB`, `384x216`, `64.466s`, `A_OPUS`)
- **Ogg audio**: 36 `.ogg` files in `ogg/`
- **Encrypted video blobs**: `.rbxenc` files in `encrypted_video/` (49 from the initial dump + `5acabb024f883c90.rbxenc` at `4,405,920` bytes / `4.2 MB` from `place_id: 8967359816`)

---

## 3. Session-Encrypted Video Flow (`place_id: 6656109940` Concert Logs)

Observed in `start_concert_and_hook_keys.luau` and the captured session log:
1. Client disables `Players.LocalPlayer.PlayerScripts.RequestVideos` and hooks `ContentProvider.RegisterSessionEncryptedAsset`.
2. Client fires `PreloadVideosEvent:FireServer("720", "30")` and later `RequestUpcomingVideoEvent:FireServer(activeFrame.Video, "720", "30")`.
3. Server responds via `PreloadVideosEvent` (list of `{ ID, key, length }`) and `ReceivedNextVideoIdEvent` (`{ ID, key }`) for 42+ segments (`6796756459` through `6831122097`), ending with `payload = check`.
4. Each captured `key_b64` decoded to **92 bytes**, containing a 64-byte block, a 12-byte `*niqueNumber` marker/counter (`UniqueNumber` / `WniqueNumber` / `XniqueNumber` / `uniqueNumber`), and a 16-byte trailing block.
5. Client registers each segment via `ContentProvider:RegisterSessionEncryptedAsset("rbxassetid://" .. ID, key)` and crossfades between `VideoFrame0` and `VideoFrame1`.

---

## 4. `RegisterEncryptedAsset` In-Client Test (`place_id: 8967359816`)

Tested in the live Apex client (`Methalistic_000`, `client_id: 2ba6c3cbb342c509`, `game_generation: 5`) using `/home/methaw/.local/share/apex/workspace/test_encrypted_asset.luau`:
- Registered `"rbxassetid://9119119512"` with the 64-character hex key (`32` bytes) via `ContentProvider:RegisterEncryptedAsset(assetId, key)` (`ok = true`).
- `ContentProvider:ListEncryptedAssets()` returned 8 registered asset IDs:
  1. `9119119512`
  2. `9180825729`
  3. `9180826081`
  4. `9048145725`
  5. `9180825900`
  6. `9048140297`
  7. `9048143683`
  8. `9180825461`
- Created `PlayerGui.EncryptedVideoTestGui.TestVideo` (`VideoFrame`) and confirmed playback in-client:
  - `IsLoaded = true`
  - `TimeLength = 42.480`
  - `Resolution = 640x360`
  - `Playing = true`

---

## 5. `.rbxenc` Encrypted File & Key Observations

### File Header & Size Characteristics
- **Constant 8-byte prefix**: Every `.rbxenc` payload (both the 49 concert segments and `5acabb024f883c90.rbxenc`) begins with `04 9b dc c4 3b 6d 12 f2`.
- **Payload bytes after offset 8**: Across the first 64 bytes of the dumped `.rbxenc` files, only offsets `0..7` are constant; offsets `8..63` vary across every file.
- **File size alignment (`mod 16`)**:
  - `5acabb024f883c90.rbxenc` (cached during the `place_id: 8967359816` session, `mtime: 2026-12-28 18:15:27`) has payload size `4,405,920` bytes (`len % 16 == 0`, `(len - 8) % 16 == 8`).
  - Concert `.rbxenc` payloads from `place_id: 6656109940` are not 16-byte aligned (observed `len % 16` values include `14`, `13`, `7`, `6`, `8`, `2`, `4`).

### Key Formats Observed
- **`RegisterSessionEncryptedAsset` (`place_id: 6656109940`)**:
  - `key_b64` decodes to **92 bytes**: a 64-byte leading block, a 12-byte `*niqueNumber` marker/counter (`UniqueNumber` / `WniqueNumber` / `XniqueNumber` / `uniqueNumber`), and a 16-byte trailing block.
- **`RegisterEncryptedAsset` (`place_id: 8967359816`)**:
  - Takes a **64-character hex string** (`32` bytes), e.g. `05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5` for `rbxassetid://9119119512`.

### Standard Cipher Checks on `5acabb024f883c90.rbxenc`
- Testing standard OpenSSL `libcrypto` modes (`AES-256-CBC`, `AES-256-CTR`, `AES-256-ECB`, `AES-128-CBC`, `AES-128-CTR`, `AES-256-GCM`, and `ChaCha20`) at offsets `0`, `8`, `12`, `16`, `20`, `24`, `32` with the 32-byte hex key and candidate header/trailer IVs/nonces did not yield a WebM EBML header (`\x1a\x45\xdf\xa3`).
- Inside the live Roblox client, `VideoFrame` decodes and plays the registered asset normally once `ContentProvider:RegisterEncryptedAsset` is called.

### Static RE of the on-disk reader (libroblox.so, build 2.750.2046) — 2026-12-28

Asset-fetch reader found at `0x4b82fae` (key lookup `0x4b83d64` hex-decodes the
registered 64-char hex key string, len must be `0x40`, into 32 raw bytes).
Confirmed framing of `.rbxenc` payloads:

- `0..8`   : constant magic `04 9b dc c4 3b 6d 12 f2` (never compared in the reader; dispatch is by stream type)
- `8..32`  : 24-byte header. `hdr[0:16]` = HChaCha20 nonce (subkey = HChaCha20(key, hdr[0:16]), `0x4ba0ccb` stores words 0-3+12-15); `hdr[16:24]` copied to decrypt-state `+0x24`, state `+0x20` dword initialized to block counter `1`, `+0x2c` qword zeroed (init `0x4ba08b1`)
- `32..`   : chunks of ≤273 bytes (`0x111`): 1-byte encrypted flag + ≤256-byte ciphertext + 16-byte tag.
  Chunk decryptor `0x4ba097e`: Poly1305 (init `0x41b531d`, update `0x41b539e`, final `0x41b53ab`)
  over aad (empty from this caller) ‖ 64-byte flag block (keystream block with byte 0 restored to the
  on-disk flag byte) ‖ ciphertext ‖ padding ‖ u64le(aadlen) ‖ u64le(ctlen+64); tag compared
  constant-time. Reader stops when decrypted flag byte == 3. Block counter at state+0x20 is
  incremented by 1 (u32) after each chunk.

Session-key blobs (`RegisterSessionEncryptedAsset`): `ct(64) ‖ nonce(12) ‖ tag(16)` AES-GCM-style
(unwrap `0x446bae6`/`0x446b974`, encrypt `0x446f16f`, decrypt `0x446f33e`, CLMUL GHASH); nonce is the
12-byte template `"UniqueNumber"` with a per-session counter added to its low byte (explains the
observed `?niqueNumber` variants). Plaintext is the 64-char hex key text. Unwrapping requires the
per-session state key (PreAuthKey handshake), not available offline.

Live re-test (2026-12-29, native Apex MCP after fixing the MCP `resultType` protocol mismatch with
`~/.local/bin/apex-mcp-shim.py`): on client `873ef4d939b57655` (place 8967359816, generation 3),
`RegisterEncryptedAsset("rbxassetid://9119119512", 05e64e…63c5)` + `VideoFrame` playback succeeds
(`IsLoaded=true`, `TimeLength=42.480`, 640x360, `Playing=true`), while registering an all-zero key for
the same asset makes `IsLoaded=false` — so the captured hex key really is the decryption key for this
asset. No decrypted temp/cache file appears on disk during playback (stream is in-memory; cache blobs
are served from `rbx-storage.db`), and no raw process-memory/ChaCha API exists in the Luau environment
(`crypt` = AES/base64/hash/hmac/lz4/zstd only, 477 executor globals probed, no memory-read function).

Not yet confirmed: exact counter/nonce layout inside the crypto-provider vtable stream functions
(slots `*0x8`/`*0x18` of the object at `0x73aabf8`, selected at `0x2086242` by CPU features).
Standard XChaCha20-Poly1305 / original-ChaCha20-Poly1305 layouts (subkey variants × nonce12 variants ×
counters 0..20 × 8/12/20 rounds) and per-chunk AES-GCM do **not** produce the EBML magic for
`5acabb024f883c90.rbxenc` with key `05e64e…63c5`, nor for the other six `.rbxenc` files cached in the
same session — the file↔asset-ID mapping for that key is also unverified (8 assets were registered;
only one key captured). `decrypt_rbxenc.py` implements the framing above with tag+EBML verification
and refuses to emit unverified output. Next step: dump the decrypted stream (or the vtable
functions' counter behaviour) from a live client, or disassemble the `0x41b40d1` ChaCha20 stream
implementation and its caller in the vtable.

---

## 6. How to Dump & Inspect These Assets Yourself

### 1. Inspect Your Apex Cache (`rbx-storage`)
Run a dry-run scan to see all cached WebM, MP4, Ogg, and `.rbxenc` files across your Apex accounts without writing anything to disk:
```bash
python3 /home/methaw/roblox-video-dumper/rbx_dumper.py --dry-run --include-encrypted --audio
```

To point at a specific account's `rbx-storage` directory manually:
```bash
python3 /home/methaw/roblox-video-dumper/rbx_dumper.py -d ~/.local/share/apex/roblox/accounts/<account_hash>/appData/rbx-storage --dry-run
```

### 2. Dump Playable Media (`.webm`, `.mp4`, `.ogg`) and Raw `.rbxenc` Blobs
- **Unencrypted videos only**:
  ```bash
  python3 /home/methaw/roblox-video-dumper/rbx_dumper.py -o ./dumped_videos
  ```
- **Include Ogg audio and raw `.rbxenc` blobs**:
  ```bash
  python3 /home/methaw/roblox-video-dumper/rbx_dumper.py --audio --include-encrypted -o ./dumped_videos
  ```
  This writes deduplicated files into `./dumped_videos/{webm,mp4,ogg,encrypted_video}/` and updates `./dumped_videos/manifest.json` with SHA-256 hashes, source paths, and WebM metadata (codec, resolution, duration).

### 3. Watch `rbx-storage` Live While Playing
Start watch mode before triggering videos in-game so new cache entries are dumped as soon as they are written:
```bash
python3 /home/methaw/roblox-video-dumper/rbx_dumper.py --watch --audio --include-encrypted -o ./dumped_videos
```

### 4. Log `VideoFrame` & Encrypted Asset Registrations in Apex
- Run `/home/methaw/.local/share/apex/workspace/video_dumper_companion.luau` in Apex while in-game to:
  - Scan existing `VideoFrame` instances and watch new/updated `Video` properties.
  - Record `RegisterSessionEncryptedAsset` calls and write `video_dumper_log.json` in your Apex workspace.
- To check which assets are currently registered via `RegisterEncryptedAsset` and test in-client `VideoFrame` playback with a key, adapt `/home/methaw/.local/share/apex/workspace/test_encrypted_asset.luau` (`ContentProvider:RegisterEncryptedAsset(assetId, key)` + `ContentProvider:ListEncryptedAssets()`).

### 5. Play Extracted Unencrypted Files Locally
Play any dumped `.webm` or `.ogg` file directly with VLC:
```bash
vlc /home/methaw/roblox-video-dumper/dumped_videos/webm/84af3f7a1ccd8a58.webm
```

---

## `PreAuthKey` Lifecycle & Live-Decrypt Pipeline (`libroblox.so` `2.750.2046`)

1. **Key Derivation (`0x446bdc4`)**:
   - During session join/handshake, `0x446bdc4` takes the handshake buffer (`rcx`, len `r8 >= 0x21` or `0x10`), calls `0x4473452` (HKDF-Extract), loads `"PreAuthKey"` (`0x59a152` at `0x446bf05`), and calls `0x4472c6a` (HKDF-Expand).
   - `0x6d8ec8e` (`0x446bf86`) populates the session-key struct stored at `+0x278` of the client/session object (`0x4b759fe`):
     - `+0x28` (`u8`): key-slot selector (`!= 0` -> `+0x40`, `== 0` -> `+0x60`)
     - `+0x2a`, `+0x2b` (`u8`): both `0` when valid
     - `+0x40`, `+0x60`: two 32-byte ChaCha20-Poly1305 keys.
2. **Session-Key Unwrap & `.rbxenc` Decryption**:
   - `ContentProvider:RegisterSessionEncryptedAsset` (`0x4e9132`) -> `0x4b759b0` -> `0x446bae6` -> `0x446b974` -> `0x446f33e` (RFC 8439 ChaCha20-Poly1305 decrypt of `ct(64) || nonce(12) || tag(16)`, `aad = NULL`).
   - Output is the 64-char ASCII hex key stored in `ContentProvider`'s encrypted-asset map.
   - On `.rbxenc` read (`0x4b83194`/`0x4b83234`), `0x4b83d64` validates `len == 0x40` and hex-decodes to 32 raw bytes, then `0x4b837bf` calls `0x4ba08b1` (HChaCha20 + `<=273`-byte Poly1305 chunks).
3. **`PR_SET_DUMPABLE=0` Bypass & Live Capture**:
   - `libroblox.so` calls `prctl@plt` (`0x6e20c30`) at `0x2c6bd42`, `0x2c6be71`, `0x2c6bfe1` with `PR_SET_DUMPABLE` (`4`), `0`, blocking `process_vm_readv` for uid `1000`.
   - Launch with `LD_PRELOAD=/home/methaw/roblox-video-dumper/libdumpable_shim.so` (built from `dumpable_shim.c`), then run:
     ```bash
     python3 /home/methaw/roblox-video-dumper/live_decrypt.py \
       --log ~/.local/share/apex/workspace/video_dumper_log.json \
       -o /home/methaw/roblox-video-dumper/dumped_videos/concert_baked.webm
     ```
     `live_decrypt.py` scans `Main`'s `rw-p` regions via `process_vm_readv`, verifies candidate 32-byte `PreAuthKey`s against any captured 92-byte `key_b64` via `libcrypto.so.3` (`EVP_chacha20_poly1305`), dumps `.rbxenc` blobs via `rbx_dumper.py`, matches each segment by chunk-0 Poly1305 tag, and bakes them in order with `bake_segments.py`.


