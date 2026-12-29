# Roblox / Apex Video Dumper

A zero-dependency Python CLI tool (plus an optional Apex Luau companion script) for discovering, inspecting, and dumping cached Roblox videos from Apex's `rbx-storage` directory.

## How Roblox Caches Videos in Apex

Apex stores each Roblox account's downloaded asset cache in:

```
~/.local/share/apex/roblox/accounts/<account_hash>/appData/rbx-storage/<xx>/<md5>
```

Each cached file begins with a **37-byte `RBXH` v2 header** (`RBXH\x02...`, with the little-endian payload size at offset `25..29`), followed by the raw asset bytes:

- **Unencrypted WebM videos** (`\x1a\x45\xdf\xa3` EBML header, `V_VP9` / `V_VP8`) — directly extractable as playable `.webm` files.
- **Ogg audio** (`OggS`) — extractable with `--audio`.
- **MP4** (`ftyp`) — extractable as `.mp4`.
- **Session-encrypted videos** (`\x04\x9b\xdc\xc4\x3b\x6d\x12\xf2`) — used by games that call `ContentProvider:RegisterSessionEncryptedAsset(url, key)` (such as the concert game `place_id: 6656109940`, which streams segmented 720p30 VP9 videos via `PreloadVideosEvent` / `ReceivedNextVideoIdEvent`).

## Usage

```bash
# Dry-run: inspect cached videos without writing files
python3 rbx_dumper.py --dry-run

# Dump all unencrypted WebM/MP4 videos into ./dumped_videos
python3 rbx_dumper.py -o ./dumped_videos

# Also dump Ogg audio files
python3 rbx_dumper.py --audio -o ./dumped_videos

# Also export raw session-encrypted video blobs (.rbxenc)
python3 rbx_dumper.py --include-encrypted -o ./dumped_videos

# Watch rbx-storage in real time while playing a game
python3 rbx_dumper.py --watch -o ./dumped_videos

# Scan a custom rbx-storage path
python3 rbx_dumper.py -d /path/to/rbx-storage
```

## Apex Luau Companion

`video_dumper_companion.luau` is saved in your Apex workspace (`~/.local/share/apex/workspace/video_dumper_companion.luau`). Running it in Apex:

1. Scans existing `VideoFrame` instances and listens for new/updated ones.
2. Hooks `ContentProvider.RegisterSessionEncryptedAsset` to capture asset IDs and base64-encoded session keys.
3. Writes `video_dumper_log.json` in your Apex workspace.

## Running Tests

```bash
python3 -m unittest discover -s . -p "test_*.py" -v
```
