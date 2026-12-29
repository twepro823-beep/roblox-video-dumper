#!/usr/bin/env python3
"""Roblox / Apex Video Dumper.

Scans Roblox's local `rbx-storage` cache inside Apex (`~/.local/share/apex/roblox/accounts/*/appData/rbx-storage`),
parses `RBXH` v2 cache entries, detects WebM/MP4/Ogg/session-encrypted media, parses WebM EBML metadata,
and dumps deduplicated media files with a JSON manifest.
"""

from __future__ import annotations

import argparse
import datetime
import glob
import hashlib
import json
import os
import pwd
import sqlite3
import struct
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

RBXH_MAGIC = b"RBXH"
RBXH_HEADER_SIZE = 37

WEBM_MAGIC = b"\x1a\x45\xdf\xa3"
OGG_MAGIC = b"OggS"
ENC_VIDEO_MAGIC = b"\x04\x9b\xdc\xc4\x3b\x6d\x12\xf2"

def get_real_user_home() -> Path:
    """Return the invoking user's home directory, respecting `SUDO_USER` when run under sudo."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    return Path.home()


DEFAULT_APEX_ACCOUNTS_GLOB = str(
    get_real_user_home() / ".local/share/apex/roblox/accounts/*/appData/rbx-storage"
)


@dataclass
class MediaInfo:
    """Metadata for a discovered cached media payload."""

    kind: str  # "webm", "mp4", "ogg", "encrypted_video"
    ext: str
    sha256: str
    size_bytes: int
    source_path: str
    account_id: str
    codec: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    duration_sec: Optional[float] = None


def parse_rbxh_payload(data: bytes) -> Optional[bytes]:
    """Extract the raw payload from an `RBXH` v2 cache blob, or return None if invalid."""
    if len(data) < RBXH_HEADER_SIZE or data[:4] != RBXH_MAGIC:
        return None
    payload_size = struct.unpack_from("<I", data, 25)[0]
    payload = data[RBXH_HEADER_SIZE:]
    if 0 < payload_size <= len(payload):
        return payload[:payload_size]
    return payload


def _read_ebml_vint(buf: bytes, pos: int, mask_first: bool = True) -> tuple[Optional[int], int]:
    """Read an EBML variable-size integer (VINT) starting at `pos`."""
    if pos >= len(buf):
        return None, pos
    first = buf[pos]
    if first == 0:
        return None, pos + 1
    length = 1
    mask = 0x80
    while length <= 8 and (first & mask) == 0:
        mask >>= 1
        length += 1
    if length > 8 or pos + length > len(buf):
        return None, pos + 1
    val = (first & (mask - 1)) if mask_first else first
    for i in range(1, length):
        val = (val << 8) | buf[pos + i]
    return val, pos + length


def parse_webm_metadata(payload: bytes, max_scan: int = 65536) -> dict[str, object]:
    """Best-effort pure-Python EBML/WebM parser for codec, resolution, and duration."""
    info: dict[str, object] = {}
    view = payload[:max_scan]
    if not view.startswith(WEBM_MAGIC):
        return info

    # Walk top-level/container EBML elements in the header region
    pos = 0
    timecode_scale = 1_000_000  # default 1ms in ns
    raw_duration: Optional[float] = None

    # Container IDs whose children we descend into:
    containers = {
        0x1A45DFA3,  # EBML
        0x18538067,  # Segment
        0x1549A966,  # Info
        0x1654AE6B,  # Tracks
        0xAE,        # TrackEntry
        0xE0,        # Video
    }

    limit = len(view)
    while pos < limit:
        elem_id, next_pos = _read_ebml_vint(view, pos, mask_first=False)
        if elem_id is None:
            break
        elem_size, data_pos = _read_ebml_vint(view, next_pos, mask_first=True)
        if elem_size is None:
            break

        if elem_id in containers:
            pos = data_pos
            continue

        end_pos = min(limit, data_pos + elem_size)
        val_bytes = view[data_pos:end_pos]

        if elem_id == 0x2AD7B1 and 1 <= len(val_bytes) <= 8:  # TimecodeScale
            timecode_scale = int.from_bytes(val_bytes, "big")
        elif elem_id == 0x4489:  # Duration (float32 or float64)
            if len(val_bytes) == 4:
                raw_duration = struct.unpack(">f", val_bytes)[0]
            elif len(val_bytes) == 8:
                raw_duration = struct.unpack(">d", val_bytes)[0]
        elif elem_id == 0x86 and val_bytes:  # CodecID
            codec_str = val_bytes.decode("ascii", errors="ignore").strip("\x00")
            if codec_str:
                info["codec"] = codec_str
        elif elem_id == 0xB0 and 1 <= len(val_bytes) <= 4:  # PixelWidth
            info["width"] = int.from_bytes(val_bytes, "big")
        elif elem_id == 0xBA and 1 <= len(val_bytes) <= 4:  # PixelHeight
            info["height"] = int.from_bytes(val_bytes, "big")
        elif elem_id in (0x1F43B675, 0x1C53BB6B):  # Cluster / Cues -> stop header scan
            break

        pos = data_pos + elem_size

    if raw_duration is not None and timecode_scale > 0:
        info["duration_sec"] = round((raw_duration * timecode_scale) / 1e9, 3)

    return info


def detect_media(payload: bytes) -> Optional[tuple[str, str]]:
    """Return `(kind, extension)` for supported media headers, or None."""
    if payload.startswith(WEBM_MAGIC):
        return ("webm", ".webm")
    if payload.startswith(OGG_MAGIC):
        return ("ogg", ".ogg")
    if len(payload) >= 12 and payload[4:8] == b"ftyp":
        return ("mp4", ".mp4")
    if payload.startswith(ENC_VIDEO_MAGIC):
        return ("encrypted_video", ".rbxenc")
    return None


def discover_storage_dirs(custom_dirs: Optional[list[str]] = None) -> list[Path]:
    """Return existing `rbx-storage` directories to scan."""
    if custom_dirs:
        return [Path(d).expanduser() for d in custom_dirs if Path(d).expanduser().is_dir()]
    pattern = str(get_real_user_home() / ".local/share/apex/roblox/accounts/*/appData/rbx-storage")
    return [Path(p) for p in sorted(glob.glob(pattern)) if Path(p).is_dir()]


def iter_cache_files(storage_dir: Path, min_size: int = 1024) -> Iterable[Path]:
    """Yield candidate cache files under `storage_dir`."""
    for root, _, files in os.walk(storage_dir):
        for name in files:
            path = Path(root) / name
            try:
                if path.stat().st_size >= min_size:
                    yield path
            except OSError:
                continue


def inspect_raw_blob(
    raw: bytes,
    source_path: str,
    account_id: str,
    include_audio: bool = False,
    include_encrypted: bool = False,
) -> Optional[tuple[MediaInfo, bytes]]:
    """Parse one raw RBXH blob and return `(MediaInfo, payload)` if it matches filters."""
    payload = parse_rbxh_payload(raw)
    if not payload:
        return None

    detected = detect_media(payload)
    if not detected:
        return None

    kind, ext = detected
    if kind == "ogg" and not include_audio:
        return None
    if kind == "encrypted_video" and not include_encrypted:
        return None

    sha = hashlib.sha256(payload).hexdigest()
    meta = parse_webm_metadata(payload) if kind == "webm" else {}

    info = MediaInfo(
        kind=kind,
        ext=ext,
        sha256=sha,
        size_bytes=len(payload),
        source_path=source_path,
        account_id=account_id,
        codec=meta.get("codec"),  # type: ignore[arg-type]
        width=meta.get("width"),  # type: ignore[arg-type]
        height=meta.get("height"),  # type: ignore[arg-type]
        duration_sec=meta.get("duration_sec"),  # type: ignore[arg-type]
    )
    return info, payload


def inspect_cache_file(
    path: Path,
    account_id: str,
    include_audio: bool = False,
    include_encrypted: bool = False,
) -> Optional[tuple[MediaInfo, bytes]]:
    """Parse one cache file and return `(MediaInfo, payload)` if it matches filters."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    return inspect_raw_blob(
        raw,
        source_path=str(path),
        account_id=account_id,
        include_audio=include_audio,
        include_encrypted=include_encrypted,
    )


def _discover_storage_dbs(storage_dir: Path) -> list[Path]:
    """Return existing `rbx-storage.db` files associated with `storage_dir`."""
    candidates = [
        storage_dir.parent / "files" / "appData" / "rbx-storage.db",
        storage_dir.parent / "rbx-storage.db",
    ]
    seen: set[Path] = set()
    dbs: list[Path] = []
    for c in candidates:
        if c.is_file() and c not in seen:
            seen.add(c)
            dbs.append(c)
    return dbs


def iter_db_blobs(db_path: Path) -> Iterable[tuple[str, bytes]]:
    """Yield `(source_label, raw_bytes)` for `RBXH` blobs in `rbx-storage.db`."""
    uri = f"file:{db_path}?immutable=1"
    try:
        con = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return
    try:
        rows = con.execute(
            "SELECT hex(id), content FROM files WHERE typeof(content)='blob' AND substr(content, 1, 4) = ?",
            (RBXH_MAGIC,),
        )
        for row_id, content in rows:
            if isinstance(content, (bytes, bytearray, memoryview)):
                yield f"{db_path}#{row_id}", bytes(content)
    except sqlite3.Error:
        return
    finally:
        con.close()


def _extract_account_id(storage_dir: Path) -> str:
    parts = storage_dir.parts
    if "accounts" in parts:
        idx = parts.index("accounts")
        if idx + 1 < len(parts):
            return parts[idx + 1][:12]
    return storage_dir.name


def dump_media(
    storage_dirs: list[Path],
    out_dir: Path,
    include_audio: bool = False,
    include_encrypted: bool = False,
    dry_run: bool = False,
    seen_hashes: Optional[set[str]] = None,
) -> tuple[list[MediaInfo], int]:
    """Scan `storage_dirs`, extract matching media, and return `(dumped_items, encrypted_skipped)`."""
    if seen_hashes is None:
        seen_hashes = set()

    if not dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)

    results: list[MediaInfo] = []
    encrypted_count = 0

    for sdir in storage_dirs:
        account_id = _extract_account_id(sdir)
        for path in iter_cache_files(sdir):
            # Count encrypted videos even when not dumping them
            if not include_encrypted:
                try:
                    with path.open("rb") as fp:
                        hdr = fp.read(RBXH_HEADER_SIZE + len(ENC_VIDEO_MAGIC))
                    if hdr[:4] == RBXH_MAGIC and hdr[RBXH_HEADER_SIZE:].startswith(ENC_VIDEO_MAGIC):
                        encrypted_count += 1
                        continue
                except OSError:
                    continue

            parsed = inspect_cache_file(
                path,
                account_id=account_id,
                include_audio=include_audio,
                include_encrypted=include_encrypted,
            )
            if not parsed:
                continue

            info, payload = parsed
            if info.sha256 in seen_hashes:
                continue
            seen_hashes.add(info.sha256)

            if not dry_run:
                sub = out_dir / info.kind
                sub.mkdir(parents=True, exist_ok=True)
                target = sub / f"{info.sha256[:16]}{info.ext}"
                if not target.exists():
                    target.write_bytes(payload)

            results.append(info)

        for db_path in _discover_storage_dbs(sdir):
            for src_label, raw in iter_db_blobs(db_path):
                if not include_encrypted and raw[RBXH_HEADER_SIZE:].startswith(ENC_VIDEO_MAGIC):
                    encrypted_count += 1
                    continue
                parsed = inspect_raw_blob(
                    raw,
                    source_path=src_label,
                    account_id=account_id,
                    include_audio=include_audio,
                    include_encrypted=include_encrypted,
                )
                if not parsed:
                    continue
                info, payload = parsed
                if info.sha256 in seen_hashes:
                    continue
                seen_hashes.add(info.sha256)
                if not dry_run:
                    sub = out_dir / info.kind
                    sub.mkdir(parents=True, exist_ok=True)
                    target = sub / f"{info.sha256[:16]}{info.ext}"
                    if not target.exists():
                        target.write_bytes(payload)
                results.append(info)

    if not dry_run and results:
        manifest_path = out_dir / "manifest.json"
        existing: list[dict[str, object]] = []
        if manifest_path.exists():
            try:
                existing = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                existing = []
        existing_hashes = {item.get("sha256") for item in existing if isinstance(item, dict)}
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        for item in results:
            if item.sha256 not in existing_hashes:
                entry = asdict(item)
                entry["dumped_at"] = now_iso
                existing.append(entry)
        manifest_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")

    return results, encrypted_count


def format_size(num_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num_bytes < 1024 or unit == "GB":
            return f"{num_bytes:.1f} {unit}" if unit != "B" else f"{num_bytes} B"
        num_bytes /= 1024  # type: ignore[assignment]
    return f"{num_bytes} B"


def print_summary(items: list[MediaInfo], encrypted_skipped: int, dry_run: bool) -> None:
    if items:
        action = "Found" if dry_run else "Dumped"
        print(f"{action} {len(items)} media file(s):")
        for item in items:
            res = f"{item.width}x{item.height}" if item.width and item.height else "-"
            dur = f"{item.duration_sec}s" if item.duration_sec is not None else "-"
            codec = item.codec or "-"
            print(
                f"  [{item.kind:15s}] {item.sha256[:16]}{item.ext} | "
                f"{format_size(item.size_bytes):>9s} | {res:>9s} | {dur:>7s} | {codec} | acc={item.account_id}"
            )
    else:
        print("No new unencrypted videos found.")

    if encrypted_skipped:
        print(
            f"Note: {encrypted_skipped} session-encrypted video segment(s) detected in cache "
            "(use --include-encrypted to export raw .rbxenc blobs, and run video_dumper_companion.luau "
            "in Apex to log asset IDs + session keys)."
        )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Dump cached Roblox videos from Apex's rbx-storage directory."
    )
    parser.add_argument(
        "-o", "--out",
        default="./dumped_videos",
        help="Output directory for dumped media and manifest.json (default: ./dumped_videos)",
    )
    parser.add_argument(
        "-d", "--dir",
        action="append",
        dest="dirs",
        help="Custom rbx-storage directory (can be passed multiple times). Defaults to Apex accounts.",
    )
    parser.add_argument("--audio", action="store_true", help="Also dump Ogg audio files.")
    parser.add_argument(
        "--include-encrypted",
        action="store_true",
        help="Also dump raw session-encrypted video blobs (.rbxenc).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect and report without writing files.",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuously watch rbx-storage and dump new videos as they appear.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds for --watch mode (default: 1.0).",
    )

    args = parser.parse_args(argv)
    storage_dirs = discover_storage_dirs(args.dirs)
    if not storage_dirs:
        print("No rbx-storage directories found.", file=sys.stderr)
        return 1

    out_dir = Path(args.out).expanduser()
    seen: set[str] = set()

    items, enc_count = dump_media(
        storage_dirs,
        out_dir=out_dir,
        include_audio=args.audio,
        include_encrypted=args.include_encrypted,
        dry_run=args.dry_run,
        seen_hashes=seen,
    )
    print_summary(items, enc_count, args.dry_run)

    if not args.watch:
        return 0

    print(f"Watching {len(storage_dirs)} rbx-storage directory(ies) (Ctrl+C to stop)...")
    try:
        while True:
            time.sleep(max(0.2, args.interval))
            new_items, _ = dump_media(
                storage_dirs,
                out_dir=out_dir,
                include_audio=args.audio,
                include_encrypted=args.include_encrypted,
                dry_run=args.dry_run,
                seen_hashes=seen,
            )
            if new_items:
                print_summary(new_items, 0, args.dry_run)
    except KeyboardInterrupt:
        print("\nStopped watching.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
