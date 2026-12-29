#!/usr/bin/env python3
"""Live PreAuthKey scanner and concert segment decryptor/baker.

Scans a dumpable Roblox `Main` process (`rw-p` regions via `process_vm_readv`)
for the 32-byte `PreAuthKey` verified against a 92-byte ChaCha20-Poly1305 `key_b64`
blob from `video_dumper_log.json`, dumps cached `.rbxenc` blobs via `rbx_dumper`,
matches each ordered segment by chunk-0 Poly1305 tag, and bakes them into one
combined `.webm` via `bake_segments`.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hmac
import os
import struct
import time
from pathlib import Path
from typing import Iterable, Optional, Sequence

from bake_segments import (
    _load_libcrypto,
    decrypt_and_bake,
    inspect_webm_streams,
    load_ordered_segments_from_log,
    unwrap_session_key,
)
from decrypt_rbxenc import CHUNK, MAGIC, chacha_block, hchacha, parse_key, poly1305
from rbx_dumper import RBXH_MAGIC, discover_storage_dirs, dump_media, get_real_user_home, parse_rbxh_payload

def get_default_log_path() -> Path:
    """Return default `video_dumper_log.json` path under the real user's home."""
    return get_real_user_home() / ".local/share/apex/workspace/video_dumper_log.json"


DEFAULT_LOG_PATH = get_default_log_path()
DEFAULT_DUMPED_DIR = Path("/home/methaw/roblox-video-dumper/dumped_videos")
_FAST_SCAN_PATH = Path(__file__).resolve().parent / "libfast_scan.so"
_FAST_SCAN_LIB = None


def _load_fast_scan():
    """Load `libfast_scan.so` if compiled, else return None."""
    global _FAST_SCAN_LIB
    if _FAST_SCAN_LIB is not None:
        return _FAST_SCAN_LIB
    if not _FAST_SCAN_PATH.is_file():
        return None
    lib = ctypes.CDLL(str(_FAST_SCAN_PATH))
    lib.scan_pre_auth_key.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.scan_pre_auth_key.restype = ctypes.c_int
    _FAST_SCAN_LIB = lib
    return lib


class _Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


_LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
_LIBC.process_vm_readv.argtypes = [
    ctypes.c_int,
    ctypes.POINTER(_Iovec),
    ctypes.c_ulong,
    ctypes.POINTER(_Iovec),
    ctypes.c_ulong,
    ctypes.c_ulong,
]
_LIBC.process_vm_readv.restype = ctypes.c_ssize_t


def find_main_pids() -> list[int]:
    """Return PIDs of running processes whose `/proc/<pid>/maps` or `comm` indicates `libroblox.so` / `Main`."""
    pids: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="ignore").strip()
            maps_path = Path(f"/proc/{pid}/maps")
            if maps_path.is_file():
                maps_txt = maps_path.read_text(encoding="utf-8", errors="ignore")
                if "libroblox.so" in maps_txt:
                    pids.append(pid)
                    continue
            if comm == "Main":
                pids.append(pid)
        except OSError:
            continue
    return pids


def iter_rw_regions(pid: int) -> Iterable[tuple[int, int]]:
    """Yield `(start, end)` addresses for `rw-p` anonymous/data regions in `/proc/<pid>/maps`."""
    maps_path = Path(f"/proc/{pid}/maps")
    for line in maps_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[1].startswith("rw-p"):
            continue
        start_s, end_s = parts[0].split("-", 1)
        start, end = int(start_s, 16), int(end_s, 16)
        if end > start:
            yield start, end


def read_process_memory(pid: int, addr: int, size: int) -> Optional[bytes]:
    """Read `size` bytes from `pid` at `addr` using `process_vm_readv`."""
    buf = ctypes.create_string_buffer(size)
    local = _Iovec(ctypes.addressof(buf), size)
    remote = _Iovec(addr, size)
    nread = _LIBC.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
    if nread <= 0:
        return None
    return buf.raw[:nread]


def scan_buffer_for_pre_auth_key(buf: bytes, key_blob_b64: str, step: int = 8) -> Optional[bytes]:
    """Scan `buf` at `step`-byte alignment for a 32-byte key that unwraps `key_blob_b64`."""
    raw = base64.b64decode(key_blob_b64, validate=True)
    if len(raw) != 92:
        raise ValueError(f"Expected 92-byte session blob, got {len(raw)}")
    ct, nonce, tag = raw[:64], raw[64:76], raw[76:92]

    fast = _load_fast_scan()
    if fast is not None:
        out_key = ctypes.create_string_buffer(32)
        rc = fast.scan_pre_auth_key(buf, len(buf), ct, nonce, tag, step, out_key)
        if rc == 1:
            return out_key.raw
        if rc == 0:
            return None

    lib = _load_libcrypto()
    cipher = lib.EVP_chacha20_poly1305()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")

    out = ctypes.create_string_buffer(64)
    outlen = ctypes.c_int(0)
    finlen = ctypes.c_int(0)
    zero32 = b"\x00" * 32
    mv = memoryview(buf)
    limit = len(buf) - 32

    try:
        for off in range(0, limit + 1, step):
            cand = bytes(mv[off : off + 32])
            if cand == zero32:
                continue
            if lib.EVP_DecryptInit_ex(ctx, cipher, None, cand, nonce) != 1:
                continue
            if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outlen), ct, 64) != 1:
                continue
            if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag) != 1:
                continue
            if lib.EVP_DecryptFinal_ex(ctx, ctypes.addressof(out) + outlen.value, ctypes.byref(finlen)) == 1:
                return cand
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)
    return None


def scan_pid_for_pre_auth_key(pid: int, key_blob_b64: str, chunk_size: int = 4 * 1024 * 1024) -> Optional[bytes]:
    """Scan all readable `rw-p` regions of `pid` for the 32-byte `PreAuthKey`."""
    regions = list(iter_rw_regions(pid))
    total_bytes = sum(end - start for start, end in regions)
    scanned = 0
    print(f"[live_decrypt] Scanning PID {pid}: {len(regions)} rw-p regions ({total_bytes / (1024 * 1024):.1f} MB)", flush=True)
    for idx, (start, end) in enumerate(regions, 1):
        addr = start
        while addr < end:
            to_read = min(chunk_size, end - addr)
            data = read_process_memory(pid, addr, to_read)
            if data:
                scanned += len(data)
                found = scan_buffer_for_pre_auth_key(data, key_blob_b64)
                if found is not None:
                    return found
            if addr + to_read >= end:
                break
            addr += max(1, to_read - 64)
        if idx % 25 == 0 or idx == len(regions):
            print(f"[live_decrypt]   progress: {idx}/{len(regions)} regions ({scanned / (1024 * 1024):.1f} MB)", flush=True)
    return None


def verify_rbxenc_chunk0(raw_data: bytes, key_hex: str) -> bool:
    """Return True if `key_hex` matches chunk 0's Poly1305 tag in `raw_data` (with optional RBXH header)."""
    payload = parse_rbxh_payload(raw_data) if raw_data[:4] == RBXH_MAGIC else raw_data
    if payload is None or payload[:8] != MAGIC or len(payload) < 32 + 17:
        return False
    key = parse_key(key_hex)
    hdr = payload[8:32]
    subkey = hchacha(key, hdr[:16])
    nonce8 = hdr[16:24]
    chunk = payload[32 : 32 + CHUNK]
    if len(chunk) < 17:
        return False
    flag_in, ct, tag = chunk[0], chunk[1:-16], chunk[-16:]
    nonce12 = struct.pack("<I", 1) + nonce8
    polykey = chacha_block(subkey, 0, nonce12)[:32]
    ks_flag = chacha_block(subkey, 1, nonce12)
    flagblock = bytes([flag_in]) + ks_flag[1:]
    pad = b"\0" * (len(ct) & 0xF)
    msg = flagblock + ct + pad + struct.pack("<Q", 0) + struct.pack("<Q", len(ct) + 64)
    return hmac.compare_digest(poly1305(msg, polykey), tag)


def match_rbxenc_files(
    ordered_entries: Sequence[dict[str, object]],
    rbxenc_files: Sequence[Path],
    pre_auth_key: bytes,
) -> list[tuple[Path, str]]:
    """Unwrap session keys and match each ordered segment to its `.rbxenc` file via chunk-0 tag."""
    cached_headers = [(p, p.read_bytes()[: 37 + 32 + CHUNK]) for p in rbxenc_files]
    matched: list[tuple[Path, str]] = []
    for item in ordered_entries:
        raw_key = item.get("key")
        if not isinstance(raw_key, str) or not raw_key:
            continue
        key_hex = raw_key if len(raw_key) == 64 else unwrap_session_key(raw_key, pre_auth_key)
        for path, head in cached_headers:
            if verify_rbxenc_chunk0(head, key_hex):
                matched.append((path, key_hex))
                break
    return matched


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Live PreAuthKey scanner and concert WebM baker.")
    ap.add_argument("--pid", type=int, help="Target Roblox Main PID (auto-detected if omitted)")
    ap.add_argument("--pre-auth-key", help="Optional 64-hex PreAuthKey (skip memory scan)")
    ap.add_argument("--log", type=Path, default=None, help="Path to video_dumper_log.json")
    ap.add_argument("--dumped-dir", type=Path, default=DEFAULT_DUMPED_DIR, help="Output dir for rbx_dumper")
    ap.add_argument("-o", "--output", type=Path, default=DEFAULT_DUMPED_DIR / "concert_baked.webm")
    ap.add_argument("--watch", action="store_true", help="Poll until PreAuthKey is recovered")
    ap.add_argument("--dry-run", action="store_true", help="Scan & match segments without baking")
    args = ap.parse_args(argv)

    log_path = args.log or get_default_log_path()
    entries = load_ordered_segments_from_log(log_path)
    sample_blob = next((str(e["key"]) for e in entries if isinstance(e.get("key"), str) and len(str(e["key"])) != 64), None)
    if not sample_blob and not args.pre_auth_key:
        raise SystemExit("No 92-byte key_b64 entries found in log and no --pre-auth-key provided")

    pre_auth: Optional[bytes] = bytes.fromhex(args.pre_auth_key.strip()) if args.pre_auth_key else None
    while pre_auth is None:
        pids = [args.pid] if args.pid else find_main_pids()
        for pid in pids:
            try:
                pre_auth = scan_pid_for_pre_auth_key(pid, sample_blob)
            except PermissionError:
                continue
            if pre_auth is not None:
                print(f"[live_decrypt] Found PreAuthKey in PID {pid}: {pre_auth.hex()}")
                break
        if pre_auth is not None or not args.watch:
            break
        time.sleep(2.0)

    if pre_auth is None:
        raise SystemExit("Could not read PreAuthKey from target process (ensure libdumpable_shim.so is preloaded)")

    dump_media(discover_storage_dirs(), args.dumped_dir, include_audio=True, include_encrypted=True)
    enc_dir = args.dumped_dir / "encrypted_video"
    rbxenc_files = sorted(enc_dir.glob("*.rbxenc"))
    pairs = match_rbxenc_files(entries, rbxenc_files, pre_auth)
    print(f"[live_decrypt] Matched {len(pairs)}/{len(entries)} ordered segments")

    if args.dry_run:
        return 0
    if not pairs:
        raise SystemExit("No cached .rbxenc segments matched the unwrapped keys")

    out = decrypt_and_bake(pairs, args.output)
    has_v, has_a, dur = inspect_webm_streams(out)
    print(f"[live_decrypt] Baked {out} ({out.stat().st_size} bytes, video={has_v}, audio={has_a}, duration={dur:.3f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
