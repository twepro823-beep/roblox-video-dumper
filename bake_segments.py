#!/usr/bin/env python3
"""Decrypt (optional) and bake ordered WebM segments into a single WebM file.

Uses GStreamer (`gi.repository.Gst`) to losslessly remux and concatenate VP8/VP9
video and Opus/Vorbis audio streams without re-encoding.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import tempfile
from pathlib import Path
from typing import Iterable, Optional, Sequence

import gi

gi.require_version("Gst", "1.0")
gi.require_version("GstPbutils", "1.0")
from gi.repository import Gst, GstPbutils  # noqa: E402

from decrypt_rbxenc import decrypt as decrypt_rbxenc_blob, parse_key  # noqa: E402
from rbx_dumper import RBXH_MAGIC, parse_rbxh_payload  # noqa: E402

Gst.init(None)

VIDEO_PARSERS = {
    "video/x-vp9": "vp9parse",
    "video/x-vp8": None,
}
AUDIO_PARSERS = {
    "audio/x-opus": "opusparse",
    "audio/x-vorbis": "vorbisparse",
}


def inspect_webm_streams(path: Path) -> tuple[bool, bool, float]:
    """Return `(has_video, has_audio, duration_sec)` for a WebM file via GstPbutils."""
    discoverer = GstPbutils.Discoverer.new(10 * Gst.SECOND)
    info = discoverer.discover_uri(path.resolve().as_uri())
    has_video = len(info.get_video_streams()) > 0
    has_audio = len(info.get_audio_streams()) > 0
    dur_ns = info.get_duration()
    duration_sec = round(dur_ns / Gst.SECOND, 3) if dur_ns != Gst.CLOCK_TIME_NONE else 0.0
    return has_video, has_audio, duration_sec


def _link_demux_pad(
    pad: Gst.Pad,
    pipe: Gst.Pipeline,
    target_pad: Gst.Pad,
    parser_map: dict[str, Optional[str]],
) -> None:
    """Link a demuxer pad through a queue (and optional parser) to `target_pad`."""
    caps = pad.get_current_caps() or pad.query_caps(None)
    media_type = caps.get_structure(0).get_name() if caps and caps.get_size() > 0 else ""

    queue = Gst.ElementFactory.make("queue", None)
    if queue is None:
        raise RuntimeError("Failed to create GStreamer queue element")
    pipe.add(queue)
    queue.sync_state_with_parent()

    if pad.link(queue.get_static_pad("sink")) != Gst.PadLinkReturn.OK:
        raise RuntimeError(f"Failed to link demux pad ({media_type}) to queue")

    parser_name = parser_map.get(media_type)
    if parser_name:
        parser = Gst.ElementFactory.make(parser_name, None)
        if parser is None:
            raise RuntimeError(f"Failed to create GStreamer parser {parser_name}")
        pipe.add(parser)
        parser.sync_state_with_parent()
        if not queue.link(parser):
            raise RuntimeError(f"Failed to link queue to {parser_name}")
        src_pad = parser.get_static_pad("src")
    else:
        src_pad = queue.get_static_pad("src")

    if src_pad.link(target_pad) != Gst.PadLinkReturn.OK:
        raise RuntimeError(f"Failed to link {media_type} stream to concat pad")


def bake_webm_segments(segments: Sequence[Path], output_path: Path, timeout_sec: int = 120) -> Path:
    """Losslessly concatenate ordered `.webm` segments into `output_path`."""
    if not segments:
        raise ValueError("No segments provided to bake")

    resolved = [Path(s).resolve() for s in segments]
    for seg in resolved:
        if not seg.is_file():
            raise FileNotFoundError(f"Segment not found: {seg}")

    has_video, has_audio, _ = inspect_webm_streams(resolved[0])
    if not has_video and not has_audio:
        raise RuntimeError(f"First segment has no video or audio streams: {resolved[0]}")

    output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    pipe = Gst.Pipeline.new("bake_segments")
    mux = Gst.ElementFactory.make("webmmux", "mux")
    sink = Gst.ElementFactory.make("filesink", "sink")
    if mux is None or sink is None:
        raise RuntimeError("Missing GStreamer webmmux or filesink element")
    sink.set_property("location", str(output_path))
    pipe.add(mux)
    pipe.add(sink)
    if not mux.link(sink):
        raise RuntimeError("Failed to link webmmux to filesink")

    vcat = Gst.ElementFactory.make("concat", "vcat") if has_video else None
    acat = Gst.ElementFactory.make("concat", "acat") if has_audio else None

    if vcat is not None:
        vq = Gst.ElementFactory.make("queue", "vq")
        pipe.add(vcat)
        pipe.add(vq)
        vcat.link(vq)
        vq.link_pads("src", mux, "video_%u")

    if acat is not None:
        aq = Gst.ElementFactory.make("queue", "aq")
        pipe.add(acat)
        pipe.add(aq)
        acat.link(aq)
        aq.link_pads("src", mux, "audio_%u")

    for idx, seg in enumerate(resolved):
        src = Gst.ElementFactory.make("filesrc", f"src_{idx}")
        demux = Gst.ElementFactory.make("matroskademux", f"demux_{idx}")
        if src is None or demux is None:
            raise RuntimeError("Missing GStreamer filesrc or matroskademux element")
        src.set_property("location", str(seg))
        pipe.add(src)
        pipe.add(demux)
        if not src.link(demux):
            raise RuntimeError(f"Failed to link filesrc to matroskademux for {seg}")

        vpad = vcat.request_pad_simple(f"sink_{idx}") if vcat is not None else None
        apad = acat.request_pad_simple(f"sink_{idx}") if acat is not None else None

        def on_pad_added(_demux: Gst.Element, pad: Gst.Pad, vp=vpad, ap=apad) -> None:
            caps = pad.get_current_caps() or pad.query_caps(None)
            media_type = caps.get_structure(0).get_name() if caps and caps.get_size() > 0 else ""
            if media_type.startswith("video/") and vp is not None:
                _link_demux_pad(pad, pipe, vp, VIDEO_PARSERS)
            elif media_type.startswith("audio/") and ap is not None:
                _link_demux_pad(pad, pipe, ap, AUDIO_PARSERS)

        demux.connect("pad-added", on_pad_added)

    bus = pipe.get_bus()
    pipe.set_state(Gst.State.PLAYING)
    try:
        msg = bus.timed_pop_filtered(
            timeout_sec * Gst.SECOND,
            Gst.MessageType.EOS | Gst.MessageType.ERROR,
        )
        if msg is None:
            raise TimeoutError(f"GStreamer pipeline timed out after {timeout_sec}s")
        if msg.type == Gst.MessageType.ERROR:
            err, dbg = msg.parse_error()
            raise RuntimeError(f"GStreamer error: {err} ({dbg})")
    finally:
        pipe.set_state(Gst.State.NULL)

    return output_path


def decrypt_segment_blob(raw_data: bytes, key_str: str) -> bytes:
    """Strip optional `RBXH` v2 cache header and decrypt an `.rbxenc` WebM segment."""
    payload = parse_rbxh_payload(raw_data) if raw_data[:4] == RBXH_MAGIC else raw_data
    if payload is None:
        raise ValueError("Invalid RBXH header")
    return decrypt_rbxenc_blob(payload, parse_key(key_str))


def _load_libcrypto() -> ctypes.CDLL:
    """Load `libcrypto.so.3` with explicit 64-bit pointer argtypes/restypes."""
    lib = ctypes.CDLL("libcrypto.so.3")
    lib.EVP_CIPHER_CTX_new.argtypes = []
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_CIPHER_CTX_free.restype = None
    lib.EVP_chacha20_poly1305.argtypes = []
    lib.EVP_chacha20_poly1305.restype = ctypes.c_void_p
    lib.EVP_DecryptInit_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
    ]
    lib.EVP_DecryptInit_ex.restype = ctypes.c_int
    lib.EVP_DecryptUpdate.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
    ]
    lib.EVP_DecryptUpdate.restype = ctypes.c_int
    lib.EVP_DecryptFinal_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
    ]
    lib.EVP_DecryptFinal_ex.restype = ctypes.c_int
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p
    ]
    lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int
    return lib


def unwrap_session_key(key_blob_b64: str, pre_auth_key: bytes) -> str:
    """Unwrap a 92-byte ChaCha20-Poly1305 session key blob (`ct(64)||nonce(12)||tag(16)`) into a 64-char hex key."""
    if len(pre_auth_key) != 32:
        raise ValueError("pre_auth_key must be 32 bytes")
    raw = base64.b64decode(key_blob_b64, validate=True)
    if len(raw) != 92:
        raise ValueError(f"Expected 92-byte session blob, got {len(raw)}")
    ct, nonce, tag = raw[:64], raw[64:76], raw[76:92]

    lib = _load_libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        out = ctypes.create_string_buffer(64)
        outlen = ctypes.c_int(0)
        finlen = ctypes.c_int(0)
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_chacha20_poly1305(), None, pre_auth_key, nonce) != 1:
            raise RuntimeError("EVP_DecryptInit_ex failed")
        if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outlen), ct, len(ct)) != 1:
            raise RuntimeError("EVP_DecryptUpdate failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, len(tag), tag) != 1:  # EVP_CTRL_AEAD_SET_TAG
            raise RuntimeError("EVP_CTRL_AEAD_SET_TAG failed")
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.addressof(out) + outlen.value, ctypes.byref(finlen)) != 1:
            raise ValueError("ChaCha20-Poly1305 tag verification failed")
        return out.raw[: outlen.value + finlen.value].decode("ascii")
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def load_ordered_segments_from_log(log_path: Path) -> list[dict[str, object]]:
    """Load ordered unique segment entries (`asset_id`, `key`) from `video_dumper_log.json`."""
    records = json.loads(Path(log_path).read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError(f"Expected JSON list in {log_path}")

    keys_by_id: dict[str, str] = {}
    playback_order: list[str] = []
    stream_order: list[str] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        asset_id = str(rec.get("asset_id") or "").strip()
        if not asset_id:
            asset = str(rec.get("asset") or "")
            if "://" in asset:
                asset_id = asset.split("://", 1)[1].strip()
        if not asset_id:
            continue

        key_val = rec.get("key_hex") or rec.get("key") or rec.get("key_b64")
        if isinstance(key_val, str) and key_val.strip():
            keys_by_id.setdefault(asset_id, key_val.strip())

        source = str(rec.get("source") or "")
        if source in ("PlaybackStart", "PlaybackSwap"):
            if asset_id not in playback_order:
                playback_order.append(asset_id)
        elif source in ("PreloadVideosEvent", "ReceivedNextVideoIdEvent", "ReceivedVideoIdEvent"):
            if asset_id not in stream_order:
                stream_order.append(asset_id)

    ordered_ids = playback_order or stream_order or list(keys_by_id.keys())
    return [{"asset_id": aid, "key": keys_by_id.get(aid)} for aid in ordered_ids]


def decrypt_and_bake(
    encrypted_segments: Iterable[tuple[Path, str]],
    output_path: Path,
    timeout_sec: int = 120,
) -> Path:
    """Decrypt ordered `(rbxenc_path, key_str)` pairs to a temp dir and bake into `output_path`."""
    pairs = list(encrypted_segments)
    if not pairs:
        raise ValueError("No encrypted segments provided")

    with tempfile.TemporaryDirectory(prefix="rbx_bake_") as tmpdir:
        tmp = Path(tmpdir)
        decrypted_paths: list[Path] = []
        for idx, (enc_path, key_str) in enumerate(pairs):
            pt = decrypt_segment_blob(Path(enc_path).read_bytes(), key_str)
            out_seg = tmp / f"{idx:04d}.webm"
            out_seg.write_bytes(pt)
            decrypted_paths.append(out_seg)
        return bake_webm_segments(decrypted_paths, output_path, timeout_sec=timeout_sec)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Decrypt and bake ordered WebM segments into one WebM.")
    ap.add_argument("segments", nargs="*", help="Ordered .webm (or .rbxenc with --key) segment paths")
    ap.add_argument("-o", "--output", required=True, help="Output combined .webm path")
    ap.add_argument("--dir", help="Directory of ordered .webm segments (sorted by filename)")
    ap.add_argument("--key", help="Decryption key (64-hex or base64) when inputs are .rbxenc")
    ap.add_argument("--log", help="Path to video_dumper_log.json for ordered segment IDs/keys")
    ap.add_argument("--rbxenc-dir", help="Directory containing <asset_id>.rbxenc files for --log mode")
    ap.add_argument("--pre-auth-key", help="Optional 64-hex PreAuthKey to unwrap 92-byte session key_b64 blobs")
    ap.add_argument("--timeout", type=int, default=120, help="GStreamer pipeline timeout in seconds")
    args = ap.parse_args(argv)

    if args.log:
        if not args.rbxenc_dir:
            ap.error("--rbxenc-dir is required when using --log")
        entries = load_ordered_segments_from_log(Path(args.log))
        pre_auth = bytes.fromhex(args.pre_auth_key.strip()) if args.pre_auth_key else None
        rbxenc_dir = Path(args.rbxenc_dir)
        pairs: list[tuple[Path, str]] = []
        for item in entries:
            aid = str(item["asset_id"])
            key = args.key or item.get("key")
            if not isinstance(key, str) or not key:
                raise SystemExit(f"Missing decryption key for segment {aid}")
            if pre_auth is not None and len(key) != 64:
                key = unwrap_session_key(key, pre_auth)
            seg_path = rbxenc_dir / f"{aid}.rbxenc"
            if not seg_path.is_file():
                raise SystemExit(f"Missing encrypted segment file: {seg_path}")
            pairs.append((seg_path, key))
        out = decrypt_and_bake(pairs, Path(args.output), timeout_sec=args.timeout)
    else:
        seg_paths: list[Path] = []
        if args.dir:
            seg_paths.extend(sorted(Path(args.dir).glob("*.webm")))
        seg_paths.extend(Path(p) for p in args.segments)
        if not seg_paths:
            ap.error("Provide segment paths, --dir, or --log + --rbxenc-dir")

        if args.key:
            out = decrypt_and_bake([(p, args.key) for p in seg_paths], Path(args.output), timeout_sec=args.timeout)
        else:
            out = bake_webm_segments(seg_paths, Path(args.output), timeout_sec=args.timeout)

    has_v, has_a, dur = inspect_webm_streams(out)
    print(f"baked {out} ({out.stat().st_size} bytes, video={has_v}, audio={has_a}, duration={dur:.3f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
