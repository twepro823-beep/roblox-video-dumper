#!/usr/bin/env python3
"""Unit tests for bake_segments."""

import base64
import ctypes
import json
import struct
import tempfile
import unittest
from pathlib import Path

import gi

gi.require_version("Gst", "1.0")
from gi.repository import Gst  # noqa: E402

from bake_segments import (
    _load_libcrypto,
    bake_webm_segments,
    decrypt_and_bake,
    inspect_webm_streams,
    load_ordered_segments_from_log,
    unwrap_session_key,
)
from rbx_dumper import RBXH_HEADER_SIZE, RBXH_MAGIC, WEBM_MAGIC
from test_decrypt_rbxenc import encrypt_rbxenc

Gst.init(None)


def _make_synthetic_webm(path: Path, num_buffers: int = 5) -> Path:
    """Create a tiny valid VP9 WebM file using GStreamer."""
    pipe = Gst.parse_launch(
        f"videotestsrc num-buffers={num_buffers} is-live=false ! "
        "video/x-raw,width=64,height=64,framerate=10/1 ! "
        "vp9enc deadline=1 ! webmmux ! filesink name=sink"
    )
    pipe.get_by_name("sink").set_property("location", str(path))
    bus = pipe.get_bus()
    pipe.set_state(Gst.State.PLAYING)
    msg = bus.timed_pop_filtered(15 * Gst.SECOND, Gst.MessageType.EOS | Gst.MessageType.ERROR)
    pipe.set_state(Gst.State.NULL)
    if msg is None or msg.type == Gst.MessageType.ERROR:
        raise RuntimeError(f"Failed to generate synthetic WebM at {path}")
    return path


def _wrap_rbxh(payload: bytes) -> bytes:
    """Wrap payload in a minimal 37-byte RBXH v2 header."""
    hdr = bytearray(RBXH_HEADER_SIZE)
    hdr[:4] = RBXH_MAGIC
    struct.pack_into("<I", hdr, 25, len(payload))
    return bytes(hdr) + payload


class TestBakeSegments(unittest.TestCase):
    def test_load_ordered_segments_from_log(self) -> None:
        records = [
            {"seq": 1, "source": "PreloadVideosEvent", "asset_id": "101", "key_hex": "aa" * 32},
            {"seq": 2, "source": "PreloadVideosEvent", "asset_id": "102", "key_hex": "bb" * 32},
            {"seq": 3, "source": "ReceivedNextVideoIdEvent", "asset_id": "103", "key_hex": "cc" * 32},
            {"seq": 4, "source": "PlaybackStart", "asset_id": "101"},
            {"seq": 5, "source": "PlaybackSwap", "asset_id": "102"},
            {"seq": 6, "source": "PlaybackSwap", "asset_id": "103"},
            {"seq": 7, "source": "PlaybackSwap", "asset_id": "102"},  # duplicate ignored
        ]
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "video_dumper_log.json"
            log_path.write_text(json.dumps(records), encoding="utf-8")
            ordered = load_ordered_segments_from_log(log_path)

        self.assertEqual(
            ordered,
            [
                {"asset_id": "101", "key": "aa" * 32},
                {"asset_id": "102", "key": "bb" * 32},
                {"asset_id": "103", "key": "cc" * 32},
            ],
        )

    def test_bake_empty_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                bake_webm_segments([], Path(td) / "out.webm")

    def test_bake_webm_segments_video_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            seg0 = _make_synthetic_webm(tmp / "seg0.webm", num_buffers=5)
            seg1 = _make_synthetic_webm(tmp / "seg1.webm", num_buffers=5)
            out = bake_webm_segments([seg0, seg1], tmp / "baked.webm")

            self.assertTrue(out.is_file())
            self.assertTrue(out.read_bytes().startswith(WEBM_MAGIC))
            has_v, has_a, dur = inspect_webm_streams(out)
            self.assertTrue(has_v)
            self.assertFalse(has_a)
            self.assertGreaterEqual(dur, 0.9)

    def test_decrypt_and_bake_with_rbxh_header(self) -> None:
        key_hex = "05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5"
        key_bytes = bytes.fromhex(key_hex)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            seg0 = _make_synthetic_webm(tmp / "seg0.webm", num_buffers=4).read_bytes()
            seg1 = _make_synthetic_webm(tmp / "seg1.webm", num_buffers=4).read_bytes()

            enc0 = tmp / "0.rbxenc"
            enc1 = tmp / "1.rbxenc"
            enc0.write_bytes(_wrap_rbxh(encrypt_rbxenc(seg0, key_bytes, bytes(range(24)))))
            enc1.write_bytes(encrypt_rbxenc(seg1, key_bytes, bytes(range(1, 25))))

            out = decrypt_and_bake([(enc0, key_hex), (enc1, key_hex)], tmp / "combined.webm")
            self.assertTrue(out.read_bytes().startswith(WEBM_MAGIC))
            has_v, has_a, dur = inspect_webm_streams(out)
            self.assertTrue(has_v)
            self.assertFalse(has_a)
            self.assertGreaterEqual(dur, 0.7)

    def test_unwrap_session_key(self) -> None:
        pre_auth = bytes(range(32))
        nonce = b"UniqueNumber"
        pt = b"05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5"

        lib = _load_libcrypto()
        lib.EVP_EncryptInit_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
        ]
        lib.EVP_EncryptInit_ex.restype = ctypes.c_int
        lib.EVP_EncryptUpdate.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
        ]
        lib.EVP_EncryptUpdate.restype = ctypes.c_int
        lib.EVP_EncryptFinal_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
        ]
        lib.EVP_EncryptFinal_ex.restype = ctypes.c_int
        ctx = lib.EVP_CIPHER_CTX_new()
        ct = ctypes.create_string_buffer(64)
        tag = ctypes.create_string_buffer(16)
        outlen = ctypes.c_int(0)
        finlen = ctypes.c_int(0)
        try:
            self.assertEqual(lib.EVP_EncryptInit_ex(ctx, lib.EVP_chacha20_poly1305(), None, pre_auth, nonce), 1)
            self.assertEqual(lib.EVP_EncryptUpdate(ctx, ct, ctypes.byref(outlen), pt, len(pt)), 1)
            self.assertEqual(lib.EVP_EncryptFinal_ex(ctx, ctypes.addressof(ct) + outlen.value, ctypes.byref(finlen)), 1)
            self.assertEqual(lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag), 1)  # EVP_CTRL_GCM_GET_TAG
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

        blob_b64 = base64.b64encode(ct.raw + nonce + tag.raw).decode("ascii")
        self.assertEqual(unwrap_session_key(blob_b64, pre_auth), pt.decode("ascii"))
        with self.assertRaises(ValueError):
            unwrap_session_key(blob_b64, bytes(32))


if __name__ == "__main__":
    unittest.main()
