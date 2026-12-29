#!/usr/bin/env python3
"""Unit tests for live_decrypt and libdumpable_shim.so."""

import base64
import ctypes
import os
import pwd
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from bake_segments import _load_libcrypto
from live_decrypt import get_default_log_path, match_rbxenc_files, scan_buffer_for_pre_auth_key, verify_rbxenc_chunk0
from rbx_dumper import WEBM_MAGIC, get_real_user_home
from test_bake_segments import _wrap_rbxh
from test_decrypt_rbxenc import encrypt_rbxenc

SHIM_PATH = Path(__file__).resolve().parent / "libdumpable_shim.so"


def _wrap_session_key_b64(key_hex: str, pre_auth: bytes, nonce: bytes = b"UniqueNumber") -> str:
    pt = key_hex.encode("ascii")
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
        assert lib.EVP_EncryptInit_ex(ctx, lib.EVP_chacha20_poly1305(), None, pre_auth, nonce) == 1
        assert lib.EVP_EncryptUpdate(ctx, ct, ctypes.byref(outlen), pt, len(pt)) == 1
        assert lib.EVP_EncryptFinal_ex(ctx, ctypes.addressof(ct) + outlen.value, ctypes.byref(finlen)) == 1
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag) == 1
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)
    return base64.b64encode(ct.raw + nonce + tag.raw).decode("ascii")


class TestLiveDecrypt(unittest.TestCase):
    def test_scan_buffer_for_pre_auth_key(self) -> None:
        pre_auth = bytes(range(10, 42))
        key_hex = "05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5"
        blob_b64 = _wrap_session_key_b64(key_hex, pre_auth)

        # Place PreAuthKey at an 8-byte aligned offset inside zero + noise buffer
        buf = b"\x00" * 1024 + b"\xaa" * 64 + pre_auth + b"\x00" * 512
        self.assertEqual(scan_buffer_for_pre_auth_key(buf, blob_b64), pre_auth)
        self.assertIsNone(scan_buffer_for_pre_auth_key(b"\x00" * 256, blob_b64))

    def test_fast_scan_benchmark_1mb(self) -> None:
        fast_so = Path(__file__).resolve().parent / "libfast_scan.so"
        self.assertTrue(fast_so.is_file(), f"Missing compiled libfast_scan.so at {fast_so}")
        pre_auth = bytes(range(10, 42))
        key_hex = "05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5"
        blob_b64 = _wrap_session_key_b64(key_hex, pre_auth)
        buf = (b"\x11\x22\x33\x44\x55\x66\x77\x88" * (128 * 1024)) + pre_auth  # 1 MB non-zero + key at end
        t0 = time.monotonic()
        found = scan_buffer_for_pre_auth_key(buf, blob_b64)
        elapsed = time.monotonic() - t0
        self.assertEqual(found, pre_auth)
        self.assertLess(elapsed, 2.0)

    def test_match_rbxenc_files_by_chunk0(self) -> None:
        pre_auth = bytes(range(20, 52))
        key0 = "05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5"
        key1 = "11" * 32
        blob0 = _wrap_session_key_b64(key0, pre_auth, b"UniqueNum000")
        blob1 = _wrap_session_key_b64(key1, pre_auth, b"UniqueNum001")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            f_a = tmp / "hash_a.rbxenc"
            f_b = tmp / "hash_b.rbxenc"
            f_a.write_bytes(_wrap_rbxh(encrypt_rbxenc(WEBM_MAGIC + b"seg1", bytes.fromhex(key1), bytes(24))))
            f_b.write_bytes(_wrap_rbxh(encrypt_rbxenc(WEBM_MAGIC + b"seg0", bytes.fromhex(key0), bytes(24))))

            self.assertTrue(verify_rbxenc_chunk0(f_b.read_bytes(), key0))
            self.assertFalse(verify_rbxenc_chunk0(f_a.read_bytes(), key0))

            entries = [
                {"asset_id": "100", "key": blob0},
                {"asset_id": "200", "key": blob1},
            ]
            matched = match_rbxenc_files(entries, [f_a, f_b], pre_auth)
            self.assertEqual(matched, [(f_b, key0), (f_a, key1)])

    def test_dumpable_shim_blocks_non_dumpable(self) -> None:
        self.assertTrue(SHIM_PATH.is_file(), f"Missing compiled shim at {SHIM_PATH}")
        code = (
            "import ctypes; proc = ctypes.CDLL(None); "
            "assert proc.prctl(4, 0, 0, 0, 0) == 0; "
            "print(proc.prctl(3, 0, 0, 0, 0))"
        )
        env_with = os.environ.copy()
        env_with["LD_PRELOAD"] = str(SHIM_PATH)
        out_with = subprocess.check_output([sys.executable, "-c", code], env=env_with, text=True).strip()
        self.assertEqual(out_with, "1")

        out_without = subprocess.check_output([sys.executable, "-c", code], text=True).strip()
        self.assertEqual(out_without, "0")

    def test_sudo_user_home_resolution(self) -> None:
        current_user = pwd.getpwuid(os.getuid()).pw_name
        expected_home = Path(pwd.getpwnam(current_user).pw_dir)
        with patch.dict(os.environ, {"SUDO_USER": current_user, "HOME": "/root"}):
            self.assertEqual(get_real_user_home(), expected_home)
            self.assertEqual(
                get_default_log_path(),
                expected_home / ".local/share/apex/workspace/video_dumper_log.json",
            )


if __name__ == "__main__":
    unittest.main()
