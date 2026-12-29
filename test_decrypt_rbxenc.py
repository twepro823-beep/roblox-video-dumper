#!/usr/bin/env python3
"""Unit tests for decrypt_rbxenc."""

import struct
import unittest

from decrypt_rbxenc import (
    EBML,
    EXTM3U,
    MAGIC,
    chacha_block,
    decrypt,
    hchacha,
    parse_key,
    poly1305,
)


def encrypt_rbxenc(pt: bytes, key: bytes, hdr: bytes) -> bytes:
    """Encrypt plaintext into the .rbxenc chunked format matching libroblox.so."""
    assert len(hdr) == 24
    subkey = hchacha(key, hdr[:16])
    nonce8 = hdr[16:24]
    ctr = 1
    out = bytearray(MAGIC + hdr)
    if not pt:
        chunks = [b""]
    else:
        chunks = [pt[i : i + 256] for i in range(0, len(pt), 256)]
    for idx, chunk_pt in enumerate(chunks):
        is_last = idx == len(chunks) - 1
        flag_plain = 3 if is_last else 0
        nonce12 = struct.pack("<I", ctr) + nonce8
        polykey = chacha_block(subkey, 0, nonce12)[:32]
        ks_flag = chacha_block(subkey, 1, nonce12)
        flag_in = flag_plain ^ ks_flag[0]
        flagblock = bytes([flag_in]) + ks_flag[1:]
        ct = bytearray()
        c = 2
        for i in range(0, len(chunk_pt), 64):
            ks = chacha_block(subkey, c, nonce12)
            c += 1
            ct += bytes(a ^ b for a, b in zip(chunk_pt[i : i + 64], ks))
        pad = b"\0" * (len(ct) & 0xF)
        msg = flagblock + bytes(ct) + pad + struct.pack("<Q", 0) + struct.pack("<Q", len(ct) + 64)
        tag = poly1305(msg, polykey)
        out.append(flag_in)
        out += ct
        out += tag
        nonce8 = (
            int.from_bytes(nonce8, "little") ^ int.from_bytes(tag[:8], "little")
        ).to_bytes(8, "little")
        ctr = (ctr + 1) & 0xFFFFFFFF
        if (flag_plain & 2) or ctr == 0:
            rk = chacha_block(subkey, 0, struct.pack("<I", ctr) + nonce8)
            subkey, nonce8, ctr = rk[:32], rk[36:44], 1
    return bytes(out)


class TestDecryptRbxenc(unittest.TestCase):
    def test_parse_key_hex(self) -> None:
        hx = "05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5"
        self.assertEqual(parse_key(hx), bytes.fromhex(hx))

    def test_roundtrip_multichunk_unaligned(self) -> None:
        key = bytes.fromhex("05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5")
        hdr = bytes(range(24))
        plaintext = EBML + b"webm_payload_" * 45  # 589 bytes -> 256 + 256 + 77
        blob = encrypt_rbxenc(plaintext, key, hdr)
        self.assertEqual(decrypt(blob, key), plaintext)

    def test_rejects_bad_tag(self) -> None:
        key = bytes.fromhex("05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5")
        hdr = bytes(range(24))
        blob = bytearray(encrypt_rbxenc(EBML + b"hello", key, hdr))
        blob[-1] ^= 0xFF
        with self.assertRaises(SystemExit):
            decrypt(bytes(blob), key)

    def test_roundtrip_m3u8(self) -> None:
        key = bytes.fromhex("05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5")
        hdr = bytes(range(24))
        playlist = EXTM3U + b"\n#EXT-X-VERSION:3\n#EXT-X-ENDLIST\n"
        blob = encrypt_rbxenc(playlist, key, hdr)
        self.assertEqual(decrypt(blob, key), playlist)

    def test_rejects_non_ebml(self) -> None:
        key = bytes.fromhex("05e64e65246c9d39f2c8dfe60493f1d399185c02b17337492a6ac696b1c163c5")
        hdr = bytes(range(24))
        blob = encrypt_rbxenc(b"NOT_WEBM_DATA", key, hdr)
        with self.assertRaises(SystemExit):
            decrypt(blob, key)


if __name__ == "__main__":
    unittest.main()
