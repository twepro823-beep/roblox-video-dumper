#!/usr/bin/env python3
"""Unit tests for rbx_dumper."""

import json
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from rbx_dumper import (
    ENC_VIDEO_MAGIC,
    OGG_MAGIC,
    RBXH_HEADER_SIZE,
    RBXH_MAGIC,
    WEBM_MAGIC,
    detect_media,
    dump_media,
    parse_rbxh_payload,
    parse_webm_metadata,
)


def make_rbxh(payload: bytes) -> bytes:
    header = bytearray(RBXH_HEADER_SIZE)
    header[:4] = RBXH_MAGIC
    header[4:8] = struct.pack("<I", 2)
    struct.pack_into("<I", header, 25, len(payload))
    return bytes(header) + payload


def make_ebml_elem(elem_id: bytes, body: bytes) -> bytes:
    # Encode size as 1-byte or 2-byte EBML VINT for small test payloads
    sz = len(body)
    if sz < 127:
        vint = bytes([0x80 | sz])
    else:
        vint = struct.pack(">H", 0x4000 | sz)
    return elem_id + vint + body


class TestRbxDumper(unittest.TestCase):
    def test_parse_rbxh_valid_and_invalid(self) -> None:
        payload = WEBM_MAGIC + b"\x01\x02\x03\x04"
        blob = make_rbxh(payload)
        self.assertEqual(parse_rbxh_payload(blob), payload)
        self.assertIsNone(parse_rbxh_payload(b"NOPE" + b"\x00" * 40))
        self.assertIsNone(parse_rbxh_payload(b"RBXH"))

    def test_detect_media(self) -> None:
        self.assertEqual(detect_media(WEBM_MAGIC + b"\x00\x00"), ("webm", ".webm"))
        self.assertEqual(detect_media(OGG_MAGIC + b"\x00\x00"), ("ogg", ".ogg"))
        self.assertEqual(detect_media(b"\x00\x00\x00\x18ftypmp42"), ("mp4", ".mp4"))
        self.assertEqual(detect_media(ENC_VIDEO_MAGIC + b"\xaa\xbb"), ("encrypted_video", ".rbxenc"))
        self.assertIsNone(detect_media(b"version 7.00\nCOREMESH"))

    def test_parse_webm_metadata(self) -> None:
        ebml_hdr = make_ebml_elem(b"\x1a\x45\xdf\xa3", make_ebml_elem(b"\x42\x82", b"webm"))
        info = make_ebml_elem(
            b"\x15\x49\xa9\x66",
            make_ebml_elem(b"\x2a\xd7\xb1", struct.pack(">I", 1_000_000))
            + make_ebml_elem(b"\x44\x89", struct.pack(">f", 12345.0)),
        )
        video = make_ebml_elem(
            b"\xe0",
            make_ebml_elem(b"\xb0", struct.pack(">H", 1280))
            + make_ebml_elem(b"\xba", struct.pack(">H", 720)),
        )
        track_entry = make_ebml_elem(
            b"\xae",
            make_ebml_elem(b"\x86", b"V_VP9") + video,
        )
        tracks = make_ebml_elem(b"\x16\x54\xae\x6b", track_entry)
        segment = make_ebml_elem(b"\x18\x53\x80\x67", info + tracks)
        webm = ebml_hdr + segment

        meta = parse_webm_metadata(webm)
        self.assertEqual(meta.get("codec"), "V_VP9")
        self.assertEqual(meta.get("width"), 1280)
        self.assertEqual(meta.get("height"), 720)
        self.assertAlmostEqual(meta.get("duration_sec"), 12.345, places=3)

    def test_dump_media_dedup_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "accounts" / "abc123def456" / "appData" / "rbx-storage" / "00"
            cache.mkdir(parents=True)
            out = root / "out"

            webm_payload = WEBM_MAGIC + b"\x01\x00\x00\x00" + b"A" * 1200
            ogg_payload = OGG_MAGIC + b"\x00\x02" + b"B" * 1200
            enc_payload = ENC_VIDEO_MAGIC + b"C" * 1200

            (cache / "file1").write_bytes(make_rbxh(webm_payload))
            (cache / "file1_dup").write_bytes(make_rbxh(webm_payload))
            (cache / "file2").write_bytes(make_rbxh(ogg_payload))
            (cache / "file3").write_bytes(make_rbxh(enc_payload))

            items, enc_skipped = dump_media([cache.parent], out_dir=out)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].kind, "webm")
            self.assertEqual(enc_skipped, 1)

            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest), 1)
            self.assertEqual(manifest[0]["kind"], "webm")

    def test_dump_media_from_sqlite_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_data = root / "accounts" / "abc123def456" / "appData"
            storage = app_data / "rbx-storage"
            storage.mkdir(parents=True)
            db_dir = app_data / "files" / "appData"
            db_dir.mkdir(parents=True)
            db_path = db_dir / "rbx-storage.db"

            enc_payload = ENC_VIDEO_MAGIC + b"D" * 680
            blob = make_rbxh(enc_payload)
            con = sqlite3.connect(db_path)
            con.execute("CREATE TABLE files (id BLOB, content BLOB)")
            con.execute("INSERT INTO files (id, content) VALUES (?, ?)", (b"\x01\x02", blob))
            con.commit()
            con.close()

            out = root / "out"
            items, enc_skipped = dump_media([storage], out_dir=out, include_encrypted=True)
            self.assertEqual(enc_skipped, 0)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].kind, "encrypted_video")
            self.assertEqual(items[0].size_bytes, len(enc_payload))


if __name__ == "__main__":
    unittest.main()
