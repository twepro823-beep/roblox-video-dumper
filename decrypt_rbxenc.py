#!/usr/bin/env python3
"""Decrypt Roblox .rbxenc blobs (chunked ChaCha20-Poly1305 format).

Format reverse-engineered from libroblox.so (reader at 0x4b82fae,
chunk decryptor at 0x4ba097e, header init at 0x4ba08b1):

  offset 0   : 8-byte magic  04 9b dc c4 3b 6d 12 f2   (constant)
  offset 8   : 24-byte header
                 [0:16]  HChaCha20 nonce -> subkey = HChaCha20(key, hdr[0:16])
                 [16:24] ChaCha nonce8 (stored at state+0x24; state+0x20 word = block counter, init 1)
  offset 32  : chunks of up to 273 bytes:
                 byte 0     : flag (encrypted; bit1 set on final chunk -> plaintext flag == 3 stops reader)
                 bytes 1..-17: ciphertext (<=256 bytes)
                 last 16    : Poly1305 tag

Per-chunk cipher layout (verified from vtable 0x73aac40 / 0x41aa3b7 / 0x41aa504):
  * nonce12 = u32_le(ctr) || state_nonce8  (state+0x20..0x2c)
  * Poly1305 one-time key = ChaCha20(subkey, counter=0, nonce12)[:32]
  * Flag block = ChaCha20(subkey, counter=1, nonce12) XOR [flag_in, 0..0]
  * Poly1305 MAC over: flagblock(64; byte 0 restored to flag_in) || ct ||
    0*(len(ct) & 0xf) || u64le(0) || u64le(len(ct)+64)
  * Ciphertext decrypted with ChaCha20(subkey, counter=2.., nonce12)
  * Post-chunk state update: state_nonce8 ^= tag[:8]; ctr = (ctr + 1) & 0xffffffff
  * If (flag_out & 2) or ctr == 0: rekey via ChaCha20(subkey, counter=0, nonce12)[:44]
    -> subkey = block[:32], state_nonce8 = block[36:44], ctr = 1.

Key handling:
  * 64-char hex string  -> 32 raw bytes (reader decodes hex, len must be 0x40)
  * 16/24-byte raw keys and base64 are also accepted by RegisterEncryptedAsset,
    but the on-disk reader path observed requires the 64-hex form.
  * 92-byte session blobs are ct(64)||nonce(12,"UniqueNumber"+counter)||tag(16)
    AES-GCM under the session key (see STUDY_NOTES.md); they must be unwrapped
    in-client (RegisterSessionEncryptedAsset -> 0x446bae6) to the 64-char hex
    key before this script can use them. That unwrapping needs the per-session
    PreAuthKey-derived state, which is not available offline.
"""
import argparse, base64, hmac, struct, sys

MAGIC = bytes.fromhex("049bdcc43b6d12f2")
EBML = b"\x1a\x45\xdf\xa3"
EXTM3U = b"#EXTM3U"
CHUNK = 273

def rotl(v, c): return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF
def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 7)
SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]

def chacha_block(key, counter, nonce12):
    w = SIGMA + list(struct.unpack('<8I', key)) + [counter] + list(struct.unpack('<3I', nonce12))
    x = w[:]
    for _ in range(10):
        qr(x,0,4,8,12); qr(x,1,5,9,13); qr(x,2,6,10,14); qr(x,3,7,11,15)
        qr(x,0,5,10,15); qr(x,1,6,11,12); qr(x,2,7,8,13); qr(x,3,4,9,14)
    return struct.pack('<16I', *[(a+b) & 0xFFFFFFFF for a, b in zip(x, w)])

def hchacha(key, nonce16):
    w = SIGMA + list(struct.unpack('<8I', key)) + list(struct.unpack('<4I', nonce16))
    x = w[:]
    for _ in range(10):
        qr(x,0,4,8,12); qr(x,1,5,9,13); qr(x,2,6,10,14); qr(x,3,7,11,15)
        qr(x,0,5,10,15); qr(x,1,6,11,12); qr(x,2,7,8,13); qr(x,3,4,9,14)
    return struct.pack('<8I', x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15])

def poly1305(msg, key32):
    r = int.from_bytes(key32[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key32[16:], 'little'); p = (1 << 130) - 5; acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i+16]
        acc = ((acc + int.from_bytes(blk, 'little') + (1 << (8*len(blk)))) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, 'little')

def parse_key(s):
    s = s.strip()
    if len(s) == 64:
        try: return bytes.fromhex(s)
        except ValueError: pass
    try:
        b = base64.b64decode(s, validate=True)
        if len(b) in (16, 24, 32): return b
        if len(b) == 92:
            raise SystemExit("92-byte session blob: unwrap in-client first (see module docstring)")
    except Exception: pass
    b = s.encode()
    if len(b) in (16, 24, 32): return (b * 4)[:32] if len(b) == 16 else b.ljust(32, b'\0')
    raise SystemExit("unsupported key form (need 64-hex or 16/24/32-byte raw/base64)")

def decrypt(data, key):
    if data[:8] != MAGIC: raise SystemExit("bad magic")
    if len(data) < 32 + 17: raise SystemExit("truncated header")
    hdr = data[8:32]
    subkey = hchacha(key, hdr[:16])
    nonce8 = hdr[16:24]
    ctr = 1
    out = bytearray()
    for off in range(32, len(data), CHUNK):
        chunk = data[off:off+CHUNK]
        if len(chunk) < 17: raise SystemExit("truncated chunk")
        flag_in, ct, tag = chunk[0], chunk[1:-16], chunk[-16:]
        nonce12 = struct.pack('<I', ctr) + nonce8
        polykey = chacha_block(subkey, 0, nonce12)[:32]
        ks_flag = chacha_block(subkey, 1, nonce12)
        flag_out = flag_in ^ ks_flag[0]
        flagblock = bytes([flag_in]) + ks_flag[1:]
        pad = b"\0" * (len(ct) & 0xf)
        msg = flagblock + ct + pad + struct.pack('<Q', 0) + struct.pack('<Q', len(ct) + 64)
        if not hmac.compare_digest(poly1305(msg, polykey), tag):
            raise SystemExit(f"tag mismatch at chunk offset {off}")
        pt = bytearray(); c = 2
        for i in range(0, len(ct), 64):
            ks = chacha_block(subkey, c, nonce12); c += 1
            pt += bytes(a ^ b for a, b in zip(ct[i:i+64], ks))
        out += pt
        nonce8 = (int.from_bytes(nonce8, 'little') ^ int.from_bytes(tag[:8], 'little')).to_bytes(8, 'little')
        ctr = (ctr + 1) & 0xFFFFFFFF
        if (flag_out & 2) or ctr == 0:
            rk = chacha_block(subkey, 0, struct.pack('<I', ctr) + nonce8)
            subkey, nonce8, ctr = rk[:32], rk[36:44], 1
        if flag_out == 3:
            break
    if not (out[:4] == EBML or out.startswith(EXTM3U)):
        raise SystemExit("output is neither WebM (EBML magic missing) nor HLS (#EXTM3U missing)")
    return bytes(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input"); ap.add_argument("output")
    ap.add_argument("--key", required=True, help="64-char hex key (or 16/24/32-byte key)")
    a = ap.parse_args()
    data = open(a.input, 'rb').read()
    pt = decrypt(data, parse_key(a.key))
    open(a.output, 'wb').write(pt)
    print(f"wrote {a.output} ({len(pt)} bytes)")

if __name__ == "__main__":
    main()
