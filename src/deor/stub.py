#!/usr/bin/env python3
# deor v1 - a signed, self-decoding seed. Offline, Python standard library only. Decoder r2.
# Usage: python3 THIS_FILE verify | info | unpack OUT | self [OUT]   [--trust ed25519:<fingerprint>]
# The signature (Ed25519, below) covers every byte of this file before the final #SIG line,
# including this decoder. All rights reserved.
import argparse, base64, hashlib, json, os, re, sys, zlib

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
MAX_SIZE = 64 * 1024 * 1024  # largest payload a seed may declare
MAX_FILE = 100 * 1024 * 1024  # largest seed file read (base64 of a 64 MiB payload fits)


def _add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % P, (a[1] + a[0]) * (b[1] + b[0]) % P
    C, E = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = B - A, E - C, E + C, B + A
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, pt):
    r = (0, 1, 1, 0)
    while s:
        if s & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        s >>= 1
    return r


def _x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        return None
    return P - x if (x & 1) != sign else x


def _pt(s):
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
_GX = _x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % P)


def small_order(pt):
    """True for the 8 torsion points (identity included); such keys "sign" anything."""
    e = _mul(8, pt)
    return e[0] % P == 0 and (e[1] - e[2]) % P == 0


def ed25519_verify(pub, sig, msg):
    """RFC 8032 Ed25519 verification, pure Python. Rejects non-canonical and small-order points."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    a, r, s = _pt(pub), _pt(sig[:32]), int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= Q or small_order(a) or small_order(r):
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % Q
    l, rr = _mul(s, _G), _add(r, _mul(h, a))
    return (l[0] * rr[2] - rr[0] * l[2]) % P == 0 and (l[1] * rr[2] - rr[1] * l[2]) % P == 0


class SeedError(Exception):
    pass


def fingerprint(pub):
    return "ed25519:" + hashlib.sha256(pub).hexdigest()[:16]


def check_trust(trust, pub):
    """Pin check. Accepts ed25519:<16 hex> (legacy short form) or ed25519:<64 hex> (full, preferred)."""
    t = trust.strip().lower()
    if not re.fullmatch(r"ed25519:([0-9a-f]{16}|[0-9a-f]{64})", t):
        raise SeedError("bad --trust value, expected ed25519:<16 or 64 hex digits>")
    full = hashlib.sha256(pub).hexdigest()
    if not full.startswith(t[8:]):
        raise SeedError("signer %s is not the trusted signer %s" % (fingerprint(pub), trust))


def check_meta(meta):
    if not isinstance(meta, dict) or meta.get("v") != 1 or not isinstance(meta.get("name"), str):
        raise SeedError("malformed metadata")
    n, h = meta.get("size"), meta.get("sha256")
    if type(n) is not int or not 0 <= n <= MAX_SIZE:
        raise SeedError("bad payload size")
    if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
        raise SeedError("malformed metadata")
    return meta


def safe(text):
    """Escape control characters so seed metadata cannot drive the terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def split(raw):
    """Split seed bytes into (signed_msg, sig, decoder_end, meta_line, key_line, data_lines)."""
    if len(raw) > MAX_FILE:
        raise SeedError("file too large to be a seed")
    if not raw.endswith(b"\n"):
        raise SeedError("missing signature line")
    i = raw.rfind(b"\n", 0, len(raw) - 1) + 1
    if not raw[i:].startswith(b"#SIG:"):
        raise SeedError("missing signature line")
    sig, msg = _b64(raw[i + 5:-1]), raw[:i]
    j = msg.rfind(b"\n#META:") + 1
    if j == 0:
        raise SeedError("missing seed block")
    lines = msg[j:].split(b"\n")[:-1]
    if len(lines) < 3 or not lines[1].startswith(b"#KEY:") or any(
            not x.startswith(b"#DATA:") for x in lines[2:]):
        raise SeedError("malformed seed block")
    return msg, sig, j, lines[0], lines[1], lines[2:]


def parse_block(meta_line, data_lines):
    try:
        meta = json.loads(meta_line[6:])
    except (ValueError, RecursionError):
        raise SeedError("malformed metadata")
    return check_meta(meta), _b64(b"".join(x[6:] for x in data_lines))


def _b64(s):
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise SeedError("malformed base64")


def load(path, trust=None):
    """Parse and verify this file. Returns (meta, compressed_payload, raw_bytes, fingerprint)."""
    with open(path, "rb") as fh:
        raw = fh.read(MAX_FILE + 1)
    msg, sig, _, meta_line, key_line, data_lines = split(raw)
    pub = _b64(key_line[5:])
    if not ed25519_verify(pub, sig, msg):
        raise SeedError("SIGNATURE INVALID: file was modified or not signed by its embedded key")
    if trust is not None:
        check_trust(trust, pub)
    meta, data = parse_block(meta_line, data_lines)
    return meta, data, raw, fingerprint(pub)


def decode(meta, data):
    n = check_meta(meta)["size"]
    d = zlib.decompressobj()
    try:
        out = d.decompress(data, n + 1)
    except zlib.error:
        raise SeedError("corrupt payload")
    if len(out) != n or not d.eof or d.unused_data or d.unconsumed_tail:
        raise SeedError("payload size mismatch")
    if hashlib.sha256(out).hexdigest() != meta["sha256"]:
        raise SeedError("payload hash mismatch")
    return out


def _write(dest, blob, force):
    if dest == "-":
        sys.stdout.buffer.write(blob)
        sys.stdout.buffer.flush()
        return
    # never follow a symlink at dest; without --force never touch an existing path
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(dest, flags, 0o666), "wb") as fh:
        fh.write(blob)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Signed self-decoding seed (offline, stdlib only).")
    ap.add_argument("--trust", metavar="FP", help="require this signer, ed25519:<16 or 64 hex>")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify", help="check the signature over the whole file")
    sub.add_parser("info", help="verify, then show the seed's name, size, hash and signer")
    u = sub.add_parser("unpack", help="verify, then write the payload (use - for stdout)")
    u.add_argument("out")
    u.add_argument("--force", action="store_true", help="overwrite OUT if it exists")
    s = sub.add_parser("self", help="verify, then re-emit this file byte-for-byte (default stdout)")
    s.add_argument("out", nargs="?", default="-")
    s.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    try:
        meta, data, raw, fp = load(__file__, a.trust)
        if a.trust is None:
            print("WARNING: no --trust pin; anyone can sign a seed that passes", file=sys.stderr)
        if a.cmd == "verify":
            print("OK signature valid, signer %s" % fp)
        elif a.cmd == "info":
            print("name %s\nsize %d\nsha256 %s\nsigner %s\nfile bytes %d" % (
                safe(meta["name"]), meta["size"], meta["sha256"], fp, len(raw)))
            print("signer key sha256 %s" % hashlib.sha256(_b64(split(raw)[4][5:])).hexdigest())
        elif a.cmd == "unpack":
            _write(a.out, decode(meta, data), a.force)
        else:
            _write(a.out, raw, a.force)
    except (SeedError, OSError) as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
