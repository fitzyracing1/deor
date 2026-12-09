#!/usr/bin/env python3
# self-seed v1 - a signed, self-decoding seed. Offline, Python standard library only.
# Usage: python3 THIS_FILE verify | info | unpack OUT | self [OUT]   [--trust ed25519:<fingerprint>]
# The signature (Ed25519, below) covers every byte of this file before the final #SIG line,
# including this decoder. All rights reserved.
import argparse, base64, hashlib, json, sys, zlib

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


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


def ed25519_verify(pub, sig, msg):
    """RFC 8032 Ed25519 verification, pure Python."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    a, r, s = _pt(pub), _pt(sig[:32]), int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= Q:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % Q
    l, rr = _mul(s, _G), _add(r, _mul(h, a))
    return (l[0] * rr[2] - rr[0] * l[2]) % P == 0 and (l[1] * rr[2] - rr[1] * l[2]) % P == 0


class SeedError(Exception):
    pass


def fingerprint(pub):
    return "ed25519:" + hashlib.sha256(pub).hexdigest()[:16]


def _b64(s):
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise SeedError("malformed base64")


def load(path, trust=None):
    """Parse and verify this file. Returns (meta, compressed_payload, raw_bytes, fingerprint)."""
    raw = open(path, "rb").read()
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
    pub = _b64(lines[1][5:])
    if not ed25519_verify(pub, sig, msg):
        raise SeedError("SIGNATURE INVALID: file was modified or not signed by its embedded key")
    fp = fingerprint(pub)
    if trust and trust != fp:
        raise SeedError("signer %s is not the trusted signer %s" % (fp, trust))
    try:
        meta = json.loads(lines[0][6:])
        data = _b64(b"".join(x[6:] for x in lines[2:]))
    except ValueError:
        raise SeedError("malformed metadata")
    return meta, data, raw, fp


def decode(meta, data):
    n = int(meta["size"])
    d = zlib.decompressobj()
    out = d.decompress(data, n + 1)
    if len(out) != n or not d.eof or d.unused_data:
        raise SeedError("payload size mismatch")
    if hashlib.sha256(out).hexdigest() != meta["sha256"]:
        raise SeedError("payload hash mismatch")
    return out


def _write(dest, blob, force):
    if dest == "-":
        sys.stdout.buffer.write(blob)
        sys.stdout.buffer.flush()
        return
    with open(dest, "wb" if force else "xb") as fh:
        fh.write(blob)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Signed self-decoding seed (offline, stdlib only).")
    ap.add_argument("--trust", metavar="FP", help="require this signer fingerprint, ed25519:<16 hex>")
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
        if a.cmd == "verify":
            print("OK signature valid, signer %s" % fp)
        elif a.cmd == "info":
            print("name %s\nsize %d\nsha256 %s\nsigner %s\nfile bytes %d" % (
                meta["name"], meta["size"], meta["sha256"], fp, len(raw)))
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
