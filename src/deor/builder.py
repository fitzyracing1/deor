"""Builder CLI: payload + Ed25519 private key file -> one self-decoding seed file.

Offline only. Private keys are read from a file path (or stdin with "-"), never taken
from argv values, never printed, never embedded in the output.
"""
import argparse
import base64
import hashlib
import json
import os
import stat
import sys
import zlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import stub as _stub

STUB = Path(__file__).with_name("stub.py")
MAX_PAYLOAD = _stub.MAX_SIZE
MAX_SEED = _stub.MAX_FILE
# sha256 of every decoder stub deor has ever shipped. `verify` refuses any other decoder, because
# running a seed runs its decoder, and a valid signature only says who wrote it, not that it is safe.
LEGACY_DECODERS = {
    "71104223c9acd789eec7b4124fdcb19494ad885766e3f740869544189d386641":
        "deor v1 decoder r1 (no size cap, unpinned verify passes silently)",
}
_KEY_MARKERS = (b"PRIVATE KEY-----", b"OPENSSH PRIVATE KEY")


class BuildError(Exception):
    pass


def fingerprint(pub: bytes) -> str:
    return "ed25519:" + hashlib.sha256(pub).hexdigest()[:16]


def _pub_raw(key) -> bytes:
    return key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def load_key(path: str) -> Ed25519PrivateKey:
    """Read a PEM (PKCS8) Ed25519 private key from a file path, or from stdin if path is "-"."""
    if path == "-":
        pem = sys.stdin.buffer.read(65536)
    else:
        if os.name == "posix" and os.stat(path).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            print(f"warning: key file {path} is readable by other users; chmod 600 it", file=sys.stderr)
        with open(path, "rb") as fh:
            pem = fh.read(65536)
    try:
        key = ser.load_pem_private_key(pem, password=None)
    except Exception:
        raise BuildError("could not read an unencrypted PEM private key")
    if not isinstance(key, Ed25519PrivateKey):
        raise BuildError("key is not an Ed25519 private key")
    return key


def keygen(path: str) -> str:
    """Create a new key file (0600, refuses to overwrite). Returns the public fingerprint only."""
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return fingerprint(_pub_raw(key))


def _open_new(path: str, force: bool):
    """Open for writing; refuse an existing path unless force, and never write through a symlink."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o644), "wb")


def build(payload: bytes, key: Ed25519PrivateKey, name: str, allow_private_key: bool = False) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise BuildError("payload too large")
    raw_priv = key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    if raw_priv in payload or base64.b64encode(raw_priv) in payload:
        raise BuildError("refusing to pack the signing key itself into a seed")
    if not allow_private_key and any(m in payload for m in _KEY_MARKERS):
        raise BuildError("payload looks like it contains a private key; pass --allow-private-key "
                         "if you really mean to publish it")
    stub = STUB.read_bytes()
    if not stub.endswith(b"\n"):
        raise BuildError("stub must end with a newline")
    meta = {"name": os.path.basename(name), "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload), "v": 1}
    data = base64.b64encode(zlib.compress(payload, 9))
    lines = [b"#META:" + json.dumps(meta, sort_keys=True, separators=(",", ":")).encode(),
             b"#KEY:" + base64.b64encode(_pub_raw(key))]
    lines += [b"#DATA:" + data[i:i + 76] for i in range(0, len(data), 76)] or [b"#DATA:"]
    body = stub + b"\n".join(lines) + b"\n"
    return body + b"#SIG:" + base64.b64encode(key.sign(body)) + b"\n"


def decoder_status(decoder: bytes) -> str | None:
    """'current', a legacy description, or None if this decoder was not shipped by deor."""
    if decoder == STUB.read_bytes():
        return "current"
    return LEGACY_DECODERS.get(hashlib.sha256(decoder).hexdigest())


def verify_file(seed: bytes, trust: str | None = None, any_decoder: bool = False) -> str:
    """Independent check: never executes seed code. Signature via `cryptography`, small-order keys
    refused, decoder must be one deor shipped, and the payload is fully decoded and hashed.
    Returns the fingerprint."""
    try:
        msg, sig, j, meta_line, key_line, data_lines = _stub.split(seed)
        pub = _stub._b64(key_line[5:])
        pt = _stub._pt(pub) if len(pub) == 32 else None
        if pt is None or _stub.small_order(pt):
            raise BuildError("SIGNATURE INVALID: embedded key is malformed or weak")
        if len(sig) != 64 or _stub._pt(sig[:32]) is None or _stub.small_order(_stub._pt(sig[:32])):
            raise BuildError("SIGNATURE INVALID")
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        except (InvalidSignature, ValueError):
            raise BuildError("SIGNATURE INVALID")
        if trust is not None:
            _stub.check_trust(trust, pub)
        if not any_decoder and decoder_status(msg[:j]) is None:
            raise BuildError("unknown decoder: signature is valid but the code in this seed is not a "
                             "decoder deor shipped. Do not run it")
        meta, data = _stub.parse_block(meta_line, data_lines)
        _stub.decode(meta, data)
    except _stub.SeedError as e:
        raise BuildError(str(e))
    return fingerprint(pub)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="deor", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="payload file + key file -> self-decoding seed")
    b.add_argument("payload")
    b.add_argument("--key", required=True, metavar="KEYFILE", help='private key file path, or "-" for stdin')
    b.add_argument("-o", "--out", required=True)
    b.add_argument("--force", action="store_true", help="overwrite OUT")
    k = sub.add_parser("keygen", help="create a new signing key file (0600); prints the fingerprint only")
    k.add_argument("path")
    v = sub.add_parser("verify", help="independently verify a seed file")
    v.add_argument("seed")
    v.add_argument("--trust", metavar="FP", help="require this signer, ed25519:<16 or 64 hex>")
    v.add_argument("--any-decoder", action="store_true",
                   help="accept a decoder deor did not ship (the seed's code is then unvetted)")
    b.add_argument("--allow-private-key", action="store_true",
                   help="allow a payload that contains private key material")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            print(keygen(a.path))
        elif a.cmd == "verify":
            with open(a.seed, "rb") as fh:
                seed = fh.read(MAX_SEED + 1)
            fp = verify_file(seed, a.trust, a.any_decoder)
            status = decoder_status(seed[:_stub.split(seed)[2]])
            print("OK signature valid, signer", fp)
            if status not in (None, "current"):
                print(f"note: legacy decoder: {status}; rebuild with the current deor", file=sys.stderr)
            if status is None:
                print("WARNING: unknown decoder accepted by --any-decoder; do not run this seed", file=sys.stderr)
            if a.trust is None:
                print("WARNING: no --trust pin; this proves integrity, not who signed it", file=sys.stderr)
        else:
            key = load_key(a.key)
            if a.key != "-" and os.path.exists(a.payload) and os.path.samefile(a.key, a.payload):
                raise BuildError("refusing to pack the signing key itself into a seed")
            with open(a.payload, "rb") as fh:
                payload = fh.read(MAX_PAYLOAD + 1)
            seed = build(payload, key, a.payload, a.allow_private_key)
            with _open_new(a.out, a.force) as fh:
                fh.write(seed)
            os.chmod(a.out, 0o755)
            print(f"wrote {a.out}: {len(seed)} bytes, signer {fingerprint(_pub_raw(key))}")
    except (BuildError, _stub.SeedError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
