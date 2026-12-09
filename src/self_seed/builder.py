"""Builder CLI: payload + Ed25519 private key file -> one self-decoding seed file.

Offline only. Private keys are read from a file path (or stdin with "-"), never taken
from argv values, never printed, never embedded in the output.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import zlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

STUB = Path(__file__).with_name("stub.py")
MAX_PAYLOAD = 64 * 1024 * 1024


class BuildError(Exception):
    pass


def fingerprint(pub: bytes) -> str:
    return "ed25519:" + hashlib.sha256(pub).hexdigest()[:16]


def _pub_raw(key) -> bytes:
    return key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def load_key(path: str) -> Ed25519PrivateKey:
    """Read a PEM (PKCS8) Ed25519 private key from a file path, or from stdin if path is "-"."""
    pem = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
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


def build(payload: bytes, key: Ed25519PrivateKey, name: str) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise BuildError("payload too large")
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


def verify_file(seed: bytes, trust: str | None = None) -> str:
    """Independent check (uses `cryptography`, not the seed's own decoder). Returns fingerprint."""
    if not seed.endswith(b"\n"):
        raise BuildError("missing signature line")
    i = seed.rfind(b"\n", 0, len(seed) - 1) + 1
    if not seed[i:].startswith(b"#SIG:"):
        raise BuildError("missing signature line")
    msg = seed[:i]
    j = msg.rfind(b"\n#META:") + 1
    lines = msg[j:].split(b"\n")
    if j == 0 or len(lines) < 3 or not lines[1].startswith(b"#KEY:"):
        raise BuildError("malformed seed")
    try:
        pub = base64.b64decode(lines[1][5:], validate=True)
        sig = base64.b64decode(seed[i + 5:-1], validate=True)
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
    except (InvalidSignature, ValueError):
        raise BuildError("SIGNATURE INVALID")
    fp = fingerprint(pub)
    if trust and trust != fp:
        raise BuildError(f"signer {fp} is not the trusted signer {trust}")
    return fp


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="self-seed", description=__doc__.split("\n")[0])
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
    v.add_argument("--trust", metavar="FP")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            print(keygen(a.path))
        elif a.cmd == "verify":
            print("OK signature valid, signer", verify_file(Path(a.seed).read_bytes(), a.trust))
        else:
            key = load_key(a.key)
            payload = Path(a.payload).read_bytes()
            seed = build(payload, key, a.payload)
            with open(a.out, "wb" if a.force else "xb") as fh:
                fh.write(seed)
            os.chmod(a.out, 0o755)
            print(f"wrote {a.out}: {len(seed)} bytes, signer {fingerprint(_pub_raw(key))}")
    except (BuildError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
