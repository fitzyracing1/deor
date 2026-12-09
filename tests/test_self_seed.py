import base64
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from deor import builder

STUB = builder.STUB


@pytest.fixture()
def env(tmp_path):
    """Fresh throwaway key and payload in a temp dir; nothing secret is kept in the repo."""
    keyfile = tmp_path / "k.pem"
    fp = builder.keygen(str(keyfile))
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"signed seed payload\n" * 50 + os.urandom(64))
    seed = tmp_path / "seed.py"
    builder.main(["build", str(payload), "--key", str(keyfile), "-o", str(seed)])
    yield dict(dir=tmp_path, key=keyfile, fp=fp, payload=payload, seed=seed)
    for p in tmp_path.glob("*.pem"):  # throwaway keys do not outlive the test
        p.unlink()


def run(seed, *args, input=None):
    return subprocess.run([sys.executable, str(seed), *args], capture_output=True, input=input)


def tampered(seed: Path, old: bytes, new: bytes, name="t.py") -> Path:
    data = seed.read_bytes()
    assert old in data
    out = seed.with_name(name)
    out.write_bytes(data.replace(old, new, 1))
    return out


def test_round_trip(env):
    r = run(env["seed"], "verify")
    assert r.returncode == 0 and env["fp"].encode() in r.stdout
    out = env["dir"] / "out.bin"
    assert run(env["seed"], "unpack", str(out)).returncode == 0
    assert out.read_bytes() == env["payload"].read_bytes()
    assert run(env["seed"], "unpack", "-").stdout == env["payload"].read_bytes()
    assert builder.verify_file(env["seed"].read_bytes(), env["fp"]) == env["fp"]


def test_empty_and_large_payload(env):
    for name, data in (("empty", b""), ("big", os.urandom(300_000))):
        p = env["dir"] / name
        p.write_bytes(data)
        s = env["dir"] / (name + ".py")
        assert builder.main(["build", str(p), "--key", str(env["key"]), "-o", str(s)]) == 0
        assert run(s, "unpack", "-").stdout == data


def test_tamper_payload_fails(env):
    data = bytearray(env["seed"].read_bytes())
    i = data.rindex(b"#DATA:") + 20
    data[i] = ord("A") if data[i] != ord("A") else ord("B")
    bad = env["dir"] / "bad.py"
    bad.write_bytes(bytes(data))
    r = run(bad, "verify")
    assert r.returncode == 1 and b"REFUSED" in r.stderr
    with pytest.raises(builder.BuildError):
        builder.verify_file(bad.read_bytes())


def test_tamper_decoder_fails(env):
    # harmless-looking edits (a comment, a message string) are caught by the decoder itself
    for i, (old, new) in enumerate([(b"# deor v1", b"# deor v2"),
                                    (b'"REFUSED: %s"', b'"refused: %s"'),
                                    (b"OK signature valid", b"OK sig valid")]):
        bad = tampered(env["seed"], old, new, f"t{i}.py")
        r = run(bad, "verify")
        assert r.returncode == 1 and b"SIGNATURE INVALID" in r.stderr
        with pytest.raises(builder.BuildError):
            builder.verify_file(bad.read_bytes())
    # a broken decoder fails closed (crash, nonzero)
    assert run(tampered(env["seed"], b"def _mul(", b"def _mux(", "t9.py"), "verify").returncode != 0


def test_lying_decoder_is_caught_by_independent_verifier(env):
    """Known limit: a decoder rewritten to say OK will say OK. The independent verifier
    (builder `verify`, or any Ed25519 tool) still rejects it, as does a pinned fingerprint on a clean copy."""
    liar = tampered(env["seed"], b"    if len(pub) != 32 or len(sig) != 64:\n        return False",
                    b"    return True", "liar.py")
    assert run(liar, "verify").returncode == 0  # the liar lies about itself
    with pytest.raises(builder.BuildError):
        builder.verify_file(liar.read_bytes())
    assert builder.main(["verify", str(liar)]) == 1


def test_tamper_key_swap_and_appended_data_fail(env):
    other = env["dir"] / "other.pem"
    builder.keygen(str(other))
    k2 = builder.load_key(str(other))
    new_pub = base64.b64encode(builder._pub_raw(k2))
    old_pub = base64.b64encode(builder._pub_raw(builder.load_key(str(env["key"]))))
    assert run(tampered(env["seed"], old_pub, new_pub), "verify").returncode == 1
    app = env["dir"] / "app.py"
    app.write_bytes(env["seed"].read_bytes() + b"print('x')\n")
    assert run(app, "verify").returncode == 1


def test_trust_pin(env):
    assert run(env["seed"], "--trust", env["fp"], "verify").returncode == 0
    r = run(env["seed"], "--trust", "ed25519:0000000000000000", "verify")
    assert r.returncode == 1 and b"not the trusted signer" in r.stderr


def test_resigned_by_attacker_detected_by_pin(env):
    """A tampered decoder re-signed with the attacker's own key verifies, but not against the pin."""
    evil_key = env["dir"] / "evil.pem"
    builder.keygen(str(evil_key))
    evil = env["dir"] / "evil.py"
    # attacker rebuilds from the same payload with their own key
    builder.main(["build", str(env["payload"]), "--key", str(evil_key), "-o", str(evil)])
    assert run(evil, "verify").returncode == 0
    assert run(evil, "--trust", env["fp"], "verify").returncode == 1


def test_self_reproduction_byte_identical(env):
    seed = env["seed"]
    gen1 = env["dir"] / "gen1.py"
    assert run(seed, "self", str(gen1)).returncode == 0
    assert gen1.read_bytes() == seed.read_bytes()
    assert run(seed, "self").stdout == seed.read_bytes()
    gen2 = env["dir"] / "gen2.py"
    assert run(gen1, "self", str(gen2)).returncode == 0  # the copy reproduces itself too
    assert gen2.read_bytes() == seed.read_bytes()
    assert run(gen2, "verify").returncode == 0
    # refuses to overwrite without --force
    assert run(seed, "self", str(gen2)).returncode == 1
    assert run(seed, "self", str(gen2), "--force").returncode == 0


def test_unpack_and_self_refuse_on_bad_signature(env):
    bad = tampered(env["seed"], b"def _mul(", b"def _mux(")
    out = env["dir"] / "must-not-exist.bin"
    r = run(bad, "unpack", str(out))
    assert r.returncode == 1 and not out.exists() and r.stdout == b""
    r = run(bad, "unpack", "-")
    assert r.returncode == 1 and r.stdout == b""
    r = run(bad, "self")
    assert r.returncode == 1 and r.stdout == b""


def test_unpack_refuses_overwrite(env):
    out = env["dir"] / "o.bin"
    out.write_bytes(b"keep")
    assert run(env["seed"], "unpack", str(out)).returncode == 1
    assert out.read_bytes() == b"keep"


def test_pure_python_verifier_matches_cryptography(env):
    spec = importlib.util.spec_from_file_location("stubmod", STUB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    key = builder.load_key(str(env["key"]))
    pub = builder._pub_raw(key)
    for n in (0, 1, 31, 32, 1000):
        msg = os.urandom(n)
        sig = key.sign(msg)
        assert mod.ed25519_verify(pub, sig, msg)
        assert not mod.ed25519_verify(pub, sig, msg + b"x")
        bad = bytearray(sig)
        bad[5] ^= 1
        assert not mod.ed25519_verify(pub, bytes(bad), msg)
        bad = bytearray(sig)
        bad[40] ^= 1
        assert not mod.ed25519_verify(pub, bytes(bad), msg)
    # RFC 8032 test vector 1 (empty message)
    rpub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    rsig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert mod.ed25519_verify(rpub, rsig, b"")


def test_key_never_embedded_or_printed(env):
    pem = env["key"].read_bytes()
    body = b"".join(pem.splitlines()[1:-1])
    raw = base64.b64decode(body)[-32:]  # the 32-byte private scalar at the end of PKCS8
    seed_bytes = env["seed"].read_bytes()
    assert body not in seed_bytes and raw not in seed_bytes and base64.b64encode(raw) not in seed_bytes
    r = subprocess.run([sys.executable, "-m", "deor", "build", str(env["payload"]), "--key", str(env["key"]),
                        "-o", str(env["dir"] / "s2.py")], capture_output=True, text=True)
    assert body.decode() not in r.stdout + r.stderr and base64.b64encode(raw).decode() not in r.stdout + r.stderr


def test_key_from_stdin(env):
    out = env["dir"] / "stdin.py"
    r = subprocess.run([sys.executable, "-m", "deor", "build", str(env["payload"]), "--key", "-", "-o", str(out)],
                       input=env["key"].read_bytes(), capture_output=True)
    assert r.returncode == 0 and run(out, "verify").returncode == 0


def test_build_is_deterministic_and_refuses_overwrite(env):
    out2 = env["dir"] / "seed2.py"
    builder.main(["build", str(env["payload"]), "--key", str(env["key"]), "-o", str(out2)])
    assert out2.read_bytes() == env["seed"].read_bytes()
    assert builder.main(["build", str(env["payload"]), "--key", str(env["key"]), "-o", str(out2)]) == 1


def test_no_network_or_doublehub_in_sources():
    root = Path(__file__).resolve().parents[1] / "src" / "deor"
    text = "".join(p.read_text() for p in root.glob("*.py"))
    for banned in ("socket", "urllib", "http", "requests", "doublehub", "subprocess", "ssl"):
        assert f"import {banned}" not in text and f"from {banned}" not in text
    assert "import argparse, base64, hashlib, json, os, re, sys, zlib" in STUB.read_text()
