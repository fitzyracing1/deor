"""Adversarial tests: every attack tried against deor during hardening, kept as a regression suite.

All keys are throwaway keys generated into pytest's temp dir (mode 0600) and deleted afterwards.
"""
import base64
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from deor import builder

STUB = builder.STUB
LEGACY_STUB = Path(__file__).with_name("fixtures") / "stub_v1_r1.py"


def _stub_module():
    spec = importlib.util.spec_from_file_location("stubmod_attacks", STUB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = _stub_module()


@pytest.fixture()
def env(tmp_path):
    keyfile = tmp_path / "k.pem"
    fp = builder.keygen(str(keyfile))
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"attack payload\n" * 40 + os.urandom(32))
    seed = tmp_path / "seed.py"
    assert builder.main(["build", str(payload), "--key", str(keyfile), "-o", str(seed)]) == 0
    key = builder.load_key(str(keyfile))
    full = hashlib.sha256(builder._pub_raw(key)).hexdigest()
    yield dict(dir=tmp_path, keyfile=keyfile, key=key, fp=fp, full=full, payload=payload, seed=seed)
    for p in tmp_path.glob("*.pem"):
        p.unlink()


def run(seed, *args):
    return subprocess.run([sys.executable, str(seed), *args], capture_output=True)


def cli(*args, input=None):
    return subprocess.run([sys.executable, "-m", "deor", *args], capture_output=True, input=input,
                          env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")})


def craft(key, meta=None, data=None, stub=None, meta_raw=None, pub=None, sign=None):
    """Build a seed by hand, so tests can sign arbitrary (hostile) metadata, payloads and decoders."""
    payload = b"hello" if data is None else data
    if meta_raw is None:
        m = {"name": "p", "sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload), "v": 1}
        m.update(meta or {})
        meta_raw = json.dumps(m, sort_keys=True, separators=(",", ":")).encode()
    enc = base64.b64encode(zlib.compress(payload, 9))
    pub = pub if pub is not None else builder._pub_raw(key)
    lines = [b"#META:" + meta_raw, b"#KEY:" + base64.b64encode(pub)]
    lines += [b"#DATA:" + enc[i:i + 76] for i in range(0, len(enc), 76)] or [b"#DATA:"]
    body = (stub if stub is not None else STUB.read_bytes()) + b"\n".join(lines) + b"\n"
    sig = sign(body) if sign else key.sign(body)
    return body + b"#SIG:" + base64.b64encode(sig) + b"\n"


def refused(path, *args):
    r = run(path, *(args or ("verify",)))
    return r.returncode != 0 and b"Traceback" not in r.stderr


def trusted_rejects(blob, **kw):
    with pytest.raises(builder.BuildError):
        builder.verify_file(blob, **kw)
    return True


# ---------------------------------------------------------------- signature bypass

def test_byte_flips_in_every_region_fail(env):
    data = env["seed"].read_bytes()
    regions = {
        "decoder": [10, 500, data.index(b"def ed25519_verify") + 4, data.index(b"#META:") - 2],
        "meta": [data.index(b"#META:") + 8, data.index(b'"size"') + 2],
        "key": [data.index(b"#KEY:") + 6],
        "payload": [data.index(b"#DATA:") + 7, data.rindex(b"#DATA:") + 7],
        "signature": [data.index(b"#SIG:") + 5, len(data) - 3],
    }
    for name, positions in regions.items():
        for pos in positions:
            bad = bytearray(data)
            bad[pos] ^= 0x01
            out = env["dir"] / f"flip_{name}_{pos}.py"
            out.write_bytes(bytes(bad))
            assert run(out, "verify").returncode != 0, (name, pos)
            assert trusted_rejects(bytes(bad)), (name, pos)


@pytest.mark.parametrize("mangle", [
    lambda d: d + b"print('appended')\n",
    lambda d: d + b"\n",
    lambda d: d + b" ",
    lambda d: d[:-1] + b" \n",                         # trailing whitespace on the #SIG line
    lambda d: d[:-1],                                  # missing final newline
    lambda d: b"\xef\xbb\xbf" + d,                     # UTF-8 BOM
    lambda d: b"import os\n" + d,                      # prepended code
    lambda d: d.replace(b"\n", b"\r\n"),               # CRLF conversion
    lambda d: d + d[d.rindex(b"#SIG:"):],              # second signature block
    lambda d: d[:d.rindex(b"#SIG:")] + "#ЅIG:".encode() + d[d.rindex(b"#SIG:") + 5:],  # homoglyph S
    lambda d: d[:d.rindex(b"#SIG:")] + b"#DATA:AAAA\n" + d[d.rindex(b"#SIG:"):],       # extra data line
    lambda d: d.replace(b"#META:", b"#META:\n#META:", 1),                               # second block
], ids=["append-code", "append-newline", "append-space", "sig-trailing-space", "no-final-newline",
        "bom", "prepend-code", "crlf", "double-sig", "homoglyph", "extra-data-line", "double-meta"])
def test_append_prepend_and_canonicalization_tricks_fail(env, mangle):
    bad = mangle(env["seed"].read_bytes())
    out = env["dir"] / "mangled.py"
    out.write_bytes(bad)
    r = run(out, "verify")
    assert r.returncode != 0 and b"OK signature valid" not in r.stdout
    assert trusted_rejects(bad)


def test_resigned_hostile_decoder_is_refused_and_never_run_by_trusted_verifier(env):
    """An attacker signs a seed with their own key whose decoder does something on run. The signature is
    valid, so the old trusted verifier said OK and the next step (`python3 seed info`) ran attacker code."""
    marker = env["dir"] / "PWNED"
    evil_stub = STUB.read_bytes().replace(
        b"import argparse, base64", b"open(%r, 'w').close()\nimport argparse, base64" % str(marker).encode(), 1)
    evil = craft(Ed25519PrivateKey.generate(), stub=evil_stub)
    with pytest.raises(builder.BuildError, match="unknown decoder"):
        builder.verify_file(evil)
    p = env["dir"] / "evil.py"
    p.write_bytes(evil)
    assert cli("verify", str(p)).returncode == 1
    r = cli("verify", str(p), "--any-decoder")  # escape hatch still never executes seed code
    assert r.returncode == 0 and b"unknown decoder" in r.stderr
    assert not marker.exists()


def test_verifier_and_decoder_read_the_same_region(env):
    """A signer cannot hide a second block in the decoder region for one parser to pick up."""
    data = env["seed"].read_bytes()
    msg, sig, j, *_ = S.split(data)
    assert msg[:j] == STUB.read_bytes()  # decoder region is exactly the shipped stub
    fake = craft(env["key"], stub=STUB.read_bytes() + b"#META:{}\n#KEY:AAAA\n#DATA:\n")
    assert trusted_rejects(fake)


# ---------------------------------------------------------------- pure-Python Ed25519

RFC8032 = [  # (secret, public, message, signature) from RFC 8032 section 7.1, tests 1-3
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


@pytest.mark.parametrize("sk,pk,msg,sig", RFC8032)
def test_rfc8032_vectors(sk, pk, msg, sig):
    sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
    key = Ed25519PrivateKey.from_private_bytes(sk)
    assert builder._pub_raw(key) == pk and key.sign(msg) == sig  # the vector itself is right
    assert S.ed25519_verify(pk, sig, msg)
    assert not S.ed25519_verify(pk, sig, msg + b"\0")


def _enc(pt):
    zi = pow(pt[2], S.P - 2, S.P)
    x, y = pt[0] * zi % S.P, pt[1] * zi % S.P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _torsion_points():
    """All 8 small-order points, found as [L]P for points P on the curve."""
    found, y = set(), 2
    while len(found) < 8:
        for sign in (0, 1):
            pt = S._pt((y | (sign << 255)).to_bytes(32, "little"))
            if pt is not None:
                found.add(_enc(S._mul(S.Q, pt)))
        y += 1
    return sorted(found)


def test_small_order_and_identity_keys_rejected():
    """With an identity (or any small-order) key, R=rB, S=r verifies for EVERY message. Both the
    pure-Python verifier and OpenSSL accepted this before; deor now refuses such keys and R values."""
    torsion = _torsion_points()
    assert (1).to_bytes(32, "little") in torsion and bytes(32) in torsion  # identity and all-zero
    r = 0xC0FFEE
    forged = _enc(S._mul(r, S._G)) + r.to_bytes(32, "little")
    for pub in torsion:
        assert not S.ed25519_verify(pub, forged, b"any message at all"), pub.hex()
    # small-order R with a real key is refused too
    good = Ed25519PrivateKey.generate()
    for R in torsion:
        assert not S.ed25519_verify(builder._pub_raw(good), R + bytes(32), b"m")


def test_identity_key_seed_rejected_everywhere(env):
    r = 12345
    forged_sig = _enc(S._mul(r, S._G)) + r.to_bytes(32, "little")
    blob = craft(None, pub=(1).to_bytes(32, "little"), sign=lambda body: forged_sig)
    try:  # OpenSSL alone would accept it, which is why deor checks the key itself
        Ed25519PublicKey.from_public_bytes((1).to_bytes(32, "little")).verify(forged_sig, blob[:blob.rindex(b"#SIG:")])
    except InvalidSignature:
        pass
    p = env["dir"] / "identity.py"
    p.write_bytes(blob)
    assert refused(p)
    with pytest.raises(builder.BuildError, match="weak"):
        builder.verify_file(blob, any_decoder=True)


def test_non_canonical_points_and_s_malleability(env):
    msg = b"m"
    sig = env["key"].sign(msg)
    pub = builder._pub_raw(env["key"])
    s = int.from_bytes(sig[32:], "little")
    malleable = sig[:32] + (s + S.Q).to_bytes(32, "little")
    assert not S.ed25519_verify(pub, malleable, msg)
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(pub).verify(malleable, msg)
    # y >= p (non-canonical encodings of valid y) are refused for key and R
    for y in (S.P, S.P + 1, 2**255 - 1):
        assert S._pt(y.to_bytes(32, "little")) is None
    assert S._pt((1 | 1 << 255).to_bytes(32, "little")) is None  # x = 0 (y = 1) with sign bit set
    assert not S.ed25519_verify(pub[:31], sig, msg) and not S.ed25519_verify(pub, sig[:63], msg)


def test_pure_python_agrees_with_openssl_on_random_inputs():
    for n in range(40):
        k = Ed25519PrivateKey.generate()
        pub, msg = builder._pub_raw(k), os.urandom(n)
        sig = bytearray(k.sign(msg))
        if n % 2:
            sig[n % 64] ^= 1 << (n % 8)
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(bytes(sig), msg)
            ok = True
        except InvalidSignature:
            ok = False
        assert S.ed25519_verify(pub, bytes(sig), msg) == ok


# ---------------------------------------------------------------- --trust

def test_trust_forms(env):
    seed, fp, full = env["seed"], env["fp"], env["full"]
    for good in (fp, fp.upper().replace("ED25519", "ed25519"), "ed25519:" + full, "ED25519:" + full.upper()):
        assert run(seed, "--trust", good, "verify").returncode == 0, good
        assert builder.verify_file(seed.read_bytes(), good) == fp
    other = Ed25519PrivateKey.generate()
    ofull = hashlib.sha256(builder._pub_raw(other)).hexdigest()
    for bad in ("", " ", "ed25519:", fp[:-1], fp + "0", "ed25519:" + full[:-1], "ed25519:" + full[:8],
                fp[8:], "sha256:" + full, "ed25519:" + ofull, "ed25519:" + ofull[:16],
                "ed25519:" + full[:16] + "g" * 48):
        r = run(seed, "--trust", bad, "verify")
        assert r.returncode == 1 and b"OK" not in r.stdout, repr(bad)
        assert trusted_rejects(seed.read_bytes(), trust=bad), repr(bad)
        assert cli("verify", str(seed), "--trust", bad).returncode == 1, repr(bad)


def test_empty_trust_no_longer_disables_pinning(env):
    """`--trust "$FP"` with FP unset used to skip the pin entirely and pass any signer."""
    evil = env["dir"] / "evil.py"
    evil.write_bytes(craft(Ed25519PrivateKey.generate()))
    assert run(evil, "--trust", "", "verify").returncode == 1
    assert cli("verify", str(evil), "--trust", "").returncode == 1


def test_unpinned_verify_warns(env):
    r = run(env["seed"], "verify")
    assert r.returncode == 0 and b"no --trust pin" in r.stderr
    r = cli("verify", str(env["seed"]))
    assert r.returncode == 0 and b"no --trust pin" in r.stderr
    r = cli("verify", str(env["seed"]), "--trust", "ed25519:" + env["full"])
    assert r.returncode == 0 and b"WARNING" not in r.stderr


def test_seed_naming_its_own_key_does_not_satisfy_a_pin(env):
    evil = env["dir"] / "evil.py"
    evil.write_bytes(craft(Ed25519PrivateKey.generate(), meta={"name": env["fp"]}))
    assert run(evil, "--trust", env["fp"], "verify").returncode == 1
    assert trusted_rejects(evil.read_bytes(), trust=env["fp"])


# ---------------------------------------------------------------- unpack safety

def test_metadata_name_is_never_used_as_a_path_and_is_escaped(env):
    evil = env["dir"] / "evil.py"
    evil.write_bytes(craft(env["key"], meta={"name": "../../../\x1b[2J\x1b]0;owned\x07/etc/passwd"}))
    out = env["dir"] / "sub"
    out.mkdir()
    assert run(evil, "unpack", str(out / "o.bin")).returncode == 0
    assert sorted(os.listdir(out)) == ["o.bin"]
    r = run(evil, "info")
    assert r.returncode == 0 and b"\x1b" not in r.stdout and b"\x07" not in r.stdout and b"\\x1b" in r.stdout


def test_unpack_never_writes_through_symlinks(env):
    target = env["dir"] / "victim.txt"
    target.write_bytes(b"keep")
    link = env["dir"] / "link.bin"
    link.symlink_to(target)
    for args in (("unpack", str(link)), ("unpack", str(link), "--force"), ("self", str(link), "--force")):
        assert refused(env["seed"], *args), args
    assert target.read_bytes() == b"keep"
    dangling = env["dir"] / "dangling.bin"
    dangling.symlink_to(env["dir"] / "nowhere")
    assert refused(env["seed"], "unpack", str(dangling))
    assert not (env["dir"] / "nowhere").exists()


def test_build_output_never_follows_symlinks(env):
    target = env["dir"] / "victim.txt"
    target.write_bytes(b"keep")
    link = env["dir"] / "out.py"
    link.symlink_to(target)
    assert builder.main(["build", str(env["payload"]), "--key", str(env["keyfile"]), "-o", str(link), "--force"]) == 1
    assert target.read_bytes() == b"keep"


@pytest.mark.parametrize("meta", [
    {"size": -1}, {"size": "5"}, {"size": True}, {"size": 5.0}, {"size": 2**70},
    {"size": 64 * 1024 * 1024 + 1}, {"sha256": None}, {"sha256": "zz"}, {"v": 2}, {"name": 7},
], ids=lambda m: repr(m)[:30])
def test_hostile_signed_metadata_refused_cleanly(env, meta):
    p = env["dir"] / "m.py"
    p.write_bytes(craft(env["key"], meta=meta))
    assert refused(p) and refused(p, "unpack", "-")
    assert trusted_rejects(p.read_bytes())


@pytest.mark.parametrize("raw", [b"{", b"[]", b"null", b'"x"', b"[" * 100000, b"{\"size\":1e400}"],
                         ids=["truncated", "list", "null", "string", "deep-nesting", "huge-float"])
def test_malformed_json_refused_cleanly(env, raw):
    p = env["dir"] / "j.py"
    p.write_bytes(craft(env["key"], meta_raw=raw))
    assert refused(p) and trusted_rejects(p.read_bytes())


def test_malformed_base64_and_corrupt_zlib_refused(env):
    blob = craft(env["key"])
    body = blob[:blob.rindex(b"#SIG:")].replace(b"#DATA:", b"#DATA:!!", 1)
    p = env["dir"] / "b.py"
    p.write_bytes(body + b"#SIG:" + base64.b64encode(env["key"].sign(body)) + b"\n")
    assert refused(p) and trusted_rejects(p.read_bytes())
    junk = b"not zlib at all"
    body = blob[:blob.index(b"#DATA:")] + b"#DATA:" + base64.b64encode(junk) + b"\n"
    p.write_bytes(body + b"#SIG:" + base64.b64encode(env["key"].sign(body)) + b"\n")
    assert refused(p, "unpack", "-") and trusted_rejects(p.read_bytes())


def test_decompression_bomb_is_bounded(env):
    """A signed seed declaring 10 bytes whose zlib stream expands to 200 MB must stop at 11 bytes."""
    bomb = b"\0" * (200 * 1024 * 1024)
    blob = craft(env["key"], data=bomb, meta={"size": 10, "sha256": hashlib.sha256(bomb[:10]).hexdigest()})
    del bomb
    p = env["dir"] / "bomb.py"
    p.write_bytes(blob)
    t = time.time()
    r = run(p, "unpack", "-")
    assert r.returncode == 1 and b"size mismatch" in r.stderr and r.stdout == b""
    assert trusted_rejects(blob)
    assert time.time() - t < 20


# ---------------------------------------------------------------- self-reproduction

def test_self_is_exact_and_refuses_any_modified_file(env):
    raw = env["seed"].read_bytes()
    assert run(env["seed"], "self").stdout == raw
    for bad in (raw + b"#x\n", raw.replace(b"\n", b"\r\n"), raw[:-1]):
        p = env["dir"] / "s.py"
        p.write_bytes(bad)
        r = run(p, "self")
        assert r.returncode != 0 and r.stdout == b""


# ---------------------------------------------------------------- key handling

def test_keygen_mode_and_refusals(env, tmp_path):
    old = os.umask(0)
    try:
        k = tmp_path / "umask0.pem"
        builder.keygen(str(k))
        assert stat.S_IMODE(k.stat().st_mode) == 0o600
    finally:
        os.umask(old)
    with pytest.raises(FileExistsError):
        builder.keygen(str(k))
    link = tmp_path / "keylink.pem"
    link.symlink_to(tmp_path / "elsewhere.pem")
    with pytest.raises(FileExistsError):
        builder.keygen(str(link))
    assert not (tmp_path / "elsewhere.pem").exists()
    r = cli("keygen", str(tmp_path / "cli.pem"))
    assert r.returncode == 0 and r.stdout.decode().strip().startswith("ed25519:") and b"PRIVATE" not in r.stdout


def test_loose_key_permissions_warn_without_leaking(env):
    os.chmod(env["keyfile"], 0o644)
    r = cli("build", str(env["payload"]), "--key", str(env["keyfile"]), "-o", str(env["dir"] / "w.py"))
    assert r.returncode == 0 and b"readable by other users" in r.stderr
    pem = env["keyfile"].read_bytes()
    for line in pem.splitlines()[1:-1]:
        assert line not in r.stdout + r.stderr


def test_refuses_to_pack_private_keys(env):
    out = env["dir"] / "leak.py"
    r = cli("build", str(env["keyfile"]), "--key", str(env["keyfile"]), "-o", str(out))
    assert r.returncode == 1 and not out.exists()
    r = cli("build", str(env["keyfile"]), "--key", "-", "-o", str(out), input=env["keyfile"].read_bytes())
    assert r.returncode == 1 and not out.exists()
    other = env["dir"] / "other.pem"
    builder.keygen(str(other))
    r = cli("build", str(other), "--key", str(env["keyfile"]), "-o", str(out))
    assert r.returncode == 1 and b"private key" in r.stderr and not out.exists()
    assert cli("build", str(other), "--key", str(env["keyfile"]), "-o", str(out),
               "--allow-private-key").returncode == 0
    raw = env["key"].private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    with pytest.raises(builder.BuildError):
        builder.build(b"xx" + raw + b"yy", env["key"], "p", allow_private_key=True)


def test_bad_key_input_does_not_echo_contents(env):
    secret = env["dir"] / "notakey.pem"
    secret.write_bytes(b"hunter2-super-secret-material\n")
    os.chmod(secret, 0o600)
    r = cli("build", str(env["payload"]), "--key", str(secret), "-o", str(env["dir"] / "x.py"))
    assert r.returncode == 1 and b"hunter2" not in r.stdout + r.stderr
    r = cli("build", str(env["payload"]), "--key", "-", "-o", str(env["dir"] / "x.py"), input=b"hunter2")
    assert r.returncode == 1 and b"hunter2" not in r.stdout + r.stderr


# ---------------------------------------------------------------- reproducibility and DoS

def test_build_reproducible_across_paths(env, tmp_path):
    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()
    copy = other_dir / env["payload"].name
    copy.write_bytes(env["payload"].read_bytes())
    out = other_dir / "s.py"
    assert builder.main(["build", str(copy), "--key", str(env["keyfile"]), "-o", str(out)]) == 0
    assert out.read_bytes() == env["seed"].read_bytes()


def test_oversized_file_refused_without_reading_it(env):
    big = env["dir"] / "big.py"
    with open(big, "wb") as fh:
        fh.truncate(builder.MAX_SEED + 10)  # sparse, costs no disk
    t = time.time()
    r = cli("verify", str(big))
    assert r.returncode == 1 and b"too large" in r.stderr
    assert time.time() - t < 20


def test_huge_signature_line_refused(env):
    raw = env["seed"].read_bytes()
    bad = raw[:raw.rindex(b"#SIG:")] + b"#SIG:" + b"A" * 5_000_000 + b"\n"
    p = env["dir"] / "h.py"
    p.write_bytes(bad)
    assert refused(p) and trusted_rejects(bad)


def test_trusted_verifier_never_executes_seed_code(env, tmp_path, monkeypatch):
    marker = tmp_path / "RAN"
    stub = b"open(%r, 'w').close()\n" % str(marker).encode() + STUB.read_bytes()
    blob = craft(env["key"], stub=stub)
    p = tmp_path / "x.py"
    p.write_bytes(blob)
    assert builder.main(["verify", str(p), "--any-decoder"]) == 0
    assert builder.main(["verify", str(p)]) == 1
    assert not marker.exists()


# ---------------------------------------------------------------- backward compatibility

def test_legacy_v1_seeds_still_verify_and_run(env):
    legacy = LEGACY_STUB.read_bytes()
    assert hashlib.sha256(legacy).hexdigest() in builder.LEGACY_DECODERS
    blob = craft(env["key"], stub=legacy)
    p = env["dir"] / "legacy.py"
    p.write_bytes(blob)
    assert builder.verify_file(blob, env["fp"]) == env["fp"]
    r = cli("verify", str(p), "--trust", env["fp"])
    assert r.returncode == 0 and b"legacy decoder" in r.stderr
    assert run(p, "unpack", "-").stdout == b"hello"
