# deor

A **self-decoding seed** is one file that carries everything needed to rebuild
its contents: the decoder, the compressed payload, the signer's public key and
an Ed25519 signature. You need nothing but a stock Python 3 (standard library
only, no network, no `pip install`) to check it and unpack it.

The signature covers **every byte of the file before the signature line**,
which includes the decoder itself. Change one character of the payload, the
key or the decoder and verification fails.

It is also quine-like: `self` makes the file re-emit itself byte for byte, and
the copy does the same.

## Use

Build (needs `pip install cryptography`; the emitted seed does not):

```
python3 -m deor keygen signer.pem            # new key, 0600, prints only the fingerprint
python3 -m deor build payload.bin --key signer.pem -o payload.seed.py
```

`--key -` reads the PEM from stdin. Keys are only ever read from a file or
stdin, never passed or printed as argument values, and the private key is
never written into the seed.

Run the seed (stdlib only):

```
python3 payload.seed.py verify                    # signature over the whole file
python3 payload.seed.py info                      # name, size, sha256, signer
python3 payload.seed.py unpack out.bin            # refuses unless the signature is valid
python3 payload.seed.py self copy.seed.py         # re-emit itself identically (or to stdout)
python3 payload.seed.py --trust ed25519:<fp> verify   # also pin the signer
python3 -m deor verify payload.seed.py --trust ed25519:<fp>   # independent check, never runs the seed
```

`python3 -m deor verify` is the check to trust. It reads the seed as bytes and never runs
it, checks the signature with `cryptography`, refuses weak (small-order) keys, decodes and
hashes the whole payload, and refuses any decoder that deor did not ship. A valid
signature only tells you who wrote the file, not that its code is safe to run, so a seed
signed by someone's own key around a modified decoder fails with "unknown decoder".
`--any-decoder` overrides that check. The seed's code is then unvetted, so don't run it.

`--trust` takes `ed25519:<16 hex>` (the short fingerprint shown everywhere) or
`ed25519:<64 hex>` (the full SHA-256 of the public key, which `info` prints as `signer key
sha256`). It is case-insensitive. Any other value, including an empty one, is refused. Use
the 64-hex form when it matters: 16 hex is 64 bits, and a well-funded attacker could
brute-force a second key that matches it. Without `--trust`, both verifiers print a warning,
because anyone can make a seed that passes.

`build` refuses a payload that is the signing key or that contains private key material
(`-----BEGIN ... PRIVATE KEY-----`) unless you pass `--allow-private-key`. It warns if the
key file can be read by other users.

`unpack` and `self` never overwrite an existing file unless you pass
`--force`, never write through a symlink (not even with `--force`), and write nothing
if verification fails. Exit code 1 means refused. The payload name in the metadata is
only displayed, with control characters escaped, and is never used as a path.

## File layout

```
<decoder stub: pure-Python Ed25519 verifier + CLI>   (~6 KB, src/deor/stub.py)
#META:{"name":...,"sha256":...,"size":...,"v":1}
#KEY:<base64 public key>
#DATA:<base64 of zlib(payload)>   (76-char lines)
#SIG:<base64 Ed25519 signature>   (must be the last line)
```

## Limits you should know about

- **A decoder can only vouch for itself.** If someone rewrites the decoder to
  print "OK", it will. The signature still fails under any independent
  Ed25519 check (`python3 -m deor verify`, or any other tool), so check
  untrusted seeds with a copy of the verifier you already trust.
- **The embedded key proves integrity, not identity.** Anyone can build a seed
  with their own key. Pin the signer with `--trust ed25519:<fingerprint>`
  (fingerprint = first 16 hex of SHA-256 of the public key, same as uasp).
- The pure-Python verifier is for verification only, takes about 30 ms, and is not
  constant-time (it handles only public data).
- Builds are deterministic for the same payload and key (same zlib version).
- Payloads are limited to 64 MiB, both when you build and when you unpack. Seed files over
  100 MiB are refused before they are read. Unpacking never expands beyond the signed size.
- The Ed25519 check is cofactorless, follows RFC 8032, rejects S >= L and non-canonical
  points, and also rejects small-order keys and R values. OpenSSL alone accepts an identity
  key that "signs" every message.

## Compatibility

The seed format is unchanged (`"v":1`). Seeds built before this hardening (decoder r1)
still verify and unpack. `python3 -m deor verify` recognises the r1 decoder by its hash and
prints a note that it is legacy (r1 has no size cap and does not warn when unpinned).
Rebuild them to get decoder r2. Every decoder deor has shipped is listed in
`LEGACY_DECODERS` in `src/deor/builder.py`, and each new decoder revision must be added
there.

## Tests

```
pip install cryptography pytest
python3 -m pytest
```

Tests generate throwaway keys in a temp directory. No keys are stored in this repo.
`tests/test_attacks.py` keeps every attack from the security review as a regression test.
See `SECURITY.md`.

## License

All rights reserved. Copyright (c) 2026 Joshua Martin Almeida. See `LICENSE`.
