# self-seed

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
python3 -m self_seed keygen signer.pem            # new key, 0600, prints only the fingerprint
python3 -m self_seed build payload.bin --key signer.pem -o payload.seed.py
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
python3 -m self_seed verify payload.seed.py       # independent check using `cryptography`
```

`unpack` and `self` never overwrite an existing file unless you pass
`--force`, and write nothing if verification fails. Exit code 1 means refused.

## File layout

```
<decoder stub: pure-Python Ed25519 verifier + CLI>   (~6 KB, src/self_seed/stub.py)
#META:{"name":...,"sha256":...,"size":...,"v":1}
#KEY:<base64 public key>
#DATA:<base64 of zlib(payload)>   (76-char lines)
#SIG:<base64 Ed25519 signature>   (must be the last line)
```

## Limits you should know about

- **A decoder can only vouch for itself.** If someone rewrites the decoder to
  print "OK", it will. The signature still fails under any independent
  Ed25519 check (`python3 -m self_seed verify`, or any other tool), so check
  untrusted seeds with a copy of the verifier you already trust.
- **The embedded key proves integrity, not identity.** Anyone can build a seed
  with their own key. Pin the signer with `--trust ed25519:<fingerprint>`
  (fingerprint = first 16 hex of SHA-256 of the public key, same as uasp).
- The pure-Python verifier is for verification only, takes about 30 ms, and is not
  constant-time (it handles only public data).
- Builds are deterministic for the same payload and key (same zlib version).
- Payloads are limited to 64 MiB; unpacking never expands beyond the signed size.

## Tests

```
pip install cryptography pytest
python3 -m pytest
```

Tests generate throwaway keys in a temp directory. No keys are stored in this repo.

## License

All rights reserved. Copyright (c) 2026 Joshua Martin Almeida. See `LICENSE`.
