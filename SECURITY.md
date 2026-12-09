# Security review (December 2026)

This is an internal adversarial review of deor's builder, trusted verifier and seed decoder.
It was run only against seeds and throwaway keys made for the review. Each attack is a
test in `tests/test_attacks.py`. **It is not an independent audit.**

| # | Attack | Result | Severity | Fix |
|---|--------|--------|----------|-----|
| 1 | Seed signed by the attacker's own key around a hostile decoder. `deor verify` (no pin) said OK, and the next step, `python3 seed info`, ran the attacker's code | Broke | High | The trusted verifier only accepts decoders deor shipped (hash allowlist). `--any-decoder` overrides it |
| 2 | Identity or small-order public key: R=rB, S=r "verifies" for every message, in both the pure-Python verifier and OpenSSL | Broke | Medium | Small-order A and R are rejected in both verifiers |
| 3 | `--trust ""` (for example `--trust "$FP"` with FP unset) silently turned pinning off | Broke | Medium | `--trust` is validated: `ed25519:` plus 16 or 64 hex, case-insensitive, and anything else is refused |
| 4 | 64-bit fingerprint pin open to a second-preimage brute force (about 2^64 work) | Weak | Medium | Full 64-hex pin accepted and printed by `info`. The short form is still supported for compatibility |
| 5 | Unpinned verify passed silently | Weak | Low | Both verifiers warn when there is no `--trust` |
| 6 | `unpack --force` / `self --force` / `build --force` wrote through a symlink at OUT | Broke | Medium | `O_NOFOLLOW`, so it never writes through a symlink |
| 7 | Signed metadata declaring a huge size (memory DoS on unpack, up to about 1000x the seed size) | Broke | Medium | Declared size capped at 64 MiB in the decoder |
| 8 | Hostile signed metadata (negative, string, bool or float size, bad sha256, wrong v, non-dict, deep JSON nesting, 1e400) caused a traceback and crash | Broke | Low | Strict metadata schema with a clean REFUSED |
| 9 | Corrupt zlib or bad base64 inside a validly signed seed caused a traceback | Broke | Low | Clean refusal. The trusted verifier now decodes and hashes the payload too |
| 10 | Terminal escape sequences in the payload name, printed by `info` | Broke | Low | Control characters escaped |
| 11 | Oversized file or `/dev/zero` read whole into memory by `verify` | Broke | Low | Reads are capped at 100 MiB (`MAX_FILE`) |
| 12 | Packing the signing key (or another private key) as the payload | Broke (footgun) | Medium | Refused. `--allow-private-key` opts in for other keys, and the signing key itself is always refused |
| 13 | Key file readable by group or others went unnoticed | Weak | Low | Warning on stderr, without the key |
| 14 | Byte flips in decoder, metadata, key, payload and signature | Held | n/a | Regression tests |
| 15 | Append, prepend, BOM, trailing whitespace, CRLF, second #SIG, homoglyph #SIG, extra #DATA, second #META | Held | n/a | Regression tests |
| 16 | Verifier and decoder reading different regions | Held | n/a | Shared parser, and the decoder region must equal a shipped stub byte for byte |
| 17 | RFC 8032 vectors 1-3, S >= L malleability, non-canonical y, x=0 with sign bit, random cross-check against OpenSSL | Held | n/a | Regression tests |
| 18 | Decompression bomb under a small declared size | Held | n/a | Already bounded at size+1 bytes |
| 19 | Path traversal or absolute path in metadata name | Held | n/a | The name is never used as a path |
| 20 | `self` emitting a different file | Held | n/a | It emits the exact bytes it verified (read once) |
| 21 | keygen mode under umask 0, overwrite, symlink at path | Held | n/a | 0600 with `O_EXCL` |
| 22 | Key contents echoed in errors (file or stdin) | Held | n/a | Regression tests |
| 23 | Build reproducibility | Held | n/a | Deterministic for the same payload bytes, basename, key and zlib version |
| 24 | Trusted verifier executing seed code | Held | n/a | Regression test with a side-effecting decoder |

## Known limits (not fixed)

- A seed's own decoder can only vouch for itself. Use `python3 -m deor verify`.
- Deterministic builds depend on the zlib version.
- The pure-Python verifier is not constant-time. It only handles public data.
- There is no key revocation, expiry, timestamp or transparency log. A leaked key signs forever.
- No independent third-party audit has been done yet.
