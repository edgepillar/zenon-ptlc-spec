# Zenon PTLC adaptor profile v1

Status is **Draft**. This document defines an offline single-signer
secp256k1 adaptor profile. Cross-language agreement and independent crypto
review are required before an implementation uses it with private inputs.

## Notation

Use the secp256k1 field prime `p`, group order `n`, and generator `G` from
BIP340. `b32(x)` encodes a nonnegative integer as 32 big-endian bytes.
`int(b)` decodes an unsigned big-endian integer. `x(P)` below denotes the
32-byte encoding of the x-coordinate. `lift_x` selects the even-y point.
`tagged_hash(tag, b)` is `SHA256(SHA256(tag) || SHA256(tag) || b)`. Tags in
this profile are ASCII bytes. [BIP340](https://bips.dev/340/).

`compressed(P)` is the one-byte SEC1 parity prefix followed by `x(P)`.
The prefix is `02` for even y and `03` for odd y. Decode succeeds only for
exactly 33 bytes with either prefix and an x-coordinate in `[0, p)` that
lifts to a finite curve point.

## Wire encoding

```text
offset  length  encoding
0       33      compressed(R_raw)
33      32      b32(s_hat)
```

Require exactly 65 bytes. Require `0 < s_hat < n` before using the scalar.
Reject values outside this interval before modular arithmetic. `R_raw` is
the adapted nonce point before parity normalization. For the verified
equations, set `epsilon = +1` when `R_raw` has even y and `-1` otherwise.
The even-y nonce point is `R = epsilon*R_raw`.

The mapping applies to the nonzero canonical scalar subset of
`schnorr_fun::EncryptedSignature`.

| Wire value | `schnorr_fun` field | Inverse |
| --- | --- | --- |
| `wire[1:33]` | `r_x_hex` and even-y point `R` | Use these same x-coordinate bytes |
| `wire[0]` | `needs_negation = (prefix == 03)` | Prefix `03` for `true`, `02` for `false` |
| `wire[33:65]` | `s_hat_hex` | Use these same scalar bytes after range validation |

The `r_x_hex` and `s_hat_hex` fixture fields use exactly 64 lowercase hex
characters. `needs_negation` is a JSON boolean. Reconstructing the wire from
the even-y point alone would lose the odd case. A library scalar of zero has
no v1 encoding. [Pinned Rust consumer](https://github.com/edgepillar/ptlc-research/blob/e6ee348c6520a2a0862e421347547dfeca346356/public_crypto/src/lib.rs).

## Nonce transcript

The signer takes a nonzero scalar `d0 < n`, a finite adaptor point `T`, a
32-byte message digest `m`, and 32 auxiliary bytes `a`. Normalize the
signing scalar so that `P = d*G` has even y. Set `d = d0` if `d0*G` has even
y and `d = n - d0` otherwise.

```text
masked = b32(d) XOR tagged_hash("BIP0340/aux", a)
nonce_input = masked || x(P) || compressed(T) || m
nonce_hash = tagged_hash("Zenon/PTLC/v1/adaptor/nonce", nonce_input)
k = int(nonce_hash) mod n
R_raw = k*G + T
```

The transcript has fixed field lengths `32 || 32 || 33 || 32`. Implementations
must bind the full compressed adaptor point, including its parity byte.
If `k = 0` or `R_raw` is infinite, abort this invocation. The transcript has
no implicit counter or retry path. The fixtures use deterministic public
auxiliary bytes. Generation and custody of auxiliary randomness for private
inputs require a separate implementation review.

## Equations and acceptance

Use `e = int(tagged_hash("BIP0340/challenge", x(R) || x(P) || m)) mod n`.
Set `s_hat = (epsilon*k + e*d) mod n`. Refuse a zero `s_hat`.

To verify a pre-signature, decode the BIP340 public key as a 32-byte x-only
key and recover `P` with `lift_x`. Decode the adaptor point as a 33-byte SEC1
point. Require the wire encoding above and an exactly 32-byte message digest.
Require `s_hat*G = R - epsilon*T + e*P`.

To complete, first verify the pre-signature and require a canonical
nonzero scalar `t` with `t*G = T`. Set `s = (s_hat + epsilon*t) mod n` and
emit the BIP340 signature `x(R) || b32(s)`. A BIP340 scalar permits zero
and must be below `n`. Verify the result against `P` and `m`.

To extract, require a verified pre-signature and a 64-byte completed BIP340
signature for the same key and message. Require its first 32 bytes to
equal `x(R)` exactly. Then compute `t = epsilon*(s - s_hat) mod n`. Refuse
zero and require `t*G = T` before returning the witness.

## Adjacent input checks

The shared test file also includes independent checks at protocol boundaries.
They do not alter the existing Go-Zenon ABI or consensus message rules.

- For an Ed25519 key field in a profile that requires a prime-order key,
  require canonical point decoding, a nonidentity point and prime-subgroup
  membership. The neutral encoding is refused.
- A fixed NoM user recipient is exactly 20 decoded bytes, with class byte
  `00` and a nonzero address. Embedded and reserved address classes are
  outside this profile's recipient type.
- The proposed off-chain reclaim authorization context binds a chain number,
  an exact entry identifier and a digest of the agreed terms. Define
  `reclaim_context = tagged_hash("Zenon/PTLC/v1/reclaim-context",`
  `b8(chain_id) || entry_id32 || terms_digest32)`. `b8` is unsigned
  big-endian. Refuse a carried entry identifier different from the expected
  entry before considering matching terms. The digest belongs to the
  off-chain agreement.
- Go-Zenon RC3 `ReclaimWithSignature` verifies a signature over the
  `zenon-ptlc-reclaim:v1` message. That message binds the chain, contract,
  reclaim key type and stored entry fields. It omits the entry ID and
  off-chain terms digest. The caller selects the entry ID, and verification
  uses that entry's stored `reclaimPointLock`. Use a fresh reclaim public key
  for each entry to bind reclaim authority on-chain, including when two
  entries have identical signed fields.
  [RC3 reclaim message](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/definition/ptlc.go#L355-L369).
  [RC3 reclaim verification](https://github.com/zenon-network/go-zenon/blob/d44923bb3407adb8fe7649d33e6b4e47af861cd7/vm/embedded/implementation/ptlc.go#L729-L795).

## Conformance and compatibility

Use the same [vector file](vectors/v1.json) for each implementation. Positive
rows cover both signing-key parities and both adapted nonce parities, full
adaptor-point binding, pre-signature verification, completion and extraction.
Negative rows cover lengths, SEC1 prefixes and invalid coordinates, scalar
bounds, mismatched message digests, completion nonce and signature checks,
Ed25519 canonicality and key order, reserved address classes and reuse across
entry identifiers. The `extracted_witness` check supplies a completion
scalar directly to the witness recovery step. Its zero case isolates the
arithmetic guard. Full extraction first verifies the pre-signature and the
completion.

Legacy encodings and nonce transcripts must be identified by their protocol
version before decoding. An identical 65-byte layout does not identify the
nonce algorithm, and changing the transcript changes deterministic outputs.
The console Go source uses `zenon/ptlc/adaptor-nonce`. The console TypeScript
and Dart source use `zenon/ptlc/adaptor-aux` alongside BIP340 tags. The pinned
Rust library derives its own nonce with the public key, adaptor point and
message as inputs. [Go source](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/sim/adaptor/adaptor.go),
[TypeScript source](https://github.com/sol-znn/ptlc-console/blob/3b6e5601da164c2c8a8274eac1a1a507924e9697/web/src/ptlc/curve.ts),
[Dart source](https://github.com/sol-znn/znn_sdk_dart/blob/b47e26edf080380f35c332a3b365ddf35e861d99/lib/src/crypto/bip340.dart),
[Rust source](https://github.com/LLFourn/secp256kfun/blob/74d18bbf864f98e5cf7c18dcfb74ba1ecfe837ce/schnorr_fun/src/adaptor/mod.rs).

Move the draft to a shared standard only after the target implementations
agree byte for byte on the selected profile, including strict refusal cases.
Deployment, wallet integration and chain readiness remain separate gates.

## NoM fixed-recipient recovery timing

In the NoM-to-NoM recovery profile, the short Unlock send must be verified
against the agreed entry, recipient, and a current authenticated view.
Let `send_timestamp` be the timestamp of the exact momentum confirming
that send. Eligibility requires `send_timestamp < E_short` and a valid
witness. A pending short receive leaves a timely eligible send available
for Bob's long recovery. Bob must be able to release an otherwise eligible
long original before `E_long` under the agreed confirmation budget and
durable unknown-outcome rule. Process an explicit short receive rejection
under the separate rejection policy.

| Selected short evidence | Long timing result |
| --- | --- |
| Confirmed at 99, `E_short = 100`, receive pending, long bound 119, `E_long = 120` | Within the selected window |
| Same send with no short receive until 121 | The earlier decision at bound 119 remains timely |
| Send confirmed at 100 with `E_short = 100` | Outside the short window |
| Verified early send and long bound 120 with `E_long = 120` | Outside the long window |
| Send absent from the selected view after a reorg | Re-evaluate current membership and retain disclosure history |
| Receive explicitly rejected in the selected view | Apply the separate rejection policy |

The [pinned delayed-receive test](https://github.com/zenon-network/go-zenon/blob/e4d3b59dc1a1edc8db43a4abc7bcb93bf8dc1254/zenon/mock/ptlc_delayed_receive_test.go#L54-L123)
supports selection of the send-confirming timestamp.
