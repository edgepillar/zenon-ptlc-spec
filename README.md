# Zenon PTLC specification

A draft BIP340 adaptor profile for Zenon PTLC interoperability. It defines
one 65-byte pre-signature encoding and one versioned nonce transcript.
The synthetic conformance corpus contains six positive vectors and twenty-five
refusal vectors.

- [Protocol draft](SPEC.md)
- [JSON conformance vectors](vectors/v1.json)
- [Synthetic nonce boundary vectors](vectors/nonce_boundaries_v1.json)
- [Console compatibility discussion](https://github.com/sol-znn/ptlc-console/issues/1)

## Run the conformance checks

From the repository root:

```sh
python3 -B checks/conformance.py vectors/v1.json vectors/nonce_boundaries_v1.json
node checks/conformance.mts vectors/v1.json vectors/nonce_boundaries_v1.json
GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run checks/conformance.go \
  vectors/v1.json vectors/nonce_boundaries_v1.json
(cd checks/dart && dart pub get --offline --enforce-lockfile && \
  dart --packages=.dart_tool/package_config.json conformance.dart \
  ../../vectors/v1.json ../../vectors/nonce_boundaries_v1.json)
cargo test --offline --locked --manifest-path checks/rust/Cargo.toml --lib
```

The TypeScript check uses Node's native type stripping. Dart and Rust require
their dependencies in the local package cache. CI runs all five checkers and
fetches Dart and Rust dependencies using their lockfiles. Use public synthetic
inputs for conformance work.

The six nonce boundary rows supply synthetic hash outputs directly to the
same reduction and point-construction code used for the transcript vectors.
They exercise reduction at and above the group order, rejection of a zero
reduced nonce, and rejection of an adapted point at infinity. The original
corpus exercises hash computation from the nonce transcript.

## Independent conformance review

The independent review at `789fcce` reported 117 passing checks on a separate
implementation, including all six positive and twenty refusal vectors. The
review covered the wire format, nonce transcript, parity rules, completion, and
extraction. The later nonce boundary corpus is a separate addition. The
profile remains a draft pending production cryptographic review and
cross-language maintainer agreement.
[Review report](https://github.com/edgepillar/zenon-ptlc-spec/issues/1#issuecomment-7433942858).
