# Zenon PTLC specification

A draft BIP340 adaptor profile for Zenon PTLC interoperability. It defines
one 65-byte pre-signature encoding and one versioned nonce transcript.
The synthetic conformance corpus contains six positive vectors and twenty
refusal vectors.

- [Protocol draft](SPEC.md)
- [JSON conformance vectors](vectors/v1.json)
- [Console compatibility discussion](https://github.com/sol-znn/ptlc-console/issues/1)

## Run the conformance checks

From the repository root:

```sh
python3 -B checks/conformance.py vectors/v1.json
node checks/conformance.mts vectors/v1.json
GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local go run checks/conformance.go vectors/v1.json
(cd checks/dart && dart pub get --offline --enforce-lockfile && \
  dart --packages=.dart_tool/package_config.json conformance.dart ../../vectors/v1.json)
cargo test --offline --locked --manifest-path checks/rust/Cargo.toml --lib
```

The TypeScript check uses Node's native type stripping. Dart and Rust require
their dependencies in the local package cache. CI runs all five checkers and
fetches Dart and Rust dependencies using their lockfiles. Use public synthetic
inputs for conformance work.

## Independent conformance review

The independent review at `789fcce` reported 117 passing checks on a separate
implementation, including all six positive and twenty refusal vectors. The
review covered the wire format, nonce transcript, parity rules, completion, and
extraction. The zero nonce, point-at-infinity abort, and reduction of a nonce
hash at or above the group order remain separate review items outside this
corpus. The profile remains a draft pending production cryptographic review
and cross-language maintainer agreement.
[Review report](https://github.com/edgepillar/zenon-ptlc-spec/issues/1#issuecomment-7433942858).
