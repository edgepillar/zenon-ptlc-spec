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
GO111MODULE=off GOPROXY=off go run checks/conformance.go vectors/v1.json
(cd checks/dart && dart pub get --offline && dart run conformance.dart ../../vectors/v1.json)
cargo test --offline --locked --manifest-path checks/rust/Cargo.toml --lib
```

The TypeScript check uses Node's native type stripping. Dart and Rust require
their dependencies in the local package cache. The Rust lockfile pins the
registry dependencies and the Git revision used by the checker. Use public
synthetic inputs for conformance work. This profile remains a draft pending
independent cryptographic review and cross-language maintainer agreement.
