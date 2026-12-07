# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- [#XXXX](https://github.com/openmls/openmls/pull/XXXX): `RustCrypto` now supports `MLS_256_DHKEMP384_AES256GCM_SHA384_P384`. The crate already had every primitive the ciphersuite needs, but `supports` and `supported_ciphersuites` did not list it.

### Changed

- [#2328](https://github.com/openmls/openmls/pull/2328): `RustCrypto` no longer implements `OpenMlsRand`, which has been removed.
  - `random_array` and `random_vec` now implement `OpenMlsCrypto` instead of `OpenMlsRand` for `RustCrypto`.

## 0.7.0 (2026-11-23)

### Changed

- [#2261](https://github.com/openmls/openmls/pull/2261): **Breaking:** Updated to `hpke-rs` 0.8. The ML-KEM and X-Wing HPKE KEMs now follow `draft-ietf-hpke-pq`, as required by the updated `draft-ietf-mls-pq-ciphersuites`, which changes `DeriveKeyPair` for these KEMs. The PQ ciphersuites (`draft-ietf-mls-pq-ciphersuites` feature) are not compatible with earlier versions. See the `openmls` changelog.

### Fixed

- `aead_encrypt` and `aead_decrypt` now return `CryptoError::InvalidLength` for a nonce of the wrong length. `sign` returns the same error for an ECDSA private key of the wrong length. Previously these inputs caused a panic.

## 0.6.0 (2026-08-25)

### Added

- [#2046](https://github.com/openmls/openmls/pull/2046): Added P-384, ML-DSA and general PQ ciphersuite support, behind the `draft-ietf-mls-pq-ciphersuites` feature flag.
- [#2118](https://github.com/openmls/openmls/pull/2118): Added the additional PQ ciphersuites from `draft-ietf-mls-pq-ciphersuites` draft v5.
- [#2028](https://github.com/openmls/openmls/pull/2028): Added support for targeted messages, behind the `targeted-messages-draft` feature flag.
- [#2109](https://github.com/openmls/openmls/pull/2109): Added early detection of ciphersuite support via `OpenMlsCrypto::supported_ciphersuites`.
- Added `extensions-draft` and `virtual-clients-draft` feature flags, passing through to the underlying `openmls_traits`/`openmls_memory_storage` features (experimental, see the "Virtual Clients (draft)" book chapter).

These are all additive, feature-gated changes — no breaking changes.

## 0.5.1 (2026-02-13)

### Changed

- [#1962](https://github.com/openmls/openmls/pull/1962): update hpke dependencies

## 0.5.0 (2026-02-04)

### Changed

- [#1945](https://github.com/openmls/openmls/pull/1945): Bump hpke dependencies

## 0.4.1 (2025-09-24)

### Changed

- [#909](https://github.com/openmls/openmls/pull/909): Use thiserror crate for errors

## 0.1.0 (2022-02-28)

- initial release

_Please disregard any previous versions._
