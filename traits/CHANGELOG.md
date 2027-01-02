# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- [#2369](https://github.com/openmls/openmls/pull/2369): **Breaking:** Added `StorageProvider::write_reinit_psk`, `StorageProvider::reinit_psk` and `StorageProvider::delete_reinit_psk` and the `ReInitPsk` entity trait behind the `virtual-clients-draft` feature flag. They store the reinit resumption PSK of a group, keyed by group ID. Storage providers that enable the feature have to implement them.
- [#2366](https://github.com/openmls/openmls/pull/2366): **Breaking:** Added `StorageProvider::delete_all_encryption_epoch_key_pairs`, which deletes the encryption epoch key pairs of a group for all epochs and leaf indices. Storage providers have to implement it.
- [#2328](https://github.com/openmls/openmls/pull/2328): Added `OpenMlsCrypto::random_array` and `OpenMlsCrypto::random_vec` methods that were previously part of the now-removed `OpenMlsRand` trait.

### Changed

- [#2354](https://github.com/openmls/openmls/pull/2354): **Breaking:** The `draft-ietf-mls-pq-ciphersuites` ciphersuites now use the code points from draft-ietf-mls-pq-ciphersuites-08 instead of provisional ones. These ciphersuites are behind the `draft-ietf-mls-pq-ciphersuites` feature flag, and their code points may still change as the IETF draft changes. Peers on the old code points don't interoperate with this version, and key packages and group state created with the old code points can't be used with it. `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D) and `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (0x0906) aren't part of the draft and keep their code points.
  - `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (0x004F → 0x0010)
  - `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` (0x004E → 0x0011)
  - `MLS_128_MLKEM768P256_AES128GCM_SHA256_P256` (0xF050 → 0x0012)
  - `MLS_128_MLKEM768P256_AES256GCM_SHA384_P256` (0xF051 → 0x0013)
  - `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` (0xF052 → 0x0014)
  - `MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519` (0xF042 → 0x0015)
  - `MLS_128_MLKEM768_AES256GCM_SHA384_P256` (0x0050 → 0x0016)
  - `MLS_192_MLKEM1024_AES256GCM_SHA384_P384` (0x0042 → 0x0017)
  - `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` (0x0052 → 0x0020)
  - `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (0x0051 → 0x0021)
  - `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` (0x0907 → 0x0022)

### Removed

- [#2328](https://github.com/openmls/openmls/pull/2328): Removed `OpenMlsRand`. Its methods move to `OpenMlsCrypto`.
- [#2328](https://github.com/openmls/openmls/pull/2328): Removed the associated type `OpenMlsProvider::RandProvider` and method `OpenMlsProvider::rand()`.


## 0.7.0 (2026-11-23)

### Added

- `HpkeKemType::MlKem768P256` (0x0050) and `HpkeKemType::MlKem1024P384` (0x0051) hybrid KEMs from `draft-ietf-hpke-pq`, and the ciphersuites `MLS_128_MLKEM768P256_AES128GCM_SHA256_P256` (TBD3, provisional code point 0xF050), `MLS_128_MLKEM768P256_AES256GCM_SHA384_P256` (TBD4, 0xF051) and `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` (TBD5, 0xF052) from `draft-ietf-mls-pq-ciphersuites`, behind the `draft-ietf-mls-pq-ciphersuites` feature flag.
- [#1923](https://github.com/openmls/openmls/pull/1923): Added an async mode for `StorageProvider` and `PublicStorageProvider`, enabled with the `async` feature. Every method then returns a `Send` future. The sync mode stays the default. A single crate in the build that enables `async` switches every crate in the build to the async mode.
- [#1923](https://github.com/openmls/openmls/pull/1923): Added the `maybe_async` attribute, which lets other crates write storage code once and follow the mode of `openmls_traits`, and the `require_sync_mode!` macro for crates that only work in sync mode.
- [#1923](https://github.com/openmls/openmls/pull/1923): Added the `MaybeSync` and `MaybeSend` traits. In async mode they require `Sync` and `Send`. In sync mode every type implements them.

### Changed

- [#2170](https://github.com/openmls/openmls/pull/2170): **Breaking:** The discriminant of `HpkeKemType::XWingKemDraft6` changed from `0x004D` to `0x647a`, the `MLKEM768-X25519` code point registered by `draft-ietf-hpke-pq` (`draft-ietf-mls-pq-ciphersuites` feature). The PQ ciphersuites now follow the updated drafts and are not compatible with earlier versions; see the `openmls` changelog.
- [#1923](https://github.com/openmls/openmls/pull/1923): `StorageProvider`, `PublicStorageProvider`, `Key` and `Entity` now require `MaybeSync`, and the storage error types require `MaybeSend`. This only adds bounds in async mode.

## 0.6.0 (2026-08-25)

### Added

- [#2046](https://github.com/openmls/openmls/pull/2046), [#2118](https://github.com/openmls/openmls/pull/2118): Added P-384, ML-DSA and additional PQ ciphersuites (including the `draft-ietf-mls-pq-ciphersuites` draft v5 code points), behind the `draft-ietf-mls-pq-ciphersuites` feature flag. This includes a `MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519` ciphersuite variant, kept (renamed, same code point) from the previously custom `AIR_128_MLKEM768_AES256GCM_SHA384_Ed25519` variant.
- [#2028](https://github.com/openmls/openmls/pull/2028): Added a `targeted-messages-draft` feature flag.
- [#2017](https://github.com/openmls/openmls/pull/2017), [#2030](https://github.com/openmls/openmls/pull/2030), [#2056](https://github.com/openmls/openmls/pull/2056), [#2067](https://github.com/openmls/openmls/pull/2067), [#2119](https://github.com/openmls/openmls/pull/2119): Added a `virtual-clients-draft` feature flag (experimental, see the "Virtual Clients (draft)" book chapter).
- [#1965](https://github.com/openmls/openmls/pull/1965): Derive `TlsSerializeBytes` for `SignatureScheme`.

### Changed

- [#2146](https://github.com/openmls/openmls/pull/2146): The `Debug` output of `HpkePrivateKey` and `ExporterSecret` no longer contains the secret bytes. The new `crypto-debug` feature restores the full output for debugging.
- [#2060](https://github.com/openmls/openmls/pull/2060): Renamed the `extensions-draft-08` feature flag to `extensions-draft`. This feature (and everything gated behind it, including the ciphersuite rename above) is unstable/draft and was never part of a stable release, but note it if you already depend on `extensions-draft-08` directly.
- [#2083](https://github.com/openmls/openmls/pull/2083): Raised MSRV to Rust 1.91.

## 0.5.0 (2026-02-04)

Version bump only, to stay in lockstep with the other crates in this release train; no functional changes.

## 0.4.1 (2025-09-24)

- [#1825](https://github.com/openmls/openmls/pull/1825): Add the `hmac` method for hashing to the `OpenMlsCrypto` trait.

## 0.4.0

- [#1760](https://github.com/openmls/openmls/pull/1760): Drop support for `XWingKemDraft2` and add support for `XWingKemDraft6`

### Changed

- [#909](https://github.com/openmls/openmls/pull/909): Use thiserror crate for errors

## 0.1.0 (2022-02-28)

- initial release

_Please disregard any previous versions._
