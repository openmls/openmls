# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- [#2328](https://github.com/openmls/openmls/pull/2328): Added `OpenMlsCrypto::random_array` and `OpenMlsCrypto::random_vec` methods that were previously part of the now-removed `OpenMlsRand` trait.
- [#2320](https://github.com/openmls/openmls/pull/2320): Added `ExternalCommitBuilder::with_safe_aad`, which sets the Safe AAD items an external commit's `authenticated_data` starts with. Previously an external commit always carried an empty Safe AAD. Building the group fails with `ExternalCommitBuilderError::UnexpectedSafeAad` if items are set and the group does not use Safe AAD.
- [#2369](https://github.com/openmls/openmls/pull/2369): Added `ReInitGroupBuilder::build_group`, which creates the successor group of a reinit without its first commit, and made `CommitBuilder::reinit` public. Together they build a reinit commit that carries other proposals besides the Adds, such as PreSharedKey or AppDataUpdate proposals. `CommitBuilder::reinit` takes a `&ReInitInfo` and returns the new `CreateCommitError::ReInitEpochInvalid` if the group isn't at epoch 0, `CreateCommitError::ReInitParameterMismatch` if the group's protocol version, ciphersuite, group ID or group context extensions differ from the ReInit proposal's, and `CreateCommitError::ReInitAlreadyAdded` if it was already called on the same builder. Building a commit after `CommitBuilder::reinit` fails with `CreateCommitError::ReInitParameterMismatch` if its proposals change the group context extensions, for example through a GroupContextExtensions proposal or an AppDataUpdate.
- [#2369](https://github.com/openmls/openmls/pull/2369): Added `MlsGroup::set_reinit_info` under `virtual-clients-draft`. A sibling of a virtual client joins the successor group of a reinit through `MlsGroup::vc_join_at_creation` instead of a Welcome, and passes its `ReInitInfo` to `set_reinit_info` before it processes the group's first commit. The info is stored with the group. `set_reinit_info` returns the new `SetReInitInfoError` if the group isn't at epoch 0, its parameters differ from the ReInit proposal's, or storing the info fails. Processing the first commit fails with the new `StageCommitError::ReInitInfoMissing` if it's a reinit commit and no info is set, with `StageCommitError::ReInitPskMismatch` if the info belongs to a different reinit, and with `StageCommitError::ReInitPskMissing` if the commit isn't a reinit commit. After these errors, the sibling can set the right info and process the commit again.

### Changed

- [#2328](https://github.com/openmls/openmls/pull/2328): All former consumers of `&impl OpenMlsRand` now accept `&impl OpenMlsCrypto` instead. Functions that consumed both now only accept one `&impl OpenMlsCrypto`. This change affects the signatures of `random_grease_value`, `Capabilities::with_grease`, `CapabilitiesBuilder::with_grease`, `CommitBuilder::build`, `CommitBuilder::build_with_new_signer`, `GroupId::random`, and `PreSharedKeyId::new`.
- [#2354](https://github.com/openmls/openmls/pull/2354): **Breaking:** The `draft-ietf-mls-pq-ciphersuites` ciphersuites now use the code points from draft-ietf-mls-pq-ciphersuites-08 (0x0010 to 0x0017 and 0x0020 to 0x0022) instead of provisional ones. These ciphersuites are behind the `draft-ietf-mls-pq-ciphersuites` feature flag, and their code points may still change as the IETF draft changes. Peers on the old code points don't interoperate with this version, and key packages and group state created with the old code points can't be used with it. See the `openmls_traits` changelog for the full mapping.
- [#2366](https://github.com/openmls/openmls/pull/2366): **Breaking:** Storage providers have to implement the new `StorageProvider::delete_all_encryption_epoch_key_pairs` method, which deletes a group's encryption key pairs of all epochs.
- [#2369](https://github.com/openmls/openmls/pull/2369): **Breaking:** With `virtual-clients-draft`, storage providers have to implement the new `StorageProvider::write_reinit_psk`, `StorageProvider::reinit_psk` and `StorageProvider::delete_reinit_psk` methods, which store the reinit PSK that `MlsGroup::set_reinit_info` sets for a group.
- [#2369](https://github.com/openmls/openmls/pull/2369): **Breaking:** `MlsGroupBuilder::reinit` takes a `&ReInitInfo` instead of a `ReInitInfo`, so the same info can be passed to `CommitBuilder::reinit` afterwards without cloning it. `ReInitGroupBuilder` has a lifetime parameter for the borrowed info.

### Removed

- [#2328](https://github.com/openmls/openmls/pull/2328): Removed the `OpenMlsRand` trait. Its methods move to `OpenMlsCrypto`. This also removes the associated type `OpenMlsProvider::RandProvider` and method `OpenMlsProvider::rand()`.

### Fixed

- [#2358](https://github.com/openmls/openmls/pull/2358): Private encryption keys of our own update leaf nodes no longer stay in storage. Merging a commit now deletes the key pairs of all update leaf nodes we created. `MlsGroup::delete` now deletes these key pairs as well. `MlsGroup::clear_pending_proposals` now also discards our pending self-updates and deletes their leaf nodes and key pairs.
- [#2364](https://github.com/openmls/openmls/pull/2364): `CommitBuilder::build` and `CommitBuilder::build_with_new_signer` did not check the group state, so building and staging a commit while another commit was pending silently replaced the pending commit. They now return the new `CreateCommitError::GroupStateError(MlsGroupStateError::PendingCommit)`, like the other commit-creating operations, and `MlsGroupStateError::UseAfterEviction` if the group is inactive. Applications that create several commits in a row must merge or clear the pending commit in between.
- [#2365](https://github.com/openmls/openmls/pull/2365): Private encryption keys of past epochs no longer stay in storage after we're removed from a group. `MlsGroup::delete` now also deletes the previous epoch's key pairs, which a merge leaves behind if deleting them fails in the storage provider.
- [#2366](https://github.com/openmls/openmls/pull/2366): Replacing a group overwrote most of the old group's stored state but left behind its private encryption keys of all epochs, its own update leaf nodes and their keys, and its queued proposals. The new group loaded those leaf nodes and proposals as its own. Replacing a group now deletes the old group's state. This covers joining through an external commit, joining through a Welcome or creating a group with `replace_old_group`, and the `virtual-clients-draft` join and creation paths. Joining or creating a group also deletes encryption key pairs that an earlier group with the same ID left in storage. `MlsGroup::delete` now deletes the group's encryption key pairs of all epochs, not just the current one.
- [#2366](https://github.com/openmls/openmls/pull/2366): If creating a self-update proposal failed after the new encryption key pair was generated, the key pair stayed in storage with nothing referring to it. It's now only stored when the proposal is created, and deleted if storing the leaf node fails. `MlsGroup::remove_pending_proposal` now also deletes the leaf node and encryption key pair of our own update proposal.
- [#2369](https://github.com/openmls/openmls/pull/2369): With `virtual-clients-draft`, `ReInitGroupBuilder::build_reinit` ignored `MlsGroupBuilder::vc_emulation`, so the reinit commit was always a regular commit. It's now a virtual-client commit of the emulation group if the group builder was configured with `MlsGroupBuilder::vc_emulation`.

**Note:** These fixes don't remove key pairs that earlier versions already left in storage. Applications should clean up storage: for a group we were removed from, `MlsGroup::delete` now deletes the key pairs of all past epochs. The key pairs of update proposals that earlier versions dropped are no longer referenced by any group and have to be removed from the storage provider directly. The same applies to the key pairs of update leaf nodes, and of past epochs, of groups that were deleted with `MlsGroup::delete` in earlier versions.

## 0.10.0 (2026-11-23)

### Added

- [#1923](https://github.com/openmls/openmls/pull/1923): Added an async mode for the storage API. With the `async` feature, every function that reads or writes storage is an `async fn`, for example `MlsGroup::new`, `MlsGroup::process_message`, `MlsGroup::merge_pending_commit`, `MlsGroup::load` and `KeyPackageBuilder::build`. The storage futures are `Send`. The sync mode stays the default. A single crate in the build that enables `async` switches every crate in the build to the async API. OpenMLS futures are not cancel-safe, see the crate docs.
- [#1913](https://github.com/openmls/openmls/pull/1913), [#2231](https://github.com/openmls/openmls/pull/2231), [#2295](https://github.com/openmls/openmls/pull/2295): Added subgroup branching (RFC 9420 §11.3). `MlsGroup::branch_info` exports a `BranchInfo` from the parent group, `BranchGroupBuilder::build_branch` creates the subgroup, and members join with `StagedWelcome::build_from_branch`. The check that subgroup members are parent group members compares credentials as a multiset and can be turned off with `JoinBuilder::check_members(false)`.
- [#2231](https://github.com/openmls/openmls/pull/2231): Added group reinitialization (RFC 9420 §11.2). Members propose it with `MlsGroup::propose_reinit` and external senders with `ExternalProposal::new_reinit`. After the commit, `MlsGroup::reinit_info` exports a `ReInitInfo` for `ReInitGroupBuilder::build_reinit`, and the other members join with `StagedWelcome::build_from_reinit`.
- [#2127](https://github.com/openmls/openmls/pull/2127): Added `ExternalProposal::new_pre_shared_key`, for injecting an external or resumption pre-shared key into a group's key schedule with from an external sender.
- [#2127](https://github.com/openmls/openmls/pull/2127): Added `BranchGroupBuilder::propose_group_context_extensions` and `BranchGroupBuilder::force_self_update`, so a subgroup's branch commit can carry a group-context-extensions proposal or force a path, mirroring the options on `CommitBuilder`.
- [#2127](https://github.com/openmls/openmls/pull/2127): Added `RatchetTreeIn::full_leaves`, an iterator over non-blank leaves paired with their real (uncompacted) `LeafNodeIndex`, for callers that need the actual tree position rather than the compacted index that `leaves()` produces after skipping blanks.
- [#2184](https://github.com/openmls/openmls/pull/2184): Added `PreSharedKeyProposal::psk`, a getter for the `PreSharedKeyId` of a `PreSharedKey` proposal.
- [#2167](https://github.com/openmls/openmls/pull/2167): Added `PublicGroup::validate_key_package_for_add`, which checks whether a single `KeyPackage` is eligible to be added to the group without building a commit. Applications adding several members at once can use it to filter out candidates that a commit would reject, and to report which candidate was rejected and why. Uniqueness of the signature, init and encryption keys is not covered, since it can only be decided for a full set of proposals.
- [#2206](https://github.com/openmls/openmls/pull/2206): Added `KeyPackageVerifyError::UnsupportedCiphersuite`, returned by `KeyPackageIn::validate` when the crypto provider does not support the key package's ciphersuite. Previously the check was missing on this path, and such a key package was reported as `InvalidLeafNodeSignature` even though its signature is valid.
- [#2262](https://github.com/openmls/openmls/pull/2262): Added `TreeSync::leaf` to get a `LeafNode` at a given index.
- [#2275](https://github.com/openmls/openmls/pull/2275): Made `VerifiableGroupInfo::signer` public and added `GroupInfo::signer`. Both return the leaf index of the member that signed the group info.
- [#2175](https://github.com/openmls/openmls/pull/2175): Added `CommitBuilder::with_aad`, which allows setting the AAD used for the commit.
- [#2257](https://github.com/openmls/openmls/pull/2257): Added `LeafNodeLifetimePolicy::VerifyAt`, which checks the lifetime of a leaf node against a time the caller passes, in seconds since the Unix epoch, instead of the system clock.
- [#2257](https://github.com/openmls/openmls/pull/2257): Added `MlsGroup::process_message_with_lifetime_policy` and `PublicGroup::process_message_with_lifetime_policy`. They work like `process_message`, but check the lifetimes of the key packages in Add proposals under the given `LeafNodeLifetimePolicy`. The policy is not stored on the group. If the call returns an `UnresolvedAppDataCommit`, the policy also applies when it is staged.
- [#2257](https://github.com/openmls/openmls/pull/2257): Added `PublicGroup::from_external_with_lifetime_policy`, which checks the lifetimes of the leaf nodes in the ratchet tree under the given `LeafNodeLifetimePolicy`.
- [#2257](https://github.com/openmls/openmls/pull/2257): Added `leaf_node_lifetime_policy` to `CommitBuilder`, `BranchGroupBuilder`, `JoinBuilder` and `ExternalCommitBuilder`. On the first two it applies to the key packages of the new members when the commit is built, on the other two to the leaf nodes in the ratchet tree.
- [#2257](https://github.com/openmls/openmls/pull/2257): Added `KeyPackageIn::validate_with_lifetime_policy` and `PublicGroup::validate_key_package_for_add_with_lifetime_policy`. They work like `validate` and `validate_key_package_for_add`, but check the lifetime under the given `LeafNodeLifetimePolicy`.
- [#2277](https://github.com/openmls/openmls/pull/2277): Added `ExternalCommitBuilder::verify_group`, which verifies the group info and ratchet tree of the group to be joined without building an external commit. It returns a `VerifiedExternalCommitBuilder` that exposes the verified `GroupInfo` and `GroupContext`, and whose `build_group` builds the external commit as before. `ExternalCommitBuilder::build_group` is unchanged and runs both steps.
- [#2158](https://github.com/openmls/openmls/pull/2158): Added `ExternalCommitBuilder::add_proposal` and `add_proposals`. With the `extensions-draft` feature, external commits can carry AppEphemeral proposals.
- [#2142](https://github.com/openmls/openmls/pull/2142): Added `Welcome::resolve_own_key_material`, which finds the KeyPackage a `Welcome` is addressed to without deleting it from storage.

### Changed

- [#2170](https://github.com/openmls/openmls/pull/2170), [#2261](https://github.com/openmls/openmls/pull/2261): **Breaking:** The PQ ciphersuites (`draft-ietf-mls-pq-ciphersuites` feature) now follow the updated drafts, which define the ML-KEM and X-Wing (`MLKEM768-X25519`) HPKE KEMs through `draft-ietf-hpke-pq`. In particular, `DeriveKeyPair` for these KEMs changed, so the HPKE keys that MLS derives from path secrets differ. Groups using any ML-KEM or X-Wing ciphersuite cannot interoperate with OpenMLS 0.9.x or earlier, and key packages and group state created by those versions cannot be used with this version. The MLS ciphersuite code points are unchanged. Standardised ciphersuites, i.e. without a PQ KEM, are not affected.
- [#2202](https://github.com/openmls/openmls/pull/2202): The secret export functions on `MlsGroup`, `StagedCommit`, `StagedWelcome`, `ProcessedWelcome` and `ProcessedMessage` now return `ExportedSecret<T>` instead of `Vec<u8>`. The new type zeroizes the secret on drop and is parameterized with a marker struct recording which function produced the secret. Use `as_slice()` to access the secret bytes.
- [#2234](https://github.com/openmls/openmls/pull/2234): Raised MSRV to Rust 1.94.
- [#2205](https://github.com/openmls/openmls/pull/2205): `Capabilities` no longer carry hardcoded defaults (a fixed ciphersuite list, `CredentialType::Basic`); every list but `versions` is empty unless the caller sets it. Leaf construction now validates capabilities against the leaf's own ciphersuite, credential type and extensions, plus what the group demands of it (its `RequiredCapabilitiesExtension`, its GroupContext extensions, and the credential types of its members), with a new `CapabilitiesPolicy` (`Reject`/`Widen`) controlling whether unset capabilities are rejected or auto-widened to match the leaf. The group's required capabilities are never widened. A self-update proposal whose leaf doesn't support the GroupContext extensions now fails with `ProposeSelfUpdateError::LeafNodeUpdateError` instead of `ProposeSelfUpdateError::UnsupportedGroupContextExtensions`.
- [#2133](https://github.com/openmls/openmls/pull/2133): With the `extensions-draft` feature, `KeyPackageBuilder::mark_as_last_resort` now marks the KeyPackage with the draft-10 `last_resort_key_package` component in its `app_data_dictionary` instead of the legacy `last_resort` extension. A `last_resort` extension the caller sets explicitly is kept, so applications can emit both during a transition. `KeyPackage::last_resort` recognizes either marker, and `KeyPackageIn::validate` rejects a `last_resort_key_package` component with non-empty data (`KeyPackageVerifyError::MalformedLastResortComponent`). Under `CapabilitiesPolicy::Reject`, building fails with `KeyPackageNewError::MissingLastResortCapability` if the leaf node capabilities don't list the extension carrying the marker. `CapabilitiesPolicy::Widen`, which applies when no capabilities are set, now also adds the extension types of the KeyPackage's own extensions to the leaf node capabilities, as RFC 9420 requires. Previously it only covered the leaf node's extensions, so a KeyPackage built with extensions and no explicit capabilities failed validation.
- [GHSA-gc79-23g3-8g52](https://github.com/openmls/openmls/security/advisories/GHSA-gc79-23g3-8g52): As part of addressing this issue, we change the argument type to the `validate_extension_type` method of  `ExtensionValidator` and sealed the trait.
- [#2257](https://github.com/openmls/openmls/pull/2257): `LeafNodeLifetimePolicy` has the new variant `VerifyAt`, so an exhaustive `match` on it needs another arm.
- [#2339](https://github.com/openmls/openmls/pull/2339): With `draft-ietf-mls-pq-ciphersuites`, the ML-DSA operations of `RustCrypto` run in functions of their own. `signature_key_gen`, `sign` and `verify_signature` with another signature scheme no longer reserve the stack of the ML-DSA keys, up to about 130 KiB per call.
- [#1913](https://github.com/openmls/openmls/pull/1913), [#2231](https://github.com/openmls/openmls/pull/2231): A PreSharedKey proposal with a `Branch` or `Reinit` resumption PSK is now rejected with `PskError::NotAllowed` instead of `PskError::UsageMismatch`.

### Removed

- Removed the `js-test` feature. It only enabled the `js` backend of `getrandom` 0.2, which no OpenMLS crate depends on anymore. The `js` feature is enough to run the tests on `wasm32-unknown-unknown`.

### Fixed

- [#2291](https://github.com/openmls/openmls/issues/2291): With `extensions-draft`, the component operation `base_label` is "MLS Component" (draft-ietf-mls-extensions-10 §4.1), not "Application". SafeEncrypt/SafeDecrypt ciphertexts change.
- [#2247](https://github.com/openmls/openmls/pull/2247): Commits now list their Update, Remove and SelfRemove proposals in ascending leaf order. Previously their order followed hash iteration order and varied between runs, even with a deterministic RNG.
- [#2284](https://github.com/openmls/openmls/issues/2284): `ComponentType::from` now maps component IDs 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA and 0xEAEA to `ComponentType::Private`. They are in the private-use range of the MLS Component Types registry, which has only the GREASE values 0x0A0A to 0x7A7A. The variants `ComponentType::Grease8A8A` to `ComponentType::GreaseEAEA` are removed.
- [GHSA-p276-g3f3-wwgh](https://github.com/openmls/openmls/security/advisories/GHSA-p276-g3f3-wwgh): `MlsGroup::process_message` now marks a generation of the sender's ratchet as used, and persists the change, only once the PrivateMessage is processed successfully. A PrivateMessage that fails decryption, parsing, the sender lookup, signature verification or any later check doesn't use up a generation. Previously such a message could advance the ratchet, so a later message at the same or an earlier generation failed to decrypt. A rejected first message from a sender still initializes that sender's ratchets in memory. They start at generation 0, so this doesn't use up a generation either.
- [GHSA-94v4-rg25-x625](https://github.com/openmls/openmls/security/advisories/GHSA-94v4-rg25-x625): An external commit whose remove-prior (resync) truncated the tree no longer brings the removed leaf back when the joiner's leaf grows the tree again. Previously the removed leaf stayed in the tree of the committer and of every receiving member. Only diffs created after upgrading are fixed: a commit staged by an earlier version (e.g. a persisted pending external commit) still carries the stale leaf, and groups that already merged such a commit keep it until it is removed.
- [#2162](https://github.com/openmls/openmls/pull/2162): `Extensions::unknown()` now finds a GREASE extension that is present in the set, where it previously returned `None`.
- [#2286](https://github.com/openmls/openmls/pull/2286): With the `extensions-draft` feature, commit creation and commit staging now enforce all AppDataUpdate proposal list rules of draft-ietf-mls-extensions §4.7 when the commit has no GroupContextExtensions proposal. Previously validation stopped at the first Remove, so a commit could remove the same component twice, both remove and update a component, or remove a component that has no data. Whether a component has data is now judged against the current group context, not a GroupContextExtensions proposal. Two Removes for the same component now fail with `AppDataUpdateValidationError::MoreThanOneRemovePerComponentId` instead of `CombinedRemoveAndUpdateOperations`.
- [#2127](https://github.com/openmls/openmls/pull/2127): `MlsGroup` and `PublicGroup` message processing now accept `PreSharedKey` proposals from external senders. Previously they were rejected with `UnsupportedProposalType`.
- [#2127](https://github.com/openmls/openmls/pull/2127): `Extension::extension_type()` now maps a GREASE-valued extension to `ExtensionType::Grease(_)` instead of `ExtensionType::Unknown(_)`, consistent with `ExtensionType::from(u16)`. GREASE is tolerated (like an unknown extension type) in leaf-node, key-package, group-info and group-context validation, without exempting it from the check that an extension be declared in `capabilities`. Previously a GREASE-valued extension was reported as `Unknown`, so this GREASE-aware validation did not recognize it and could reject peers that decorate leaf/key-package extensions with GREASE.
- [#2197](https://github.com/openmls/openmls/pull/2197): Reducing a group's `PastEpochDeletionPolicy` at runtime now keeps the most recent past epochs. `MessageSecretsStore::resize` rotated the store by the difference between the old and new limits, which only matches the number of entries to drop while the store is full. Below that the rotation overshot, so the surviving epochs were a wrapped window rather than the newest ones, and the store was left out of order, which made the next commit evict the wrong epoch as well. Coming from `KeepAll` the store is never full, so that transition was always affected. Stores that a previous version persisted in the rotated order are put back in order when they are read, which also repairs `MlsGroup::delete_past_epoch_secrets`: its duration and timestamp variants drain a prefix of the store and relied on the same ordering, so on a rotated store they removed epochs that were still inside the retention window.
- [#2206](https://github.com/openmls/openmls/pull/2206): `AddProposalIn::validate` now compares the key package's ciphersuite with the group's before verifying the key package, instead of after.
- [GHSA-gc79-23g3-8g52](https://github.com/openmls/openmls/security/advisories/GHSA-gc79-23g3-8g52): Unbounded recursion while decoding invalid nested extensions can abort the process.
- [#2289](https://github.com/openmls/openmls/pull/2289): Encoding a `ProposalType`, `ExtensionType`, `CredentialType` or `ProtocolVersion` now fails with `tls_codec::Error::EncodingError` when the value would decode as a different variant, for example `ProposalType::Custom(6)` (`ExternalInit`), `ExtensionType::Unknown(1)` (`ApplicationId`), a non-GREASE value in a `Grease` variant, or `ProtocolVersion::Other(1)`. Previously such a value was encoded silently, so a custom proposal with a registered proposal type reached the other members as that registered proposal. Proposing or committing such a custom proposal now fails with a `LibraryError`.
- [#2289](https://github.com/openmls/openmls/pull/2289): `ProposalType::is_grease`, `ExtensionType::is_grease` and `CredentialType::is_grease` now return `true` only for the GREASE values defined in RFC 9420, not for every `Grease` variant.
- [#2289](https://github.com/openmls/openmls/pull/2289): `GroupInfo::tls_serialize` and `KeyPackage::tls_serialize` now use `write_all` for the cached signed payload. Previously a writer that wrote only part of the payload produced truncated output and the call still returned `Ok`.
- [#2289](https://github.com/openmls/openmls/pull/2289): `GroupInfo` equality no longer depends on whether the signed payload is cached, so a signed `GroupInfo` now equals the same `GroupInfo` after decoding and verifying it.
- [#2242](https://github.com/openmls/openmls/pull/2242): `CommitBuilder::load_psk` now checks that resumption PSKs of usage `Application` reference the correct group ID, and returns `CreateCommitError::PskError(PskError::DifferentGroupId)`. In earlier versions it would return `CreateCommitError::PskError(PskError::KeyNotFound)`
- [#2207](https://github.com/openmls/openmls/pull/2207): Creating and staging a commit now checks that no other member uses the signature key of the committer's new leaf. Previously an external commit or an update could take over another member's signature key.
- [#2207](https://github.com/openmls/openmls/pull/2207): A commit with a SelfRemove proposal and a later Update or Remove proposal for the same member no longer panics in debug builds.

## 0.9.0 (2026-08-25)

### Added

- [#1972](https://github.com/openmls/openmls/pull/1972): Add APIs for time-based deletion of past epoch secrets, and for setting the past epoch deletion policy for an `MlsGroup`.
- [#2010](https://github.com/openmls/openmls/pull/2010): Added `MlsGroup::propose_self_update_with_new_signer`, a variant of `propose_self_update` that stages an `Update` proposal carrying a new signature key.
- [#2084](https://github.com/openmls/openmls/pull/2084): Added the `ProcessedMessageContent::OwnPendingCommit` variant, returned when processing a Commit authored by this client that matches the group's pending commit. Callers should merge the pending commit via `MlsGroup::merge_pending_commit()`.
- [#2109](https://github.com/openmls/openmls/pull/2109): Added `Capabilities::for_provider`, a constructor that advertises exactly the ciphersuites supported by the given crypto provider (as reported by `OpenMlsCrypto::supported_ciphersuites`), instead of the hardcoded default list.
- Added `UnsupportedCiphersuite(Ciphersuite)` variants to `NewGroupError`, `KeyPackageNewError`, `WelcomeError`, and `CreationFromExternalError`, returned when the crypto provider does not support the requested ciphersuite.
- [#2148](https://github.com/openmls/openmls/pull/2148): Added fuzz targets that exercise the `DeserializeBytes` byte-slice decode path for `MlsMessageIn`, `KeyPackageIn`, `Welcome`, `ProposalIn`, and `Extension`, and run them in the fuzz CI workflow.
- [#2099](https://github.com/openmls/openmls/pull/2099): Added `ProcessedMessageContent::OwnPrivateMessage` variant. Processing a `PrivateMessage` authored by this client (e.g. echoed back by the delivery service) now succeeds and returns this variant instead of failing. The content cannot be decrypted and the sender claim is unauthenticated; applications should use it only to skip/ignore the echoed message and must not act on it further. With the `virtual-clients-draft` feature, own messages whose secrets are still retained (e.g. unconfirmed sends) keep decrypting normally; the variant is returned in groups that do not use virtual clients when decryption of an own message fails.
- [#2128](https://github.com/openmls/openmls/pull/2128): Added an opt-in `migration-import` feature that lets applications move existing group state to a storage provider using a different serde codec (e.g. bincode -> CBOR). `MlsGroup` and `PublicGroup` gain import entry points that re-read state with the old codec and fully overwrite it in the new provider, with the intermediate buffer zeroized. See the new "Migrating from a previous version" book chapter.
- [#2028](https://github.com/openmls/openmls/pull/2028): Added support for targeted messages, behind the new `targeted-messages-draft` feature flag.
- [#2046](https://github.com/openmls/openmls/pull/2046), [#2118](https://github.com/openmls/openmls/pull/2118): Added P-384, ML-DSA and additional PQ ciphersuites (including the `draft-ietf-mls-pq-ciphersuites` draft v5 code points), behind the `draft-ietf-mls-pq-ciphersuites` feature flag.
- [#2037](https://github.com/openmls/openmls/pull/2037): Implemented Safe AAD capabilities as defined in the MLS extensions draft.
- [#2045](https://github.com/openmls/openmls/pull/2045): Added unchecked constructors to bypass `KeyPackage`/`LeafNode` validation, for callers that have already verified the input through another path.
- [#2095](https://github.com/openmls/openmls/pull/2095): `AppDataUpdate` proposals are now allowed in external commits (`extensions-draft` feature). Also added a getter for the group context on `VerifiableGroupInfo`.
- [#1979](https://github.com/openmls/openmls/pull/1979): Key packages can now carry an application data dictionary extension (`extensions-draft` feature).
- [#2113](https://github.com/openmls/openmls/pull/2113): Added `VcKeyPackageBatchBuilder` to build heterogeneous batches of key packages (`virtual-clients-draft` feature, experimental).

### Fixed

- [#2186](https://github.com/openmls/openmls/pull/2186): Two treemath helpers computed node indexes without checking their inputs, so a commit from a sender outside the tree could be accepted. Both now reject out-of-range input.
- [#2143](https://github.com/openmls/openmls/pull/2143): A commit built with `CommitBuilder::build_with_new_signer` (or `MlsGroup::self_update_with_new_signer`) now signs the GroupInfo in the Welcome and the exported GroupInfo with the new signer, matching the signature key the commit puts in the committer's leaf. Previously both were signed with the old signer, so invited members rejected the Welcome with `InvalidGroupInfoSignature`.
- [#2147](https://github.com/openmls/openmls/pull/2147): Fixed an off-by-one in the computation of the variable-length prefix size during extension serialization. Extensions with payloads of exactly 0x3fff or 0x3fff_ffff bytes now serialize with the correct length prefix.
- [GHSA-rrmv-c79f-cf5r](https://github.com/openmls/openmls/security/advisories/GHSA-rrmv-c79f-cf5r): Fix out-of-bounds panic in manual DeserializeBytes impls
- [#2134](https://github.com/openmls/openmls/pull/2134): Known structured extension payloads now reject trailing bytes during decoding instead of silently ignoring them.
- [#2109](https://github.com/openmls/openmls/pull/2109): `OpenMlsRustCrypto`'s `OpenMlsCrypto::supports` now accepts `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`, consistent with its `supported_ciphersuites` list (`draft-ietf-mls-pq-ciphersuites` feature).
- [#2089](https://github.com/openmls/openmls/pull/2089): A Commit without an UpdatePath from this client's own leaf that does not match the pending commit is now staged as a regular commit instead of being rejected as a mismatched own commit.
- [#2034](https://github.com/openmls/openmls/pull/2034): Fixes a bug where the integer storage tags for `serde` non-self-describing serializations were changed, leading to incorrect deserializations. By default, storage format compatibility with `openmls` v0.7.1 and earlier is now restored. Enabling the `0-8-1-storage-format` feature maintains storage format compatibility with `openmls` v0.8.1 (the previous `openmls` release).
- [#2125](https://github.com/openmls/openmls/pull/2125): A bare `GroupContextExtensions` proposal could rewrite the `app_data_dictionary` extension directly, bypassing the `AppDataUpdate` proposal machinery required by the extensions draft. The immutability check now applies to every commit carrying a `GroupContextExtensions` proposal.
- [#2051](https://github.com/openmls/openmls/pull/2051): Fixed a backward-incompatible deserialization of `PastEpochDeletionPolicy`.

### Changed

- [#2174](https://github.com/openmls/openmls/pull/2174): Duplicate and membership checks on extensions, capabilities and key packages now use hash sets instead of nested scans, and unmerged leaf lookups use binary search. This cuts the cost of validating large groups and key packages. No API change.
- [#2149](https://github.com/openmls/openmls/pull/2149): `CommitBuilder::build_with_new_signer` now always generates an UpdatePath, so the new signature key is installed in the committer's leaf even when no proposal requires a path. Previously, a new signer passed to an otherwise pathless commit was silently ignored. It also rejects a new signer whose signature scheme does not match the group's ciphersuite with `CreateCommitError::InvalidSignerCiphersuite`.
- [#2149](https://github.com/openmls/openmls/pull/2149): External commits now have a single authoritative credential: the `CredentialWithKey` passed to `ExternalCommitBuilder::build_group`. Leaf node parameters that pin a different credential are rejected with the new `CreateCommitError::ExternalCommitCredentialMismatch`, and `build_with_new_signer` on an external commit fails with the new `CreateCommitError::ExternalCommitWithNewSigner`.
- [#2146](https://github.com/openmls/openmls/pull/2146): The `Debug` output of `HpkePrivateKey` and `ExporterSecret` no longer contains the secret bytes. The `crypto-debug` feature now also enables the corresponding feature in `openmls_traits`, restoring the full output for debugging.
- [#2109](https://github.com/openmls/openmls/pull/2109): Group creation, key package creation, welcome processing, external commits, and `PublicGroup` creation from external input now fail early with a dedicated `UnsupportedCiphersuite` error when the crypto provider does not support the ciphersuite, instead of failing deep inside a crypto operation.
- [#2109](https://github.com/openmls/openmls/pull/2109): `ExternalCommitError::UnsupportedCiphersuite` and `ExternalCommitBuilderError::UnsupportedCiphersuite` now carry the unsupported `Ciphersuite`.
- [#1980](https://github.com/openmls/openmls/pull/1980): Enrich limetime related errors returned during leaf node validation with more information
- [#1972](https://github.com/openmls/openmls/pull/1972): The method `MlsGroup::max_past_epochs()` now returns an `Option<usize>`, rather than a `usize`
- [#1963](https://github.com/openmls/openmls/pull/1963): `MessageEncryptionError` is now part of the public API, but only surfaces if the `virtual-clients-draft` feature flag is enabled.
- [#2043](https://github.com/openmls/openmls/pull/2043): Renamed and deprecated `MlsGroup::propose_external_psk` to `MlsGroup::propose_pre_shared_key`. Same for the `_by_value` variant.
- [#2084](https://github.com/openmls/openmls/pull/2084): Renamed `StageCommitError::OwnCommit` to `StageCommitError::OwnCommitMismatch`, now returned only when a Commit authored by this client does not match the pending commit.
- [#2099](https://github.com/openmls/openmls/pull/2099): Removed `ValidationError::CannotDecryptOwnMessage`; processing an own `PrivateMessage` is no longer an error.
- [#2060](https://github.com/openmls/openmls/pull/2060) Renamed `extensions-draft-08` feature flag to `extensions-draft`.
- Reworked the receive-side API for `AppDataUpdate` proposals (`extensions-draft` feature). `MlsGroup::process_message` now returns a commit covering `AppDataUpdate` proposals as `ProcessedMessageContent::UnresolvedAppDataCommit`. Applications inspect the verified proposals via `UnresolvedAppDataCommit::app_data_update_proposals()` and resume staging with `MlsGroup::stage_app_data_commit()`. This replaces the `MlsGroup::unprotect_message`/`MlsGroup::process_unverified_message_with_app_data_updates` flow, which exposed unverified message content; both functions are no longer public, and `ProcessMessageError::FoundAppDataUpdateProposal` was removed.
- [#2098](https://github.com/openmls/openmls/pull/2098): Extended the reworked receive-side API for `AppDataUpdate` proposals to `PublicGroup` (`extensions-draft` feature). `PublicGroup::process_message` now returns a commit covering `AppDataUpdate` proposals as `ProcessedMessageContent::UnresolvedAppDataCommit`. Applications compute the updates with the new `PublicGroup::app_data_dictionary_updater()` and resume staging with the new `PublicGroup::stage_app_data_commit()`. This replaces `PublicGroup::process_message_with_app_data_updates`, which was removed. Also added `MlsGroup::resolve_app_data_commit()` and `PublicGroup::resolve_app_data_commit()`, which stage an `UnresolvedAppDataCommit` and return the same `ProcessedMessage` with regular `StagedCommitMessage` content, so callers can keep a single code path for commits with and without `AppDataUpdate` proposals. Made `StagedCommit::safe_export_secret()` public so secrets of the new epoch can be exported from resolved commits before merging.
- Removed the `openmls::wasm` module, a `test-utils`-gated re-export of `wasm_bindgen_test::wasm_bindgen_test` that worked around an old `rstest` issue. `rstest` is no longer a dependency and nothing used the re-export, so `openmls` no longer depends on `wasm-bindgen-test`.
- [#2083](https://github.com/openmls/openmls/pull/2083): Raised MSRV to Rust 1.91.
- Bumped the minimum required versions of `openmls_traits` (0.6.0), `openmls_memory_storage` (0.6.0), `openmls_rust_crypto` (0.6.0), `openmls_libcrux_crypto` (0.4.0), `openmls_basic_credential` (0.6.0), `openmls_sqlite_storage` (0.3.0), and `openmls_test` (0.3.0); added the new `openmls_serialization_helpers` (0.1.0) crate. All of these are additive releases (new PQ ciphersuite support, virtual-clients-draft storage plumbing, MSRV bump); `openmls_traits`, `openmls_memory_storage`, `openmls_libcrux_crypto` and `openmls_sqlite_storage` also carry the `extensions-draft-08` → `extensions-draft` feature-flag rename from #2060 (an unstable/draft feature, never part of a stable release).

## 0.8.1 (2026-02-13)

### Added

- [#1955](https://github.com/openmls/openmls/pull/1955): Expose functions that allow access to (blank) leaves and parent nodes

### Changed

- [#1964](https://github.com/openmls/openmls/pull/1964): update libcrux and rust_crypto provider dependencies, due to https://github.com/cryspen/libcrux/security/advisories/GHSA-435g-fcv3-8j26 and https://github.com/cryspen/hpke-rs/security/advisories/GHSA-g433-pq76-6cmf

## 0.8.0 (2026-02-04)

### Added

- [#1855](https://github.com/openmls/openmls/pull/1855): Added the `swap_members()` method to `MlsGroup` to replace members in a group, as well as the `WelcomeCommitMessages` and `SwapMembersError` structs.
- [#1868](https://github.com/openmls/openmls/pull/1868): Implemented AppEphemeral functionality as defined in the MLS Extensions draft and replaced the existing AppAck proposal with the AppAck object, which can now be conveyed inside an AppEphemeral proposal. These features are behind the `extensions-draft-08` feature flag.
- [#1874](https://github.com/openmls/openmls/pull/1874): In the `openmls_libcrux_crypto` provider, added AES-GCM support.
- [#1900](https://github.com/openmls/openmls/pull/1900): Implemented GREASE (Generate Random Extensions And Sustain Extensibility) support as defined in [RFC 9420 Section 13.5](https://www.rfc-editor.org/rfc/rfc9420.html#section-13.5):
  - Added `Grease(u16)` variants to `ProposalType`, `ExtensionType`, and `CredentialType` enums
  - Added `is_grease()` methods to all GREASE-capable types including `VerifiableCiphersuite`
  - Added `Capabilities::with_grease()` and `CapabilitiesBuilder::with_grease()` convenience methods to inject random GREASE values
  - GREASE values are automatically recognized during deserialization and filtered during validation (treated the same as unknown values)
  - Added comprehensive unit and integration tests for GREASE handling
  - Added user manual documentation for GREASE support
- [#1903](https://github.com/openmls/openmls/pull/1903): Added new error variants `MissingOwnLeaf` and `MissingCiphertext` to `ApplyUpdatePathError` for more fine-grained error handling in TreeSync.

### Fixed

- [#1868](https://github.com/openmls/openmls/pull/1868): The implementation of [valn0311](https://validation.openmls.tech/#valn0311), was updated to check support for all non-default proposals, instead of only checking support for Custom proposals.
- [#1871](https://github.com/openmls/openmls/pull/1871): Fixed a bug where the application export tree (part of the `extensions-draft-08` feature) was not stored properly after group creation.
- [#1943](https://github.com/openmls/openmls/pull/1943): Fix a proposal validation check that erroneously requires members that are being removed in a commit to also support all proposal types used in the commit.
- [GHSA-8x3w-qj7j-gqhf](https://github.com/openmls/openmls/security/advisories/GHSA-8x3w-qj7j-gqhf): Check length when comparing tags

### Changed

- [#1874](https://github.com/openmls/openmls/pull/1874): Changed `ProposalType`, `ExtensionType`, and `CredentialType` enums to include `Grease(u16)` variant.
- [#1924](https://github.com/openmls/openmls/pull/1924): Exposed `JoinBuilder::new` as public API.
- [#1929](https://github.com/openmls/openmls/pull/1929): Change creation of new `MlsGroup`s s.t. creation fails if there is already a group with the same `GroupId` in storage. This affects both creation of fresh groups and creation of groups through a `Welcome` message. An application that wants to replace a group can either delete the group manually or call `replace_old_group` in the `JoinBuilder` or the `MlsGroupBuilder`.
- [#1928](https://github.com/openmls/openmls/pull/1928): Processing a commit now fails if it contains a duplicate PSK proposal.
- [#1926](https://github.com/openmls/openmls/pull/1926):
  - Updated `getrandom` dependency in `js` feature to `0.3.4`
  - Removed `libcrux-provider-js` feature (the `libcrux-provider`,`js` features are now sufficient to enable the libcrux crypto provider with support for compiling to wasm)

## 0.7.2 (2026-02-04)

### Fixed

- [#1944](https://github.com/openmls/openmls/pull/1944): Fix a bug due to which a wrong credential could be retrieved for validation of messages from past epochs.

## 0.7.1 (2025-09-24)

### Added

- [#1801](https://github.com/openmls/openmls/pull/1801): Added `MlsGroup::external_commit_builder`.
- [#1814](https://github.com/openmls/openmls/pull/1814): Allow disabling leaf node lifetime validation in the ratchet tree when joining a group.
  - `StagedWelcome::build_from_welcome`: Alternative to `new_from_welcome` in a builder style that allows disabling lifetime validation of the incoming ratchet tree.
  - `Lifetime::init`: Set explicit lifetimes for a key package.
- [#1801](https://github.com/openmls/openmls/pull/1801): Added `MlsGroup::external_commit_builder`.
- [#1725](https://github.com/openmls/openmls/pull/1725): Added "Safe exporter" as defined in the MLS extension draft behind the `extensions-draft-08` feature flag. Previously serialized groups will derive the exporter upon creating/processing and merging the next commit.
- [#1840](https://github.com/openmls/openmls/pull/1840): Add `has_pending_proposals` getter method to `MlsGroup`.

### Fixed

- [#1846](https://github.com/openmls/openmls/pull/1846): Fix persistence during message processing by properly persisting the secret tree after processing private messages and improve forward secrecy within epochs.

### Changed

- [#1846](https://github.com/openmls/openmls/pull/1846): Processing messages in `MlsGroup` and `PublicGroup` now returns two different error types: `ProcessMessageError` and `PublicProcessMessageError`. `ProcessMessageError` now includes a storage error variant and `PublicProcessMessageError` no longer includes the `GroupStateError` variant.
- [#1851](https://github.com/openmls/openmls/pull/1851): The GroupInfos in Welcome messages no longer contain an ExternalPub extension. This extension is generally useless for new group members, as its only purpose is to facilitate external joins.

### Deprecated

- [#1801](https://github.com/openmls/openmls/pull/1801): Deprecated `MlsGroup::join_by_external_commit` in favor of `MlsGroup::external_commit_builder`.

## 0.7.0 (2025-07-17)

### Added

- [#1661](https://github.com/openmls/openmls/pull/1661): Add `member_at` getter method to `MlsGroup`, `not_before` and `not_after` getter methods to `Lifetime` and `life_time` getter method to `KeyPackage`.
- [#1688](https://github.com/openmls/openmls/pull/1688): Add `unknown()` getter method to `Extensions`.
- [#1666](https://github.com/openmls/openmls/pull/1666): Add `members()` and `group_context()` getter methods to `StagedWelcome`.
- [#1672](https://github.com/openmls/openmls/pull/1672): Add `epoch()` getter method to `VerifiableGroupInfo`.
- [#1673](https://github.com/openmls/openmls/pull/1673): Return more specific error when attempting to decrypt own messages: `ProcessMessageError::ValidationError(ValidationError::CannotDecryptOwnMessage)`.
- [#1675](https://github.com/openmls/openmls/pull/1675): Add `CommitBuilder` that can be used to create commit messages.
- [#1682](https://github.com/openmls/openmls/pull/1682): Add stage provider backed by Sqlite.
- [#1704](https://github.com/openmls/openmls/pull/1704): Add support for SelfRemove proposals as specified in the [MLS extensions draft specification](https://datatracker.ietf.org/doc/html/draft-ietf-mls-extensions).
- [#1735](https://github.com/openmls/openmls/pull/1735): Add `self_update_with_new_signer` function to `MlsGroup`, as well as a `build_with_new_signer` build option for the `CommitBuilder`. Both can be used to create commits that rotate the creator's signature key.
- [#1731](https://github.com/openmls/openmls/pull/1731): Add helpers to recover from group state forks, hidden behind the new `fork-resolution` feature flag.
- [#1750](https://github.com/openmls/openmls/pull/1750): Support add proposals from external senders, using `ExternalProposal::new_add()`.
- [#1766](https://github.com/openmls/openmls/pull/1766): New error variant for commit creation: If a new signer is introduced via `self_update_with_new_signer` and additionally a `CredentialWithKey` is provided via `LeafNodeParameters`, an `InvalidLeafNodeParameters` error is thrown.
- [#1774](https://github.com/openmls/openmls/pull/1774): Add flag to control the return of a `GroupInfo` when building a commit using the `CommitBuilder`. Setting that flag overrides the `use_ratchet_tree_extension` flag in `MlsGroupJoinConfig`.
- [#1784](https://github.com/openmls/openmls/pull/1784): Support group context extension proposals from external senders, using `ExternalProposal::new_group_context_extensions()`.

### Fixed

- [#1657](https://github.com/openmls/openmls/pull/1657): Fix leaf node validation checks.
- [#1667](https://github.com/openmls/openmls/pull/1667): Fix remove proposal validation checks.
- [#1684](https://github.com/openmls/openmls/pull/1684): Fix external init proposal validation checks.
- [#1691](https://github.com/openmls/openmls/pull/1691): Fix the way credentials are looked up when processing messages from previous epochs.
- [#1702](https://github.com/openmls/openmls/pull/1702): Fix multiple validation checks.
- [#1703](https://github.com/openmls/openmls/pull/1703): Fix a bug where updates proposals were not properly cleared if a remove proposal is present for the same group member.
- [#1793](https://github.com/openmls/openmls/pull/1793): Fix a bug where SelfRemoves were not taken into account when computing the sender index of external committers
- [#1763](https://github.com/openmls/openmls/pull/1763): Fix which extension types are considered valid in a leaf node.
- [#1797](https://github.com/openmls/openmls/pull/1797): Fix when tree diff trimming is performed.

### Changed

- [#1661](https://github.com/openmls/openmls/pull/1661): Expose `extensions` getter method on `GroupContextExtensionProposal`.
- [#1669](https://github.com/openmls/openmls/pull/1669): The data in the enum variant `ProtocolMessage::PublicMessage` is wrapped in `Box`.
- [#1700](https://github.com/openmls/openmls/pull/1700): During commit processing, OpenMLS will now return a `StorageError` if the storage provider fails while fetching `encryption_epoch_key_pairs`. Previously, it would ignore any error returned by the storage provider and just assume that no keys could be found (which typically lead to an error later during commit processing).
- [#1762](https://github.com/openmls/openmls/pull/1762): Expose `LeafNodeSource` to allow handling output of `LeafNode::leaf_node_source()`.
- [#1767](https://github.com/openmls/openmls/pull/1767): Return a more specific error when private messages that are too old are processed. The error type has changed from `ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(MessageDecryptionError::AeadError))` to `ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(MessageDecryptoinError::SecretTree(SecretTreeError::TooDistantInThePast)))`.
- [#1786](https://github.com/openmls/openmls/pull/1786): Tighten the requirements for the providers for `MlsGroup::export_secret()` and `MlsGroup::export_group_info()`. The function now only require the `OpenMlsCrypto` provider.
- [#1793](https://github.com/openmls/openmls/pull/1793): Align the proposal types of the SelfRemove an AppAck proposals to version 06 of the MLS extensions draft.

## 0.6.0 (2024-09-04)

### Added

- [#1639](https://github.com/openmls/openmls/pull/1639): Introduce `PublicStorageProvider` trait to independently allow for the storage of `PublicGroup` instances.
- [#1641](https://github.com/openmls/openmls/pull/1641): Extend the `PublicGroup` API with `add_proposal()`, `remove_proposal()`, and `queued_proposals()`.

### Changed

- [#1637](https://github.com/openmls/openmls/pull/1637): Remove `serde` from `MlsGroup`.
- [#1638](https://github.com/openmls/openmls/pull/1638): Remove `serde` from `PublicGroup`. `PublicGroup::load()` becomes public to load a group from the storage provider.
- [#1642](https://github.com/openmls/openmls/pull/1642): `OpenMlsProvider` is no longer required for the `PublicGroup` API. The `PublicGroup` API now uses the `PublicStorageProvider` trait directly. `ProcessMessageError::InvalidSignature` was removed and replaced with `ValidationError::InvalidSignature`.

### Removed

### Fixed

- [#1641](https://github.com/openmls/openmls/pull/1641): Fixed missing storage of queued proposals & clearing of the queued proposals.

## 0.6.0 (2024-07-22)

### Added

- [#1629](https://github.com/openmls/openmls/pull/1629): Add `add_members_without_update` function to `MlsGroup` to allow the creation of add-only commits
- [#1506](https://github.com/openmls/openmls/pull/1506): Add `StagedWelcome` and `StagedCoreWelcome` to make joining a group staged in order to inspect the `Welcome` message. This was followed up with PR [#1533](https://github.com/openmls/openmls/pull/1533) to adjust the API.
- [#1516](https://github.com/openmls/openmls/pull/1516): Add `MlsGroup::clear_pending_proposals` to the public API; this allows users to clear a group's internal `ProposalStore`
- [#1565](https://github.com/openmls/openmls/pull/1565): Add new `StorageProvider` trait to the `openmls_traits` crate.

### Changed

- [#1464](https://github.com/openmls/openmls/pull/1464): Add builder pattern for `MlsGroup`; split `MlsGroupJoinConfig` into `MlsGroupCreateConfig` and `MlsGroupJoinConfig`
- [#1473](https://github.com/openmls/openmls/pull/1473): Allow setting group context extensions when building an MlsGroup(Config).
- [#1475](https://github.com/openmls/openmls/pull/1475): Fully process GroupContextExtension proposals
- [#1477](https://github.com/openmls/openmls/pull/1477): Allow setting leaf node extensions and capabilities of the group creator when creating an MlsGroup(Config)
- [#1478](https://github.com/openmls/openmls/pull/1478): Remove explicit functions to set `RequiredCapabilitiesExtension` and `ExternalSendersExtension` when building an MlsGroup(Config) in favor of the more general function to set group context extensions
- [#1479](https://github.com/openmls/openmls/pull/1479): Allow the use of extensions with `ExtensionType::Unknown` in group context, key packages and leaf nodes
- [#1488](https://github.com/openmls/openmls/pull/1488): Allow unknown credentials. Credentials other than the basic credential or X.509 may be used now as long as they are encoded as variable-sized vectors.
- [#1527](https://github.com/openmls/openmls/pull/1527): CredentialType::Unknown is now called CredentialType::Other.
- [#1543](https://github.com/openmls/openmls/pull/1543): PreSharedKeyId.write_to_key_store() no longer requires the cipher suite.
- [#1546](https://github.com/openmls/openmls/pull/1546): Add experimental ciphersuite based on the PQ-secure XWing hybrid KEM (currently supported only by the libcrux crypto provider).
- [#1548](https://github.com/openmls/openmls/pull/1548): CryptoConfig is now replaced by just Ciphersuite.
- [#1542](https://github.com/openmls/openmls/pull/1542): Add support for custom proposals. ProposalType::Unknown is now called ProposalType::Other. Proposal::Unknown is now called Proposal::Other.
- [#1559](https://github.com/openmls/openmls/pull/1559): Remove the `PartialEq` type constraint on the error type of both the `OpenMlsRand` and `OpenMlsKeyStore` traits. Additionally, remove the `Clone` type constraint on the error type of the `OpenMlsRand` trait.
- [#1565](https://github.com/openmls/openmls/pull/1565): Removed `OpenMlsKeyStore` and replace it with a new `StorageProvider` trait in the `openmls_traits` crate.
- [#1606](https://github.com/openmls/openmls/pull/1606): Added additional `LeafNodeParameters` argument to `MlsGroup.self_update()` and `MlsGroup.propose_self_update()` to allow for updating the leaf node with custom parameters. `MlsGroup::join_by_external_commit()` now also takes optional parameters to set the capabilities and the extensions of the LeafNode.
- [#1615](https://github.com/openmls/openmls/pull/1615): Changes the AAD handling. The AAD is no longer persisted and needs to be set before every API call that generates an `MlsMessageOut`. The functions `ProccessedMessage` to accees the AAD has been renamed to `aad()`.

### Fixed

- [#1503](https://github.com/openmls/openmls/pull/1503): Fix `CoreGroup` to check for `LastResortExtension` before deleting leaf encryption keypair from the key store in `new_from_welcome`; this allows the same `KeyPackage` (with last resort extension) to be used to join multiple groups

## 0.5.0 (2023-07-20)

This release has many breaking API changes, a few of them are listed below:

- [#902](https://github.com/openmls/openmls/pull/902): Implement External Add proposal (NewMember sender only) and replace ~~`Sender::NewMember`~~ by `Sender::NewMemberProposal` and `Sender::NewMemberCommit` for external proposals and external commits repectively
- [#903](https://github.com/openmls/openmls/pull/903): Rename MlsGroup's resumptionn_secret to resumption_secret
- [#1058](https://github.com/openmls/openmls/pull/1058): Rename resumption_secret to resumption_psk
- [#900:](https://github.com/openmls/openmls/pull/900) Expose SerializedMlsGroup until issue [#245](https://github.com/openmls/openmls/issues/245) is done
- [#1117](https://github.com/openmls/openmls/pull/1117): Remove signature key indirection
- [#1123](https://github.com/openmls/openmls/pull/1123): Rename ResumptionPsk to ResumptionPskSecret and resumption_psk to resumption_psk_secret
- [#1155](https://github.com/openmls/openmls/pull/1155): MlsGroup.members() now returns an iterator over group members, MlsGroup.merge_staged_commit() no longer returns a Result
- [#1193](https://github.com/openmls/openmls/pull/1193): `MlsGroup.propose_self_update` takes the new `LeafNode` now instead of a `KeyPackage`. `LeafNode.generate` can be used to generate a new `LeafNode` for an update proposal.

## 0.4.1 (2022-06-07)

### Added

- [#873:](https://github.com/openmls/openmls/pull/873) Signature sub-module of the ciphersuite module is now public.
- [#873:](https://github.com/openmls/openmls/pull/873) Signature keys can be imported and exported with the crypto-subtle feature.
- [#873:](https://github.com/openmls/openmls/pull/873) BasicCredentials can now be created from existing signature keys.

### Changed

- [#890:](https://github.com/openmls/openmls/pull/890) Join group by External Commit API does not expect proposal store.

## 0.4.0 (2022-02-28)

- initial release

_Please disregard any previous versions._
