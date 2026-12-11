use openmls_basic_credential::SignatureKeyPair;
use openmls_test::openmls_test;
use openmls_traits::{
    storage::{traits, Entity, StorageProvider as _, CURRENT_VERSION},
    types::Ciphersuite,
    OpenMlsProvider,
};

use crate::{
    credentials::{test_utils::new_credential, CredentialWithKey},
    framing::*,
    group::{mls_group::tests_and_kats::utils::setup_alice_bob_group, *},
    key_packages::*,
    messages::Welcome,
    treesync::{
        node::encryption_keys::EncryptionKeyPair, EncryptionKey, LeafNodeParameters, RatchetTreeIn,
    },
};

/// The storage location of a group instance's epoch key pairs.
struct EpochKeyPairsLocation {
    group_id: GroupId,
    epoch: GroupEpoch,
    leaf_index: u32,
}

impl EpochKeyPairsLocation {
    fn of(group: &MlsGroup) -> Self {
        Self {
            group_id: group.group_id().clone(),
            epoch: group.epoch(),
            leaf_index: group.own_leaf_index().u32(),
        }
    }

    fn stored_key_pairs(&self, provider: &impl OpenMlsProvider) -> Vec<EncryptionKeyPair> {
        provider
            .storage()
            .encryption_epoch_key_pairs(&self.group_id, &self.epoch, self.leaf_index)
            .unwrap()
    }
}

/// Proposes an update without sending it. Returns the encryption key of the
/// proposed leaf node, whose key pair is now in storage.
fn propose_unsent_update(
    provider: &impl OpenMlsProvider,
    group: &mut MlsGroup,
    signer: &SignatureKeyPair,
) -> EncryptionKey {
    group
        .propose_self_update(provider, signer, LeafNodeParameters::default())
        .unwrap();
    let [leaf_node] = group.own_leaf_nodes.as_slice() else {
        panic!("expected exactly one own leaf node");
    };
    let encryption_key = leaf_node.encryption_key().clone();
    assert!(stored_encryption_key_pair(provider, &encryption_key).is_some());
    encryption_key
}

fn stored_encryption_key_pair(
    provider: &impl OpenMlsProvider,
    encryption_key: &EncryptionKey,
) -> Option<EncryptionKeyPair> {
    provider
        .storage()
        .encryption_key_pair(encryption_key)
        .unwrap()
}

/// Asserts that the stored group with the given ID carries none of the old
/// instance's pending state.
fn assert_no_pending_state(provider: &impl OpenMlsProvider, group_id: &GroupId) {
    let group = MlsGroup::load(provider.storage(), group_id)
        .unwrap()
        .unwrap();
    assert!(group.own_leaf_nodes.is_empty());
    assert_eq!(group.pending_proposals().count(), 0);
}

fn commit_and_merge(
    provider: &impl OpenMlsProvider,
    group: &mut MlsGroup,
    signer: &SignatureKeyPair,
) -> MlsMessageOut {
    let commit = group
        .self_update(provider, signer, LeafNodeParameters::default())
        .unwrap()
        .into_commit();
    group.merge_pending_commit(provider).unwrap();
    commit
}

fn process_and_merge(provider: &impl OpenMlsProvider, group: &mut MlsGroup, commit: MlsMessageOut) {
    let message = MlsMessageIn::from(commit)
        .try_into_protocol_message()
        .unwrap();
    let processed = group.process_message(provider, message).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) = processed.into_content()
    else {
        panic!("expected a commit");
    };
    group.merge_staged_commit(provider, *staged_commit).unwrap();
}

/// Alice removes Bob, and Bob merges his removal. Returns Bob's epoch key
/// pair location from before the removal.
fn remove_bob(
    alice_provider: &impl OpenMlsProvider,
    alice_group: &mut MlsGroup,
    alice_signer: &SignatureKeyPair,
    bob_provider: &impl OpenMlsProvider,
    bob_group: &mut MlsGroup,
) -> EpochKeyPairsLocation {
    let old_location = EpochKeyPairsLocation::of(bob_group);
    assert!(!old_location.stored_key_pairs(bob_provider).is_empty());

    let (commit, _welcome, _group_info) = alice_group
        .remove_members(alice_provider, alice_signer, &[bob_group.own_leaf_index()])
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();
    process_and_merge(bob_provider, bob_group, commit);
    assert!(!bob_group.is_active());

    old_location
}

/// Alice adds Bob with a fresh KeyPackage. Returns the Welcome and the ratchet
/// tree Bob needs to join.
fn add_bob(
    alice_provider: &impl OpenMlsProvider,
    alice_group: &mut MlsGroup,
    alice_signer: &SignatureKeyPair,
    bob_provider: &impl OpenMlsProvider,
    bob_signer: &SignatureKeyPair,
    bob_credential: CredentialWithKey,
) -> (Welcome, RatchetTreeIn) {
    let ciphersuite = alice_group.ciphersuite();
    let bob_key_package =
        KeyPackageBundle::generate(bob_provider, bob_signer, ciphersuite, bob_credential);
    let (_commit, welcome, _group_info) = alice_group
        .add_members(
            alice_provider,
            alice_signer,
            &[bob_key_package.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();
    let welcome = MlsMessageIn::from(welcome).into_welcome().unwrap();
    (welcome, alice_group.export_ratchet_tree().into())
}

#[openmls_test]
fn rejoining_by_external_commit_deletes_old_instance_keys() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, mut bob_group, bob_signer, _, bob_credential) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);
    let commit = commit_and_merge(alice_provider, &mut alice_group, &alice_signer);
    process_and_merge(bob_provider, &mut bob_group, commit);

    let old_location = EpochKeyPairsLocation::of(&bob_group);
    assert!(!old_location.stored_key_pairs(bob_provider).is_empty());
    let update_key = propose_unsent_update(bob_provider, &mut bob_group, &bob_signer);

    // Bob misses a commit and resyncs with an external commit.
    commit_and_merge(alice_provider, &mut alice_group, &alice_signer);
    let group_info = alice_group
        .export_group_info(alice_provider.crypto(), &alice_signer, true)
        .unwrap()
        .into_verifiable_group_info()
        .unwrap();
    let (bob_group, _bundle) = MlsGroup::external_commit_builder()
        .with_config(MlsGroupJoinConfig::default())
        .build_group(bob_provider, group_info, bob_credential)
        .unwrap()
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(bob_provider.crypto(), &bob_signer, |_| true)
        .unwrap()
        .finalize(bob_provider)
        .unwrap();

    assert!(old_location.stored_key_pairs(bob_provider).is_empty());
    assert!(stored_encryption_key_pair(bob_provider, &update_key).is_none());
    assert_no_pending_state(bob_provider, bob_group.group_id());
}

#[openmls_test]
fn rejoining_a_deleted_group_by_welcome_deletes_old_instance_keys() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, mut bob_group, bob_signer, _, bob_credential) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);

    let old_location = remove_bob(
        alice_provider,
        &mut alice_group,
        &alice_signer,
        bob_provider,
        &mut bob_group,
    );
    bob_group.delete(bob_provider.storage()).unwrap();
    assert!(old_location.stored_key_pairs(bob_provider).is_empty());

    // Stands in for key pairs that a deleted group left in storage.
    let leftover_key_pair = EncryptionKeyPair::random(bob_provider.crypto(), ciphersuite).unwrap();
    bob_provider
        .storage()
        .write_encryption_epoch_key_pairs(
            &old_location.group_id,
            &old_location.epoch,
            old_location.leaf_index,
            &[leftover_key_pair],
        )
        .unwrap();

    let (welcome, ratchet_tree) = add_bob(
        alice_provider,
        &mut alice_group,
        &alice_signer,
        bob_provider,
        &bob_signer,
        bob_credential,
    );
    let bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(ratchet_tree),
    )
    .unwrap()
    .into_group(bob_provider)
    .unwrap();

    assert!(old_location.stored_key_pairs(bob_provider).is_empty());
    assert!(!EpochKeyPairsLocation::of(&bob_group)
        .stored_key_pairs(bob_provider)
        .is_empty());
}

#[openmls_test]
fn replacing_a_group_by_welcome_deletes_old_instance_state() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, mut bob_group, bob_signer, _, bob_credential) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);
    let update_key = propose_unsent_update(bob_provider, &mut bob_group, &bob_signer);

    let old_location = remove_bob(
        alice_provider,
        &mut alice_group,
        &alice_signer,
        bob_provider,
        &mut bob_group,
    );

    let (welcome, ratchet_tree) = add_bob(
        alice_provider,
        &mut alice_group,
        &alice_signer,
        bob_provider,
        &bob_signer,
        bob_credential,
    );
    let bob_group =
        StagedWelcome::build_from_welcome(bob_provider, &MlsGroupJoinConfig::default(), welcome)
            .unwrap()
            .with_ratchet_tree(ratchet_tree)
            .replace_old_group()
            .build()
            .unwrap()
            .into_group(bob_provider)
            .unwrap();

    assert!(old_location.stored_key_pairs(bob_provider).is_empty());
    assert!(stored_encryption_key_pair(bob_provider, &update_key).is_none());
    assert_no_pending_state(bob_provider, bob_group.group_id());
}

#[openmls_test]
fn replacing_a_group_on_creation_deletes_old_instance_state() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, _bob_group, _bob_signer, alice_credential, _) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);
    let update_key = propose_unsent_update(alice_provider, &mut alice_group, &alice_signer);
    let old_location = EpochKeyPairsLocation::of(&alice_group);
    assert!(!old_location.stored_key_pairs(alice_provider).is_empty());

    let alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_group_id(alice_group.group_id().clone())
        .replace_old_group()
        .build(alice_provider, &alice_signer, alice_credential)
        .unwrap();

    assert!(old_location.stored_key_pairs(alice_provider).is_empty());
    assert!(stored_encryption_key_pair(alice_provider, &update_key).is_none());
    assert_no_pending_state(alice_provider, alice_group.group_id());
}

/// A stored join config that doesn't decode as an `MlsGroupJoinConfig`.
#[derive(serde::Serialize, serde::Deserialize)]
struct UndecodableJoinConfig(String);

impl Entity<CURRENT_VERSION> for UndecodableJoinConfig {}
impl traits::MlsGroupJoinConfig<CURRENT_VERSION> for UndecodableJoinConfig {}

/// Alice queues an update proposal, `break_group` leaves her group in a state
/// that `MlsGroup::load` can't load, and Alice replaces the group on creation.
fn assert_replacing_unloadable_group_deletes_its_state<P: OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    alice_provider: &P,
    bob_provider: &P,
    break_group: impl FnOnce(&P, &GroupId),
) {
    let (mut alice_group, alice_signer, _bob_group, _bob_signer, alice_credential, _) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);
    let update_key = propose_unsent_update(alice_provider, &mut alice_group, &alice_signer);
    let old_location = EpochKeyPairsLocation::of(&alice_group);
    assert!(!old_location.stored_key_pairs(alice_provider).is_empty());

    break_group(alice_provider, alice_group.group_id());
    assert!(!matches!(
        MlsGroup::load(alice_provider.storage(), alice_group.group_id()),
        Ok(Some(_))
    ));

    let alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_group_id(alice_group.group_id().clone())
        .replace_old_group()
        .build(alice_provider, &alice_signer, alice_credential)
        .unwrap();

    assert!(old_location.stored_key_pairs(alice_provider).is_empty());
    assert!(stored_encryption_key_pair(alice_provider, &update_key).is_none());
    assert_no_pending_state(alice_provider, alice_group.group_id());
}

#[openmls_test]
fn replacing_an_undecodable_group_deletes_its_state() {
    assert_replacing_unloadable_group_deletes_its_state(
        ciphersuite,
        &Provider::default(),
        &Provider::default(),
        |provider, group_id| {
            provider
                .storage()
                .write_mls_join_config(group_id, &UndecodableJoinConfig("undecodable".into()))
                .unwrap();
            assert!(MlsGroup::load(provider.storage(), group_id).is_err());
        },
    );
}

#[openmls_test]
fn replacing_a_partly_deleted_group_deletes_its_state() {
    assert_replacing_unloadable_group_deletes_its_state(
        ciphersuite,
        &Provider::default(),
        &Provider::default(),
        |provider, group_id| {
            provider.storage().delete_group_config(group_id).unwrap();
            assert!(MlsGroup::load(provider.storage(), group_id)
                .unwrap()
                .is_none());
        },
    );
}

#[openmls_test]
fn creating_a_group_deletes_orphaned_epoch_key_pairs() {
    let provider = &Provider::default();
    let (credential, signer) =
        new_credential(provider, b"Alice", ciphersuite.signature_algorithm());
    let orphaned_location = EpochKeyPairsLocation {
        group_id: GroupId::from_slice(b"orphaned"),
        epoch: GroupEpoch::from(7),
        leaf_index: 3,
    };
    let orphaned_key_pair = EncryptionKeyPair::random(provider.crypto(), ciphersuite).unwrap();
    provider
        .storage()
        .write_encryption_epoch_key_pairs(
            &orphaned_location.group_id,
            &orphaned_location.epoch,
            orphaned_location.leaf_index,
            &[orphaned_key_pair],
        )
        .unwrap();

    MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_group_id(orphaned_location.group_id.clone())
        .build(provider, &signer, credential)
        .unwrap();

    assert!(orphaned_location.stored_key_pairs(provider).is_empty());
}

#[cfg(feature = "virtual-clients-draft")]
#[openmls_test]
fn replacing_an_emulation_group_keeps_its_derivation_epochs() {
    use crate::components::vc_derivation_info::{
        EpochId, VcDerivationEpochLogEntry, VcDerivationEpochState,
    };

    let provider = &Provider::default();
    let (credential, signer) =
        new_credential(provider, b"Emulator", ciphersuite.signature_algorithm());
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .emulation_group(true)
        .build();
    let old_group = MlsGroup::new(provider, &signer, &config, credential.clone()).unwrap();
    let old_epoch_id = old_group
        .newest_vc_derivation_epoch(provider.storage())
        .unwrap()
        .unwrap();

    let new_group = MlsGroup::builder()
        .with_group_id(old_group.group_id().clone())
        .replace_old_group()
        .build_internal(provider, &signer, credential, Some(config))
        .unwrap();
    let new_epoch_id = new_group
        .newest_vc_derivation_epoch(provider.storage())
        .unwrap()
        .unwrap();
    assert_ne!(old_epoch_id, new_epoch_id);

    let mut entries: Vec<VcDerivationEpochLogEntry> = provider
        .storage()
        .vc_derivation_epoch_log_entries(new_group.group_id())
        .unwrap();
    entries.sort_unstable_by_key(|entry| entry.sequence);
    let epoch_ids: Vec<EpochId> = entries
        .iter()
        .map(|entry| entry.epoch_id().clone())
        .collect();
    assert_eq!(epoch_ids, vec![old_epoch_id.clone(), new_epoch_id]);
    let old_state: Option<VcDerivationEpochState> = provider
        .storage()
        .vc_derivation_epoch_state(&old_epoch_id)
        .unwrap();
    assert!(old_state.is_some());
}

#[cfg(feature = "virtual-clients-draft")]
#[openmls_test]
fn replacing_an_emulation_group_with_a_regular_group_deletes_its_derivation_epochs() {
    use crate::components::vc_derivation_info::{
        VcDerivationEpochLogEntry, VcDerivationEpochState,
    };

    let provider = &Provider::default();
    let (credential, signer) =
        new_credential(provider, b"Emulator", ciphersuite.signature_algorithm());
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .emulation_group(true)
        .build();
    let old_group = MlsGroup::new(provider, &signer, &config, credential.clone()).unwrap();
    let old_epoch_id = old_group
        .newest_vc_derivation_epoch(provider.storage())
        .unwrap()
        .unwrap();

    let new_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_group_id(old_group.group_id().clone())
        .replace_old_group()
        .build(provider, &signer, credential)
        .unwrap();

    let loaded_group = MlsGroup::load(provider.storage(), new_group.group_id())
        .unwrap()
        .unwrap();
    assert!(!loaded_group.is_emulation_group());
    let entries: Vec<VcDerivationEpochLogEntry> = provider
        .storage()
        .vc_derivation_epoch_log_entries(new_group.group_id())
        .unwrap();
    assert!(entries.is_empty());
    let old_state: Option<VcDerivationEpochState> = provider
        .storage()
        .vc_derivation_epoch_state(&old_epoch_id)
        .unwrap();
    assert!(old_state.is_none());
}
