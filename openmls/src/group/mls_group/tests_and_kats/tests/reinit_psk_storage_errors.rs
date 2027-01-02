use std::{cell::RefCell, collections::HashMap};

use openmls_basic_credential::SignatureKeyPair;
use openmls_test::openmls_test;
use openmls_traits::{types::Ciphersuite, OpenMlsProvider};
use tls_codec::Serialize as _;

use crate::{
    component::{ComponentId, ComponentType},
    components::vc_derivation_info::VC_COMPONENT_ID,
    credentials::{test_utils::new_credential, BasicCredential, CredentialType, CredentialWithKey},
    extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension, Extensions},
    framing::{MlsMessageIn, MlsMessageOut, ProcessedMessageContent},
    group::{
        errors::{MergeCommitError, MergePendingCommitError, SetReInitInfoError},
        mls_group::tests_and_kats::utils::setup_alice_group,
        tests_and_kats::utils::storage_error::{
            TestProvider, TestStorageError, TestStorageProvider,
        },
        GroupEpoch, GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, ReInitInfo,
        StagedWelcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
    },
    key_packages::KeyPackage,
    messages::proposals::{Proposal, ReInitProposal},
    prelude::{Capabilities, ExtensionType, LeafNode, ProcessMessageError},
    versions::ProtocolVersion,
};

fn failing_storage<'a, P: OpenMlsProvider>(
    provider: &'a P,
    method: &'static str,
) -> TestStorageProvider<'a, P::StorageProvider> {
    TestStorageProvider {
        delegate: provider.storage(),
        errors: RefCell::new(HashMap::from([(
            method,
            vec![TestStorageError::Injected(method)],
        )])),
    }
}

fn reinit_successor<P: OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    provider: &P,
) -> (MlsGroup, ReInitInfo, SignatureKeyPair) {
    let (mut old_group, credential, signer, _) = setup_alice_group(ciphersuite, provider);
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"Successor"),
        ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    old_group
        .commit_builder()
        .add_proposal(Proposal::re_init(reinit_proposal.clone()))
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(provider)
        .unwrap();
    old_group.merge_pending_commit(provider).unwrap();
    let reinit_info = old_group.reinit_info(reinit_proposal).unwrap();
    let successor = MlsGroup::builder()
        .reinit(&reinit_info)
        .build_group(provider, &signer, credential)
        .unwrap();
    (successor, reinit_info, signer)
}

#[openmls_test]
fn set_reinit_info_surfaces_write_error() {
    let provider = &Provider::default();
    let (successor, reinit_info, _signer) = reinit_successor(ciphersuite, provider);

    let storage = failing_storage(provider, "write_reinit_psk");
    assert_eq!(
        successor.set_reinit_info(&storage, &reinit_info),
        Err(SetReInitInfoError::StorageError(
            TestStorageError::Injected("write_reinit_psk")
        ))
    );
    assert!(successor
        .stored_reinit_psk(provider.storage())
        .unwrap()
        .is_none());
}

#[openmls_test]
fn merging_the_first_commit_surfaces_reinit_psk_delete_error() {
    let provider = &Provider::default();
    let (mut successor, reinit_info, signer) = reinit_successor(ciphersuite, provider);
    successor
        .set_reinit_info(provider.storage(), &reinit_info)
        .unwrap();
    successor
        .commit_builder()
        .reinit(provider.crypto(), &reinit_info)
        .unwrap()
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(provider)
        .unwrap();

    let storage = failing_storage(provider, "delete_reinit_psk");
    let failing_provider = TestProvider {
        storage: &storage,
        crypto: provider.crypto(),
    };
    assert_eq!(
        successor.merge_pending_commit(&failing_provider),
        Err(MergePendingCommitError::MergeCommitError(
            MergeCommitError::StorageError(TestStorageError::Injected("delete_reinit_psk"))
        ))
    );
    assert_eq!(successor.epoch(), GroupEpoch::from(0));
    assert!(successor
        .stored_reinit_psk(provider.storage())
        .unwrap()
        .is_some());
}

fn vc_capabilities(ciphersuite: Ciphersuite) -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![ciphersuite])
        .credentials(vec![CredentialType::Basic])
        .extensions(vec![ExtensionType::AppDataDictionary])
        .build()
}

fn vc_leaf_extensions() -> Extensions<LeafNode> {
    let mut dictionary = AppDataDictionary::new();
    dictionary.insert(
        ComponentId::from(ComponentType::AppComponents),
        vec![VC_COMPONENT_ID].tls_serialize_detached().unwrap(),
    );
    Extensions::single(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dictionary),
    ))
    .unwrap()
}

fn sibling_commit_at_epoch_zero<P: OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    alice_a_provider: &P,
    alice_b_provider: &P,
) -> (MlsGroup, MlsGroup, MlsMessageOut) {
    let join_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();

    // === The emulation group of alice_a and alice_b ===
    let (emulator_a_credential, emulator_a_signer) = new_credential(
        alice_a_provider,
        b"EmulatorA",
        ciphersuite.signature_algorithm(),
    );
    let emulation_config = MlsGroupCreateConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .capabilities(vc_capabilities(ciphersuite))
        .with_leaf_node_extensions(vc_leaf_extensions())
        .unwrap()
        .emulation_group(true)
        .build();
    let mut emulator_a = MlsGroup::new(
        alice_a_provider,
        &emulator_a_signer,
        &emulation_config,
        emulator_a_credential,
    )
    .unwrap();
    let (emulator_b_credential, emulator_b_signer) = new_credential(
        alice_b_provider,
        b"EmulatorB",
        ciphersuite.signature_algorithm(),
    );
    let emulator_b_key_package = KeyPackage::builder()
        .leaf_node_capabilities(vc_capabilities(ciphersuite))
        .leaf_node_extensions(vc_leaf_extensions())
        .build(
            ciphersuite,
            alice_b_provider,
            &emulator_b_signer,
            emulator_b_credential,
        )
        .unwrap();
    let (_, welcome, _) = emulator_a
        .add_members(
            alice_a_provider,
            &emulator_a_signer,
            core::slice::from_ref(emulator_b_key_package.key_package()),
        )
        .unwrap();
    emulator_a.merge_pending_commit(alice_a_provider).unwrap();
    StagedWelcome::new_from_welcome(
        alice_b_provider,
        &join_config,
        MlsMessageIn::from(welcome).into_welcome().unwrap(),
        None,
    )
    .unwrap()
    .emulation_group(true)
    .into_group(alice_b_provider)
    .unwrap();
    let epoch_id = emulator_a
        .newest_vc_derivation_epoch(alice_a_provider.storage())
        .unwrap()
        .unwrap();

    // === alice_a creates the group, and alice_b reconstructs it ===
    let vc_signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let vc_credential = CredentialWithKey {
        credential: BasicCredential::new(b"Alice (VC)".to_vec()).into(),
        signature_key: vc_signer.public().into(),
    };
    let mut alice_a_group = MlsGroup::builder()
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .with_capabilities(vc_capabilities(ciphersuite))
        .with_leaf_node_extensions(vc_leaf_extensions())
        .unwrap()
        .vc_emulation(emulator_a.group_id())
        .build(alice_a_provider, &vc_signer, vc_credential)
        .unwrap();
    let group_info = alice_a_group
        .export_group_info(alice_a_provider.crypto(), &vc_signer, true)
        .unwrap();
    let alice_b_group = MlsGroup::vc_join_at_creation(
        alice_b_provider,
        &join_config,
        MlsMessageIn::from(group_info)
            .into_verifiable_group_info()
            .unwrap(),
        None,
        epoch_id,
    )
    .unwrap();

    let commit = alice_a_group
        .commit_builder()
        .vc_emulation(
            alice_a_provider.crypto(),
            alice_a_provider.storage(),
            emulator_a.group_id(),
        )
        .unwrap()
        .load_psks(alice_a_provider.storage())
        .unwrap()
        .build(alice_a_provider.crypto(), &vc_signer, |_| true)
        .unwrap()
        .stage_commit(alice_a_provider)
        .unwrap()
        .into_commit();
    alice_a_group
        .merge_pending_commit(alice_a_provider)
        .unwrap();
    (alice_a_group, alice_b_group, commit)
}

#[openmls_test]
fn reinit_psk_read_error_keeps_the_sibling_commit_processable() {
    let alice_a_provider = &Provider::default();
    let alice_b_provider = &Provider::default();
    let (alice_a_group, mut alice_b_group, commit) =
        sibling_commit_at_epoch_zero(ciphersuite, alice_a_provider, alice_b_provider);
    let commit = MlsMessageIn::from(commit).into_protocol_message().unwrap();

    let storage = failing_storage(alice_b_provider, "reinit_psk");
    let failing_provider = TestProvider {
        storage: &storage,
        crypto: alice_b_provider.crypto(),
    };
    assert_eq!(
        alice_b_group
            .process_message(&failing_provider, commit.clone())
            .unwrap_err(),
        ProcessMessageError::StorageError(TestStorageError::Injected("reinit_psk"))
    );

    // The failed attempt didn't consume the commit's operation secret.
    let processed = alice_b_group
        .process_message(alice_b_provider, commit)
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected a staged commit");
    };
    alice_b_group
        .merge_staged_commit(alice_b_provider, *staged)
        .unwrap();
    assert_eq!(
        alice_b_group.epoch_authenticator(),
        alice_a_group.epoch_authenticator()
    );
}
