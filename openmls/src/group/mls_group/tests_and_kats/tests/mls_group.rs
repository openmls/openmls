use std::{cell::RefCell, collections::HashMap, slice::from_ref};

use mls_group::{
    tests_and_kats::utils::{
        flip_last_byte, setup_alice_bob, setup_alice_bob_group, setup_alice_group, setup_client,
    },
    EncryptionKeyPair, GroupEpochSecrets, MessageSecretsStore,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_test::openmls_test;
use openmls_traits::storage::CURRENT_VERSION;
use signable::Signable;
use tls_codec::{Deserialize, Serialize};

use crate::{
    binary_tree::LeafNodeIndex,
    credentials::{test_utils::new_credential, CredentialType, NewSignerBundle},
    framing::*,
    group::{
        errors::*,
        tests_and_kats::utils::storage_error::{
            TestProvider, TestStorageError, TestStorageProvider,
        },
        *,
    },
    key_packages::*,
    messages::{
        group_info::GroupInfoTBS, proposals::*, EncryptedGroupSecrets, GroupSecretsError, Welcome,
    },
    prelude::{
        ConfirmationTag, ExtensionTypeNotValidInLeafNodeError, InvalidExtensionError, LeafNode,
    },
    schedule::{ExternalPsk, PreSharedKeyId, Psk},
    test_utils::{
        frankenstein::{FrankenFramedContentBody, FrankenPublicMessage},
        single_group_test_framework::{AddMemberConfig, CorePartyState, GroupState},
        test_framework::{
            errors::ClientError, noop_authentication_service, ActionType::Commit, CodecUse,
            MlsGroupTestSetup,
        },
    },
    tree::sender_ratchet::SenderRatchetConfiguration,
    treesync::{
        errors::ApplyUpdatePathError, node::leaf_node::Capabilities, EncryptionKey,
        LeafNodeParameters, TreeSync,
    },
};

#[openmls_test]
fn test_mls_group_persistence<Provider: OpenMlsProvider>() {
    let alice_provider = &Provider::default();
    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    // Define the MlsGroup configuration
    let mls_group_config = MlsGroupCreateConfig::test_default(ciphersuite);

    // === Alice creates a group ===
    let alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_config,
        group_id.clone(),
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    let alice_group_deserialized = MlsGroup::load(alice_provider.storage(), &group_id)
        .expect("Could not deserialize MlsGroup: error")
        .expect("Could not deserialize MlsGroup: doesn't exist");

    assert_eq!(
        (
            alice_group.export_ratchet_tree(),
            alice_group
                .export_secret(alice_provider.crypto(), "test", &[], 32)
                .unwrap()
        ),
        (
            alice_group_deserialized.export_ratchet_tree(),
            alice_group_deserialized
                .export_secret(alice_provider.crypto(), "test", &[], 32)
                .unwrap()
        )
    );
}

// This tests if the remover is correctly passed to the callback when one member
// issues a RemoveProposal and another members issues the next Commit.
#[openmls_test]
fn remover() {
    // Create separate providers for each participant to avoid storage conflicts
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let charlie_provider = &Provider::default();

    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential, bob_kpb, bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);
    let (_charlie_credential, charlie_kpb, charlie_signer, _charlie_pk) =
        setup_client("Charly", ciphersuite, charlie_provider);

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    // Test persistence after Alice creates group
    alice_group
        .ensure_persistence(alice_provider.storage())
        .unwrap();

    // === Alice adds Bob ===
    let (_queued_message, welcome, _group_info) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(bob_kpb.key_package()),
        )
        .expect("Could not add member to group.");

    // Test persistence after Alice adds Bob
    alice_group
        .ensure_persistence(alice_provider.storage())
        .unwrap();

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");

    // Test persistence after Alice merges commit
    alice_group
        .ensure_persistence(alice_provider.storage())
        .unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome.into_welcome().expect("expected a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from staged join");

    // Test persistence after Bob joins group
    bob_group
        .ensure_persistence(bob_provider.storage())
        .unwrap();

    // === Bob adds Charlie ===
    let (queued_messages, welcome, _group_info) = bob_group
        .add_members(
            bob_provider,
            &bob_signer,
            from_ref(charlie_kpb.key_package()),
        )
        .unwrap();

    // Test persistence after Bob adds Charlie
    bob_group
        .ensure_persistence(bob_provider.storage())
        .unwrap();

    let alice_processed_message = alice_group
        .process_message(
            alice_provider,
            queued_messages
                .into_protocol_message()
                .expect("Unexpected message type"),
        )
        .expect("Could not process messages.");
    if let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        alice_processed_message.into_content()
    {
        alice_group
            .merge_staged_commit(alice_provider, *staged_commit)
            .expect("Error merging commit.");

        // Test persistence after Alice merges Bob's staged commit
        alice_group
            .ensure_persistence(alice_provider.storage())
            .unwrap();
    } else {
        unreachable!("Expected a StagedCommit.");
    }

    bob_group
        .merge_pending_commit(bob_provider)
        .expect("error merging pending commit");

    // Test persistence after Bob merges pending commit
    bob_group
        .ensure_persistence(bob_provider.storage())
        .unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome.into_welcome().expect("expected a welcome");

    let mut charlie_group = StagedWelcome::new_from_welcome(
        charlie_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(bob_group.export_ratchet_tree().into()),
    )
    .expect("Error creating group from Welcome")
    .into_group(charlie_provider)
    .expect("Error creating group from Welcome");

    // Test persistence after Charlie joins group
    charlie_group
        .ensure_persistence(charlie_provider.storage())
        .unwrap();

    // === Alice removes Bob & Charlie commits ===

    let (queued_messages, _) = alice_group
        .propose_remove_member(alice_provider, &alice_signer, LeafNodeIndex::new(1))
        .expect("Could not propose removal");

    // Test persistence after Alice proposes removal
    alice_group
        .ensure_persistence(alice_provider.storage())
        .unwrap();

    let charlie_processed_message = charlie_group
        .process_message(
            charlie_provider,
            queued_messages
                .into_protocol_message()
                .expect("Unexpected message type"),
        )
        .expect("Could not process messages.");

    // Check that we received the correct proposals
    if let ProcessedMessageContent::ProposalMessage(staged_proposal) =
        charlie_processed_message.into_content()
    {
        if let Proposal::Remove(ref remove_proposal) = staged_proposal.proposal() {
            // Check that Bob was removed
            assert_eq!(remove_proposal.removed(), LeafNodeIndex::new(1));
            // Store proposal
            charlie_group
                .store_pending_proposal(charlie_provider.storage(), *staged_proposal.clone())
                .unwrap();

            // Test persistence after Charlie stores pending proposal
            charlie_group
                .ensure_persistence(charlie_provider.storage())
                .unwrap();
        }

        // Check that Alice removed Bob
        assert!(matches!(
            staged_proposal.sender(),
            Sender::Member(member) if member.u32() == 0
        ));
    } else {
        unreachable!("Expected a QueuedProposal.");
    }

    // Charlie commits
    let (_queued_messages, _welcome, _group_info) = charlie_group
        .commit_to_pending_proposals(charlie_provider, &charlie_signer)
        .expect("Could not commit proposal");

    // Test persistence after Charlie commits pending proposals
    charlie_group
        .ensure_persistence(charlie_provider.storage())
        .unwrap();

    // Check that we receive the correct proposal
    if let Some(staged_commit) = charlie_group.pending_commit() {
        let remove = staged_commit
            .remove_proposals()
            .next()
            .expect("Expected a proposal.");
        // Check that Bob was removed
        assert_eq!(remove.remove_proposal().removed().u32(), 1);
        // Check that Alice removed Bob
        assert!(matches!(remove.sender(), Sender::Member(member) if member.u32() == 0));
    } else {
        unreachable!("Expected a StagedCommit.");
    };

    charlie_group
        .merge_pending_commit(charlie_provider)
        .expect("error merging pending commit");
}

#[openmls_test]
fn export_secret() {
    let alice_provider = &Provider::default();
    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::test_default(ciphersuite);

    // === Alice creates a group ===
    let alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    assert!(
        alice_group
            .export_secret(
                alice_provider.crypto(),
                "test1",
                &[],
                ciphersuite.hash_length()
            )
            .expect("An unexpected error occurred.")
            != alice_group
                .export_secret(
                    alice_provider.crypto(),
                    "test2",
                    &[],
                    ciphersuite.hash_length()
                )
                .expect("An unexpected error occurred.")
    );
    assert!(
        alice_group
            .export_secret(
                alice_provider.crypto(),
                "test",
                &[0u8],
                ciphersuite.hash_length()
            )
            .expect("An unexpected error occurred.")
            != alice_group
                .export_secret(
                    alice_provider.crypto(),
                    "test",
                    &[1u8],
                    ciphersuite.hash_length()
                )
                .expect("An unexpected error occurred.")
    )
}

#[cfg(feature = "extensions-draft")]
#[openmls_test]
fn safe_export_secret() {
    use crate::schedule::application_export_tree::ApplicationExportTreeError;

    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    // Create config
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();

    // Join config
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    // Initialize the group state
    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    let [alice_group_state, bob_group_state] = group_state.members_mut(&["alice", "bob"]);

    // Alice updates her leaf node
    let alice_commit = alice_group_state
        .group
        .self_update(
            &alice_group_state.party.core_state.provider,
            &alice_group_state.party.signer,
            LeafNodeParameters::default(),
        )
        .expect("Could not create self update");
    // Safely export from the pending commit
    let alice_application_secret = alice_group_state
        .group
        .safe_export_secret_from_pending(
            alice_group_state.party.core_state.provider.crypto(),
            alice_group_state.party.core_state.provider.storage(),
            0x8000,
        )
        .expect("Could not export secret");

    alice_group_state
        .group
        .merge_pending_commit(&alice_group_state.party.core_state.provider)
        .unwrap();
    let component_id = 0x8000;

    // Bob processes the update
    let processed_message = bob_group_state
        .group
        .process_message(
            &bob_group_state.party.core_state.provider,
            MlsMessageIn::from(alice_commit.into_commit())
                .into_protocol_message()
                .unwrap(),
        )
        .unwrap();

    let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    else {
        panic!("Expected a StagedCommitMessage");
    };

    bob_group_state
        .group
        .merge_staged_commit(&bob_group_state.party.core_state.provider, *staged_commit)
        .unwrap();

    let bob_application_secret = bob_group_state
        .group
        .safe_export_secret(
            bob_group_state.party.core_state.provider.crypto(),
            bob_group_state.party.core_state.provider.storage(),
            component_id,
        )
        .unwrap();

    assert_eq!(alice_application_secret, bob_application_secret);

    // Trying with a different component ID (should yield a different secret)
    let differing_component_id = 0x8001;
    let alice_differing_application_secret = alice_group_state
        .group
        .safe_export_secret(
            alice_group_state.party.core_state.provider.crypto(),
            alice_group_state.party.core_state.provider.storage(),
            differing_component_id,
        )
        .unwrap();
    assert_ne!(alice_application_secret, alice_differing_application_secret);

    // Trying with the same component ID for the second time (should fail)
    let error = alice_group_state
        .group
        .safe_export_secret(
            alice_group_state.party.core_state.provider.crypto(),
            alice_group_state.party.core_state.provider.storage(),
            component_id,
        )
        .expect_err("Expected an error when exporting the same component ID twice");
    assert!(matches!(
        error,
        SafeExportSecretError::ApplicationExportTree(ApplicationExportTreeError::PuncturedInput)
    ));
}

#[openmls_test]
fn staged_join() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential, bob_kpb, _bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::test_default(ciphersuite);

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    let (_queued_message, welcome, _group_info) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(bob_kpb.key_package()),
        )
        .expect("Could not add member to group.");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("couldn't merge commit that adds bob");

    let join_config = mls_group_create_config.join_config();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome.into_welcome().expect("expected a welcome");

    let staged_bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        join_config,
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("error creating staged mls group");

    let welcome_sender = staged_bob_group
        .welcome_sender()
        .expect("couldn't determine sender of welcome");

    assert_eq!(
        welcome_sender.credential(),
        alice_kpb.key_package().leaf_node().credential()
    );

    // retrieve the own leaf from the staged group for Bob
    let own_leaf = staged_bob_group
        .own_leaf_node()
        .expect("no own leaf index was found");

    // check that the own leaf node matches the leaf node in Bob's key package
    assert_eq!(own_leaf, bob_kpb.key_package.leaf_node());

    let bob_group = staged_bob_group
        .into_group(bob_provider)
        .expect("error turning StagedWelcome into MlsGroup");

    assert_eq!(
        alice_group
            .export_secret(
                alice_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .expect("An unexpected error occurred."),
        bob_group
            .export_secret(
                bob_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .expect("An unexpected error occurred.")
    );
}

#[openmls_test]
fn test_invalid_plaintext() {
    // Some basic setup functions for the MlsGroup.
    let mls_group_create_config = MlsGroupCreateConfig::test_default(ciphersuite);

    let number_of_clients = 20;
    let setup = MlsGroupTestSetup::<Provider>::new(
        mls_group_create_config,
        number_of_clients,
        CodecUse::StructMessages,
    );
    // Create a basic group with more than 4 members to create a tree with intermediate nodes.
    let group_id = setup
        .create_random_group(10, ciphersuite, noop_authentication_service)
        .expect("An unexpected error occurred.");
    let mut groups = setup.groups.write().expect("An unexpected error occurred.");
    let group = groups
        .get_mut(&group_id)
        .expect("An unexpected error occurred.");

    let (_, client_id) = &group
        .members()
        .find(|(index, _)| index == &0)
        .expect("An unexpected error occurred.");

    let clients = setup.clients.read().expect("An unexpected error occurred.");
    let client = clients
        .get(client_id)
        .expect("An unexpected error occurred.")
        .read()
        .expect("An unexpected error occurred.");

    let (mls_message, _welcome_option, _group_info) = client
        .self_update(Commit, &group_id, LeafNodeParameters::default())
        .expect("error creating self update");

    // Store the context and membership key so that we can re-compute the membership tag later.
    let client_groups = client.groups.read().unwrap();
    let client_group = client_groups.get(&group_id).unwrap();
    let membership_key = client_group.message_secrets().membership_key();

    // Tamper with the message such that signature verification fails
    // Once #574 is addressed the new function from there should be used to manipulate the signature.
    // Right now the membership tag is verified first, wihich yields `VerificationError::InvalidMembershipTag`
    // error instead of a `CredentialError:InvalidSignature`.
    let mut msg_invalid_signature = mls_message.clone();
    if let MlsMessageBodyOut::PublicMessage(ref mut pt) = msg_invalid_signature.body {
        pt.invalidate_signature()
    };

    // Tamper with the message such that sender lookup fails
    let mut msg_invalid_sender = mls_message;
    let random_sender = Sender::build_member(LeafNodeIndex::new(987543210));
    match &mut msg_invalid_sender.body {
        MlsMessageBodyOut::PublicMessage(pt) => {
            pt.set_sender(random_sender);
            pt.set_membership_tag(
                client.provider.crypto(),
                ciphersuite,
                membership_key,
                client_group.message_secrets().serialized_context(),
            )
            .unwrap()
        }
        _ => panic!("This should be a plaintext!"),
    };

    drop(client_groups);
    drop(client);
    drop(clients);

    let error = setup
        // We're the "no_client" id to prevent the original sender from treating
        // this message as his own and merging the pending commit.
        .distribute_to_members(
            "no_client".as_bytes(),
            group,
            &msg_invalid_signature.into(),
            &noop_authentication_service,
        )
        .expect_err("No error when distributing message with invalid signature.");

    assert_eq!(
        ClientError::ProcessMessageError(ProcessMessageError::ValidationError(
            ValidationError::InvalidMembershipTag
        )),
        error
    );

    let error = setup
        // We're the "no_client" id to prevent the original sender from treating
        // this message as his own and merging the pending commit.
        .distribute_to_members(
            "no_client".as_bytes(),
            group,
            &msg_invalid_sender.into(),
            &noop_authentication_service,
        )
        .expect_err("No error when distributing message with invalid signature.");

    assert_eq!(
        ClientError::ProcessMessageError(ProcessMessageError::ValidationError(
            ValidationError::UnknownMember
        )),
        error
    );
}

#[openmls_test]
fn test_verify_staged_commit_credentials() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential, bob_kpb, _bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    // Define the MlsGroup configuration
    let mls_group_config = MlsGroupCreateConfig::test_default(ciphersuite);

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_config,
        group_id,
        alice_credential_with_key.clone(),
    )
    .expect("An unexpected error occurred.");

    // There should be no pending commit after group creation.
    assert!(alice_group.pending_commit().is_none());

    let bob_key_package = bob_kpb.key_package();

    // === Alice adds Bob to the group ===
    let (proposal, _) = alice_group
        .propose_add_member(alice_provider, &alice_signer, bob_key_package)
        .expect("error creating self-update proposal");

    let alice_processed_message = alice_group
        .process_message(alice_provider, proposal.into_protocol_message().unwrap())
        .expect("Could not process messages.");
    assert!(alice_group.pending_commit().is_none());

    if let ProcessedMessageContent::ProposalMessage(staged_proposal) =
        alice_processed_message.into_content()
    {
        alice_group
            .store_pending_proposal(alice_provider.storage(), *staged_proposal)
            .unwrap();
    } else {
        unreachable!("Expected a StagedCommit.");
    }

    let (_msg, welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();

    // Merging the pending commit should clear the pending commit and we should
    // end up in the same state as bob.
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");
    assert!(alice_group.pending_commit().is_none());
    assert!(alice_group.pending_proposals().next().is_none());

    let welcome: MlsMessageIn = welcome_option.expect("expected a welcome").into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        mls_group_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("error creating group from welcome")
    .into_group(bob_provider)
    .expect("error creating group from welcome");

    assert_eq!(
        bob_group.export_ratchet_tree(),
        alice_group.export_ratchet_tree()
    );
    assert_eq!(
        bob_group
            .export_secret(
                alice_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .unwrap(),
        alice_group
            .export_secret(
                alice_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .unwrap()
    );
    // Bob is added and the state aligns.

    // === Make a new, empty commit and check that the leaf node credentials match ===
    let (commit_msg, _welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_contents();

    // empty commits should only produce a single message
    assert!(_welcome_option.is_none());
    assert!(_group_info.is_none());

    // There should be a pending commit after issuing a self-update commit.
    let alice_pending_commit = alice_group
        .pending_commit()
        .expect("alice should have the self-update as pending commit");

    // The commit contains only Alice's credentials, in the update path leaf node.
    for cred in alice_pending_commit.credentials_to_verify() {
        assert_eq!(cred, &alice_credential_with_key.credential);
    }

    // great, they match! now commit
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("alice failed to merge the pending empty commit");

    // === transfer message to bob and process it ===

    // this requires serializing and deserializing
    let mut wire_msg = Vec::<u8>::new();
    commit_msg
        .tls_serialize(&mut wire_msg)
        .expect("alice failed serializing her message");
    let msg_in = MlsMessageIn::tls_deserialize(&mut &wire_msg[..])
        .expect("bob failed deserializing alice's message");

    // neither party should have pending proposals
    assert!(alice_group.pending_proposals().next().is_none());
    assert!(bob_group.pending_proposals().next().is_none());

    // neither should have pending commits after merging and before processing
    assert!(bob_group.pending_commit().is_none());
    assert!(alice_group.pending_commit().is_none());

    // further process the deserialized message
    let processed_message = bob_group
        .process_message(bob_provider, msg_in.try_into_protocol_message().unwrap())
        .expect("bob failed processing alice's message");

    // the processed message must be a staged commit message
    assert!(matches!(
        processed_message.content(),
        ProcessedMessageContent::StagedCommitMessage(_)
    ));

    if let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    {
        // The commit contains only Alice's credentials, in the update path leaf node.
        for cred in staged_commit.credentials_to_verify() {
            assert_eq!(cred, &alice_credential_with_key.credential);
        }

        // bob merges alice's message
        bob_group
            .merge_staged_commit(bob_provider, *staged_commit)
            .expect("bob failed merging alice's empty commit (staged)");

        // finally, the state should match
        assert_eq!(
            bob_group.export_ratchet_tree(),
            alice_group.export_ratchet_tree()
        );
        assert_eq!(
            bob_group
                .export_secret(
                    bob_provider.crypto(),
                    "test",
                    &[],
                    ciphersuite.hash_length()
                )
                .unwrap(),
            alice_group
                .export_secret(
                    alice_provider.crypto(),
                    "test",
                    &[],
                    ciphersuite.hash_length()
                )
                .unwrap()
        );
    } else {
        unreachable!()
    }

    // neither should have pending commits after merging and processing
    assert!(bob_group.pending_commit().is_none());
    assert!(alice_group.pending_commit().is_none());
}

#[openmls_test]
fn test_commit_with_update_path_leaf_node() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential, bob_kpb, _bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::test_default(ciphersuite);

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key.clone(),
    )
    .expect("An unexpected error occurred.");

    // There should be no pending commit after group creation.
    assert!(alice_group.pending_commit().is_none());

    let bob_key_package = bob_kpb.key_package();

    // === Alice adds Bob to the group ===
    let (proposal, _) = alice_group
        .propose_add_member(alice_provider, &alice_signer, bob_key_package)
        .expect("error creating self-update proposal");

    let alice_processed_message = alice_group
        .process_message(alice_provider, proposal.into_protocol_message().unwrap())
        .expect("Could not process messages.");
    assert!(alice_group.pending_commit().is_none());

    if let ProcessedMessageContent::ProposalMessage(staged_proposal) =
        alice_processed_message.into_content()
    {
        alice_group
            .store_pending_proposal(alice_provider.storage(), *staged_proposal)
            .unwrap();
    } else {
        unreachable!("Expected a StagedCommit.");
    }

    println!("\nCreating commit with add proposal.");
    let (_msg, welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();
    println!("Done creating commit.");

    // Merging the pending commit should clear the pending commit and we should
    // end up in the same state as bob.
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");
    assert!(alice_group.pending_commit().is_none());
    assert!(alice_group.pending_proposals().next().is_none());

    let welcome: MlsMessageIn = welcome_option.expect("expected a welcome").into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("error creating group from welcome")
    .into_group(bob_provider)
    .expect("error creating group from welcome");

    assert_eq!(
        bob_group.export_ratchet_tree(),
        alice_group.export_ratchet_tree()
    );
    assert_eq!(
        bob_group
            .export_secret(
                bob_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .unwrap(),
        alice_group
            .export_secret(
                alice_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .unwrap()
    );
    // Bob is added and the state aligns.

    // === Make a new, empty commit and check that the leaf node credentials match ===

    println!("\nCreating self-update commit.");
    let (commit_msg, _welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();
    println!("Done creating commit.");

    // empty commits should only produce a single message
    assert!(_welcome_option.is_none());
    assert!(_group_info.is_none());

    // There should be a pending commit after issuing a self-update commit.
    let alice_pending_commit = alice_group
        .pending_commit()
        .expect("alice should have the self-update as pending commit");

    // The credential on the update_path leaf node should be set and be the same as alice's
    // credential
    let alice_update_path_leaf_node = alice_pending_commit
        .update_path_leaf_node()
        .expect("expected alice's staged commit to have an update path");
    assert_eq!(
        alice_update_path_leaf_node.credential(),
        &alice_credential_with_key.credential
    );

    // great, they match! now commit
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("alice failed to merge the pending empty commit");

    // === transfer message to bob and process it ===

    // this requires serializing and deserializing
    let mut wire_msg = Vec::<u8>::new();
    commit_msg
        .tls_serialize(&mut wire_msg)
        .expect("alice failed serializing her message");
    let msg_in = MlsMessageIn::tls_deserialize(&mut &wire_msg[..])
        .expect("bob failed deserializing alice's message");

    // neither party should have pending proposals
    assert!(alice_group.pending_proposals().next().is_none());
    assert!(bob_group.pending_proposals().next().is_none());

    // neither should have pending commits after merging and before processing
    assert!(bob_group.pending_commit().is_none());
    assert!(alice_group.pending_commit().is_none());

    // further process the deserialized message
    let processed_message = bob_group
        .process_message(bob_provider, msg_in.try_into_protocol_message().unwrap())
        .expect("bob failed processing alice's message");

    // the processed message must be a staged commit message
    assert!(matches!(
        processed_message.content(),
        ProcessedMessageContent::StagedCommitMessage(_)
    ));

    if let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    {
        // bob must check the credential in the leaf node of the update_path of alice's commit
        let bob_update_path_leaf_node = staged_commit
            .update_path_leaf_node()
            .expect("staged commit received by bob should carry an update path with a leaf node");
        assert_eq!(
            bob_update_path_leaf_node.credential(),
            &alice_credential_with_key.credential
        );

        // bob merges alice's message
        bob_group
            .merge_staged_commit(bob_provider, *staged_commit)
            .expect("bob failed merging alice's empty commit (staged)");

        // finally, the state should match
        assert_eq!(
            bob_group.export_ratchet_tree(),
            alice_group.export_ratchet_tree()
        );
        assert_eq!(
            bob_group
                .export_secret(
                    alice_provider.crypto(),
                    "test",
                    &[],
                    ciphersuite.hash_length()
                )
                .unwrap(),
            alice_group
                .export_secret(
                    alice_provider.crypto(),
                    "test",
                    &[],
                    ciphersuite.hash_length()
                )
                .unwrap()
        );
    } else {
        unreachable!()
    }

    // neither should have pending commits after merging and processing
    assert!(bob_group.pending_commit().is_none());
    assert!(alice_group.pending_commit().is_none());
}

#[openmls_test]
fn test_pending_commit_logic() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential, bob_kpb, bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::test_default(ciphersuite);

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    // There should be no pending commit after group creation.
    assert!(alice_group.pending_commit().is_none());

    let bob_key_package = bob_kpb.key_package();

    // Let's add bob
    let (proposal, _) = alice_group
        .propose_add_member(bob_provider, &alice_signer, bob_key_package)
        .expect("error creating add-bob proposal");

    let alice_processed_message = alice_group
        .process_message(bob_provider, proposal.into_protocol_message().unwrap())
        .expect("Could not process messages.");
    assert!(alice_group.pending_commit().is_none());

    if let ProcessedMessageContent::ProposalMessage(staged_proposal) =
        alice_processed_message.into_content()
    {
        alice_group
            .store_pending_proposal(alice_provider.storage(), *staged_proposal)
            .unwrap();
    } else {
        unreachable!("Expected a StagedCommit.");
    }

    // There should be no pending commit after issuing and processing a proposal.
    assert!(alice_group.pending_commit().is_none());

    println!("\nCreating commit with add proposal.");
    let (_msg, _welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();
    println!("Done creating commit.");

    // There should be a pending commit after issueing a proposal.
    assert!(alice_group.pending_commit().is_some());

    // If there is a pending commit, other commit- or proposal-creating actions
    // should fail.
    let error = alice_group
        .add_members(alice_provider, &alice_signer, from_ref(bob_key_package))
        .expect_err("no error committing while a commit is pending");
    assert!(matches!(
        error,
        AddMembersError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));
    let error = alice_group
        .propose_add_member(alice_provider, &alice_signer, bob_key_package)
        .expect_err("no error creating a proposal while a commit is pending");
    assert!(matches!(
        error,
        ProposeAddMemberError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));
    let error = alice_group
        .remove_members(alice_provider, &alice_signer, &[LeafNodeIndex::new(1)])
        .expect_err("no error committing while a commit is pending");
    assert!(matches!(
        error,
        RemoveMembersError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));
    let error = alice_group
        .propose_remove_member(alice_provider, &alice_signer, LeafNodeIndex::new(1))
        .expect_err("no error creating a proposal while a commit is pending");
    assert!(matches!(
        error,
        ProposeRemoveMemberError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));
    let error = alice_group
        .commit_to_pending_proposals(alice_provider, &alice_signer)
        .expect_err("no error committing while a commit is pending");
    assert!(matches!(
        error,
        CommitToPendingProposalsError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));
    let error = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect_err("no error committing while a commit is pending");
    assert!(matches!(
        error,
        SelfUpdateError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));
    let error = alice_group
        .propose_self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect_err("no error creating a proposal while a commit is pending");
    assert!(matches!(
        error,
        ProposeSelfUpdateError::GroupStateError(MlsGroupStateError::PendingCommit)
    ));

    // Clearing the pending commit should actually clear it.
    alice_group
        .clear_pending_commit(alice_provider.storage())
        .unwrap();
    assert!(alice_group.pending_commit().is_none());

    // Creating a new commit should commit the same proposals.
    let (_msg, welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();

    // Merging the pending commit should clear the pending commit and we should
    // end up in the same state as bob.
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");
    assert!(alice_group.pending_commit().is_none());

    let welcome: MlsMessageIn = welcome_option.expect("expected a welcome").into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("error creating group from welcome")
    .into_group(bob_provider)
    .expect("error creating group from welcome");

    assert_eq!(
        bob_group.export_ratchet_tree(),
        alice_group.export_ratchet_tree()
    );
    assert_eq!(
        bob_group
            .export_secret(
                bob_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .unwrap(),
        alice_group
            .export_secret(
                alice_provider.crypto(),
                "test",
                &[],
                ciphersuite.hash_length()
            )
            .unwrap()
    );

    // While a commit is pending, merging Bob's commit should clear the pending commit.
    let (_msg, _welcome_option, _group_info) = alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();

    let (msg, _welcome_option, _group_info) = bob_group
        .self_update(bob_provider, &bob_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit")
        .into_messages();

    let alice_processed_message = alice_group
        .process_message(alice_provider, msg.into_protocol_message().unwrap())
        .expect("Could not process messages.");
    assert!(alice_group.pending_commit().is_some());

    if let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        alice_processed_message.into_content()
    {
        alice_group
            .merge_staged_commit(alice_provider, *staged_commit)
            .expect("Error merging commit.");
    } else {
        unreachable!("Expected a StagedCommit.");
    }
    assert!(alice_group.pending_commit().is_none());
}

#[openmls_test]
fn commit_builder_fails_while_commit_is_pending() {
    let alice_provider = &Provider::default();

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    let mls_group_create_config = MlsGroupCreateConfig::test_default(ciphersuite);
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        GroupId::from_slice(b"Test Group"),
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit");
    assert!(alice_group.pending_commit().is_some());

    // Creating another commit through the builder must fail, just like the
    // high-level operations do, instead of replacing the pending commit.
    let built = alice_group
        .commit_builder()
        .load_psks(alice_provider.storage())
        .expect("error loading psks")
        .build(alice_provider.crypto(), &alice_signer, |_| true);
    assert_eq!(
        built.err(),
        Some(CreateCommitError::GroupStateError(
            MlsGroupStateError::PendingCommit
        ))
    );
    assert!(alice_group.pending_commit().is_some());
}

// Test that the key package and the corresponding private key are deleted when
// creating a new group for a welcome message.
#[openmls_test]
fn key_package_deletion() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential_with_key, bob_kpb, _bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);
    let bob_key_package = bob_kpb.key_package();

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    // === Alice adds Bob ===
    let (_queued_message, welcome, _group_info) = alice_group
        .add_members(alice_provider, &alice_signer, from_ref(bob_key_package))
        .unwrap();

    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    // === Bob joins the group ===
    let _bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from staged join");

    // TEST: The key package must be gone from the key store.
    let result: Option<KeyPackageBundle> = bob_provider
        .storage()
        .key_package(&bob_key_package.hash_ref(bob_provider.crypto()).unwrap())
        .unwrap();
    assert!(
        result.is_none(),
        "The key package is still in the key store after creating a new group from it."
    );
}

#[openmls_test]
fn remove_prosposal_by_ref() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let charlie_provider = &Provider::default();

    let group_id = GroupId::from_slice(b"Test Group");

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_bob_credential_with_key, bob_kpb, _bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);
    let bob_key_package = bob_kpb.key_package().clone();
    let (_charlie_credential_with_key, charlie_kpb, _charlie_signer, _charlie_pk) =
        setup_client("Charlie", ciphersuite, charlie_provider);
    let charlie_key_package = charlie_kpb.key_package();

    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new_with_group_id(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        group_id,
        alice_credential_with_key,
    )
    .expect("An unexpected error occurred.");

    // alice adds bob and bob processes the welcome
    let (_, welcome, _) = alice_group
        .add_members(alice_provider, &alice_signer, &[bob_key_package])
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .unwrap()
    .into_group(bob_provider)
    .unwrap();
    // alice proposes to add charlie
    let (_, reference) = alice_group
        .propose_add_member(alice_provider, &alice_signer, charlie_key_package)
        .unwrap();

    assert_eq!(alice_group.proposal_store().proposals().count(), 1);
    // clearing the proposal by reference
    alice_group
        .remove_pending_proposal(alice_provider.storage(), &reference)
        .unwrap();
    assert!(alice_group.proposal_store().is_empty());

    // the proposal should not be stored anymore
    let err = alice_group
        .remove_pending_proposal(alice_provider.storage(), &reference)
        .unwrap_err();
    assert!(matches!(err, RemoveProposalError::ProposalNotFound));

    // the commit should have no proposal
    let (commit, _, _) = alice_group
        .commit_to_pending_proposals(alice_provider, &alice_signer)
        .unwrap();
    let msg = bob_group
        .process_message(
            bob_provider,
            MlsMessageIn::from(commit)
                .try_into_protocol_message()
                .unwrap(),
        )
        .unwrap();
    match msg.into_content() {
        ProcessedMessageContent::StagedCommitMessage(commit) => {
            // assert that no proposal was commited
            assert!(commit.add_proposals().next().is_none());
            assert!(commit.update_proposals().next().is_none());
            assert!(commit.remove_proposals().next().is_none());
            assert!(commit.psk_proposals().next().is_none());
            assert_eq!(alice_group.members().count(), 2);
        }
        _ => unreachable!("Expected a StagedCommit."),
    }
}

#[openmls_test]
fn max_past_epochs_join_config() {
    let alice_provider = &Provider::default();
    let max_past_epochs = 10;

    let create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .max_past_epochs(max_past_epochs)
        .build();

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    let alice_group = MlsGroup::new(
        alice_provider,
        &alice_signer,
        &create_config,
        alice_credential_with_key,
    )
    .expect("failed to create group");

    assert_eq!(
        alice_group.message_secrets_store.max_epochs,
        max_past_epochs
    );
}

// Test that the builder pattern accurately configures the new group.
#[openmls_test]
fn builder_pattern() {
    let alice_provider = &Provider::default();

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    // Variables for the MlsGroup configuration
    let test_group_id = GroupId::from_slice(b"Test Group");
    let test_lifetime = Lifetime::new(3600);
    let test_wire_format_policy = PURE_CIPHERTEXT_WIRE_FORMAT_POLICY;
    let test_padding_size = 100;
    let test_external_senders = Extension::ExternalSenders(vec![ExternalSender::new(
        alice_credential_with_key.signature_key.clone(),
        alice_credential_with_key.credential.clone(),
    )]);
    let test_required_capabilities = Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(0xff00)], &[], &[]),
    );
    let test_gc_extensions = Extensions::from_vec(vec![
        test_external_senders.clone(),
        test_required_capabilities.clone(),
    ])
    .expect("error creating group context extensions");

    let test_ciphersuite = ciphersuite;
    let test_sender_ratchet_config = SenderRatchetConfiguration::new(10, 2000);
    let test_max_past_epochs = 10;
    let test_number_of_resumption_psks = 5;
    let test_capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(&[ExtensionType::Unknown(0xff00)]),
        None,
        Some(&[CredentialType::Basic]),
    );
    let test_leaf_extensions = Extensions::single(Extension::Unknown(
        0xff00,
        UnknownExtension(vec![0x00, 0x01, 0x02]),
    ))
    .expect("failed to create single-element extensions list");

    // === Alice creates a group ===
    let alice_group = MlsGroup::builder()
        .with_group_id(test_group_id.clone())
        .padding_size(test_padding_size)
        .sender_ratchet_configuration(test_sender_ratchet_config)
        .with_group_context_extensions(test_gc_extensions.clone())
        .ciphersuite(test_ciphersuite)
        .with_wire_format_policy(test_wire_format_policy)
        .lifetime(test_lifetime)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(test_max_past_epochs)
        .number_of_resumption_psks(test_number_of_resumption_psks)
        .with_capabilities(test_capabilities.clone())
        .with_leaf_node_extensions(test_leaf_extensions.clone())
        .expect("error adding leaf node extension to builder")
        .build(alice_provider, &alice_signer, alice_credential_with_key)
        .expect("error creating group using builder");

    // Check that the group was created with the correct configuration

    // first the config
    let group_config = alice_group.configuration();
    assert_eq!(group_config.padding_size(), test_padding_size);
    assert_eq!(
        group_config.sender_ratchet_configuration(),
        &test_sender_ratchet_config
    );
    assert_eq!(group_config.wire_format_policy(), test_wire_format_policy);
    assert!(group_config.use_ratchet_tree_extension);
    assert_eq!(group_config.max_past_epochs(), Some(test_max_past_epochs));
    assert_eq!(
        group_config.number_of_resumption_psks,
        test_number_of_resumption_psks
    );

    // and the rest of the parameters
    let group_context = alice_group.export_group_context();
    assert_eq!(alice_group.group_id(), &test_group_id);
    let external_senders = group_context
        .extensions()
        .external_senders()
        .expect("error getting external senders")
        .to_vec();
    assert_eq!(
        Extension::ExternalSenders(external_senders),
        test_external_senders
    );
    assert_eq!(ciphersuite, test_ciphersuite);
    assert_eq!(group_context.extensions(), &test_gc_extensions);
    let lifetime = alice_group
        .own_leaf()
        .expect("error getting own leaf")
        .life_time()
        .expect("leaf doesn't have a lifetime");
    assert_eq!(lifetime, &test_lifetime);
    let own_leaf = alice_group.own_leaf_node().expect("can't find own leaf");
    let capabilities = own_leaf.capabilities();
    // Check that all non-GREASE capabilities match
    // Filter out GREASE values for comparison since they're automatically injected
    let filtered_ciphersuites: Vec<_> = capabilities
        .ciphersuites()
        .iter()
        .filter(|cs| !cs.is_grease())
        .copied()
        .collect();
    let filtered_extensions: Vec<_> = capabilities
        .extensions()
        .iter()
        .filter(|ext| !ext.is_grease())
        .copied()
        .collect();
    let filtered_proposals: Vec<_> = capabilities
        .proposals()
        .iter()
        .filter(|prop| !prop.is_grease())
        .copied()
        .collect();
    let filtered_credentials: Vec<_> = capabilities
        .credentials()
        .iter()
        .filter(|cred| !cred.is_grease())
        .copied()
        .collect();
    // The creator's own leaf node always advertises the group's ciphersuite,
    // even if it wasn't included in the explicitly configured capabilities.
    let mut expected_ciphersuites = test_capabilities.ciphersuites().to_vec();
    if !expected_ciphersuites.contains(&test_ciphersuite.into()) {
        expected_ciphersuites.push(test_ciphersuite.into());
    }
    assert_eq!(filtered_ciphersuites, expected_ciphersuites);
    assert_eq!(filtered_extensions, test_capabilities.extensions());
    assert_eq!(filtered_proposals, test_capabilities.proposals());
    assert_eq!(filtered_credentials, test_capabilities.credentials());
    let leaf_extensions = own_leaf.extensions();
    assert_eq!(leaf_extensions, &test_leaf_extensions);

    // Make sure that building with an invalid leaf node extension fails
    let err = Extensions::<LeafNode>::single(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(&[], &[], &[]),
    ))
    .expect_err(
        "should not be able single-element leaf node extensions list with RequiredCapabilities",
    );

    assert_eq!(
        err,
        InvalidExtensionError::ExtensionTypeNotValidInLeafNode(
            ExtensionTypeNotValidInLeafNodeError(ExtensionType::RequiredCapabilities)
        )
    );
}

// Test the successful update of Group Context Extension with type Extension::Unknown(0xff11)
#[openmls_test]
fn update_group_context_with_unknown_extension<Provider: OpenMlsProvider + Default>() {
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    // === Define the unknown group context extension and initial data ===
    const UNKNOWN_EXTENSION_TYPE: u16 = 0xff11;
    let unknown_extension_data = vec![1, 2];
    let unknown_gc_extension = Extension::Unknown(
        UNKNOWN_EXTENSION_TYPE,
        UnknownExtension(unknown_extension_data),
    );
    let required_extension_types = &[ExtensionType::Unknown(UNKNOWN_EXTENSION_TYPE)];
    let required_capabilities = Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(required_extension_types, &[], &[]),
    );
    let capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(required_extension_types),
        None,
        Some(&[CredentialType::Basic]),
    );
    let test_gc_extensions = Extensions::from_vec(vec![
        unknown_gc_extension.clone(),
        required_capabilities.clone(),
    ])
    .expect("error creating test group context extensions");
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .with_group_context_extensions(test_gc_extensions.clone())
        .capabilities(capabilities.clone())
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        alice_credential_with_key,
    )
    .expect("error creating group");

    // === Verify the initial group context extension data is correct ===
    let group_context_extensions = alice_group.context().extensions();
    let mut extracted_data = None;
    for extension in group_context_extensions.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data.unwrap(),
        vec![1, 2],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );

    // === Alice adds Bob ===
    let bob_provider = &Provider::default();
    let (bob_credential_with_key, _bob_kpb, bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    let bob_key_package = KeyPackage::builder()
        .leaf_node_capabilities(capabilities)
        .build(
            ciphersuite,
            bob_provider,
            &bob_signer,
            bob_credential_with_key,
        )
        .expect("error building key package");

    let (_, welcome, _) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(bob_key_package.key_package()),
        )
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from staged join");

    // === Verify Bob's initial group context extension data is correct ===
    let group_context_extensions = bob_group.context().extensions();
    let mut extracted_data_2 = None;
    for extension in group_context_extensions.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data_2 = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data_2.unwrap(),
        vec![1, 2],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );

    // === Propose the new group context extension ===
    let updated_unknown_extension_data = vec![3, 4]; // Sample data for the extension
    let updated_unknown_gc_extension = Extension::Unknown(
        UNKNOWN_EXTENSION_TYPE,
        UnknownExtension(updated_unknown_extension_data.clone()),
    );

    let mut updated_extensions = test_gc_extensions.clone();
    updated_extensions
        .add_or_replace(updated_unknown_gc_extension)
        .expect("updated extension should be valid here");
    let (update_proposal, _) = alice_group
        .propose_group_context_extensions(alice_provider, updated_extensions, &alice_signer)
        .expect("failed to propose group context extensions with unknown extension");

    assert_eq!(
        alice_group.pending_proposals().count(),
        1,
        "Expected one pending proposal"
    );

    // === Commit to the proposed group context extension ===
    let (update_commit, _, _) = alice_group
        .commit_to_pending_proposals(alice_provider, &alice_signer)
        .expect("failed to commit to pending group context extensions");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");

    // === let bob process the updates  ===
    assert_eq!(
        bob_group.pending_proposals().count(),
        0,
        "Expected no pending proposals"
    );

    let processed_update_message = bob_group
        .process_message(
            bob_provider,
            update_proposal.into_protocol_message().unwrap(),
        )
        .expect("bob failed processing the update");

    match processed_update_message.into_content() {
        ProcessedMessageContent::ProposalMessage(msg) => {
            bob_group
                .store_pending_proposal(bob_provider.storage(), *msg)
                .unwrap();
        }
        other => panic!("expected proposal, got {other:?}"),
    }

    assert_eq!(
        bob_group.pending_proposals().count(),
        1,
        "Expected one pending proposal"
    );

    let processed_commit_message = bob_group
        .process_message(bob_provider, update_commit.into_protocol_message().unwrap())
        .expect("bob failed processing the update");

    match processed_commit_message.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged_commit) => bob_group
            .merge_staged_commit(bob_provider, *staged_commit)
            .expect("error merging group context update commit"),
        other => panic!("expected commit, got {other:?}"),
    };

    // === Verify the group context extension was updated ===
    let group_context_extensions = alice_group.context().extensions();
    let mut extracted_data_updated = None;
    for extension in group_context_extensions.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data_updated = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data_updated.unwrap(),
        vec![3, 4],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );

    // === Verify Bob sees the group context extension updated ===
    let bob_group_loaded = MlsGroup::load(bob_provider.storage(), bob_group.group_id())
        .expect("error loading group")
        .expect("no such group");
    let group_context_extensions_2 = bob_group_loaded.export_group_context().extensions();
    let mut extracted_data_2 = None;
    for extension in group_context_extensions_2.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data_2 = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data_2.unwrap(),
        vec![3, 4],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );
}

#[openmls_test]
fn update_proposal_bob() {
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        alice_credential_with_key,
    )
    .expect("error creating group");

    // === Alice adds Bob ===
    let bob_provider = &Provider::default();
    let (bob_credential_with_key, _bob_kpb, bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    let bob_key_package = KeyPackage::builder()
        .build(
            ciphersuite,
            bob_provider,
            &bob_signer,
            bob_credential_with_key,
        )
        .expect("error building key package");

    let (_, welcome, _) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(bob_key_package.key_package()),
        )
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from staged join");

    // === Bob proposes an update ===
    let (update_proposal, _proposal_reference) = bob_group
        .propose_self_update(
            bob_provider,
            &bob_signer,
            LeafNodeParameters::builder().build(),
        )
        .unwrap();

    // === Alice processes the update proposal from Bob ===
    let processed_message = alice_group
        .process_message(
            alice_provider,
            update_proposal.into_protocol_message().unwrap(),
        )
        .unwrap();

    let ProcessedMessageContent::ProposalMessage(proposal_msg) = processed_message.into_content()
    else {
        panic!("expected proposal");
    };
    bob_group
        .store_pending_proposal(bob_provider.storage(), *proposal_msg)
        .unwrap();

    // === Alice commits to the proposal ===
    let (commit, _, _) = alice_group
        .commit_to_pending_proposals(alice_provider, &alice_signer)
        .expect("failed to commit to pending group context extensions");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");

    // === Bob processes the commit  ===
    let processed_message = bob_group
        .process_message(bob_provider, commit.into_protocol_message().unwrap())
        .expect("bob failed processing the update");

    let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    else {
        panic!("Expected a commit");
    };
    bob_group
        .merge_staged_commit(bob_provider, *staged_commit)
        .expect("error merging commit to own update proposal");
}

#[openmls_test]
fn update_proposal_alice() {
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        alice_credential_with_key,
    )
    .expect("error creating group");

    // === Alice adds Bob ===
    let bob_provider = &Provider::default();
    let (bob_credential_with_key, _bob_kpb, bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    let bob_key_package = KeyPackage::builder()
        .build(
            ciphersuite,
            bob_provider,
            &bob_signer,
            bob_credential_with_key,
        )
        .expect("error building key package");

    let (_, welcome, _) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(bob_key_package.key_package()),
        )
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from staged join");

    // === Alice proposes an update ===
    let (update_proposal, _proposal_reference) = alice_group
        .propose_self_update(
            alice_provider,
            &alice_signer,
            LeafNodeParameters::builder().build(),
        )
        .unwrap();

    // === Bob processes the update proposal from Alice ===
    let processed_message = bob_group
        .process_message(
            bob_provider,
            update_proposal.into_protocol_message().unwrap(),
        )
        .unwrap();

    let ProcessedMessageContent::ProposalMessage(proposal_msg) = processed_message.into_content()
    else {
        panic!("expected proposal");
    };
    bob_group
        .store_pending_proposal(bob_provider.storage(), *proposal_msg)
        .unwrap();

    // === Bob commits to the proposal ===
    let (commit, _, _) = bob_group
        .commit_to_pending_proposals(bob_provider, &bob_signer)
        .expect("failed to commit to pending group context extensions");

    bob_group
        .merge_pending_commit(bob_provider)
        .expect("error merging pending commit");

    // === Alice processes the commit  ===
    let processed_message = alice_group
        .process_message(alice_provider, commit.into_protocol_message().unwrap())
        .expect("bob failed processing the update");

    let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    else {
        panic!("Expected a commit");
    };
    alice_group
        .merge_staged_commit(alice_provider, *staged_commit)
        .expect("error merging commit to own update proposal");

    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );
}

#[openmls_test]
fn test_update_group_context_with_unknown_extension_using_update_function<
    Provider: OpenMlsProvider + Default,
>() {
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    // === Define the unknown group context extension and initial data ===
    const UNKNOWN_EXTENSION_TYPE: u16 = 0xff11;
    let unknown_extension_data = vec![1, 2];
    let unknown_gc_extension = Extension::Unknown(
        UNKNOWN_EXTENSION_TYPE,
        UnknownExtension(unknown_extension_data),
    );
    let required_extension_types = &[ExtensionType::Unknown(UNKNOWN_EXTENSION_TYPE)];
    let required_capabilities = Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(required_extension_types, &[], &[]),
    );
    let capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(required_extension_types),
        None,
        Some(&[CredentialType::Basic]),
    );
    let test_gc_extensions = Extensions::from_vec(vec![
        unknown_gc_extension.clone(),
        required_capabilities.clone(),
    ])
    .expect("error creating test group context extensions");
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .with_group_context_extensions(test_gc_extensions.clone())
        .capabilities(capabilities.clone())
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::new(
        alice_provider,
        &alice_signer,
        &mls_group_create_config,
        alice_credential_with_key,
    )
    .expect("error creating group");

    // === Verify the initial group context extension data is correct ===
    let group_context_extensions = alice_group.context().extensions();
    let mut extracted_data = None;
    for extension in group_context_extensions.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data.unwrap(),
        vec![1, 2],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );

    // === Propose the new group context extension using update_group_context_extensions ===
    let updated_unknown_extension_data = vec![3, 4];
    let updated_unknown_gc_extension = Extension::Unknown(
        UNKNOWN_EXTENSION_TYPE,
        UnknownExtension(updated_unknown_extension_data.clone()),
    );

    let mut updated_extensions = test_gc_extensions.clone();
    updated_extensions
        .add_or_replace(updated_unknown_gc_extension)
        .expect("updated extension should be valid here");

    let update_result = alice_group.update_group_context_extensions(
        alice_provider,
        updated_extensions,
        &alice_signer,
    );
    assert!(
        update_result.is_ok(),
        "Failed to update group context extensions: {:?}",
        update_result.err()
    );

    // === Test clearing staged commit before merge, verify context shows expected data ===
    alice_group
        .clear_pending_commit(alice_provider.storage())
        .unwrap();
    let group_context_extensions = alice_group.context().extensions();
    let mut extracted_data = None;
    for extension in group_context_extensions.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data.unwrap(),
        vec![1, 2],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );

    // === Propose the new group context extension using update_group_context_extensions ===
    let updated_unknown_extension_data = vec![4, 5]; // Sample data for the extension
    let updated_unknown_gc_extension = Extension::Unknown(
        UNKNOWN_EXTENSION_TYPE,
        UnknownExtension(updated_unknown_extension_data.clone()),
    );

    let mut updated_extensions = test_gc_extensions.clone();
    updated_extensions
        .add_or_replace(updated_unknown_gc_extension)
        .expect("updated extension should be valid here");
    let update_result = alice_group.update_group_context_extensions(
        alice_provider,
        updated_extensions,
        &alice_signer,
    );
    assert!(
        update_result.is_ok(),
        "Failed to update group context extensions: {:?}",
        update_result.err()
    );

    // === Merge Pending Commit ===
    alice_group.merge_pending_commit(alice_provider).unwrap();

    // === Verify the group context extension was updated ===
    let group_context_extensions = alice_group.context().extensions();
    let mut extracted_data_updated = None;
    for extension in group_context_extensions.iter() {
        if let Extension::Unknown(UNKNOWN_EXTENSION_TYPE, UnknownExtension(data)) = extension {
            extracted_data_updated = Some(data.clone());
        }
    }
    assert_eq!(
        extracted_data_updated.unwrap(),
        vec![4, 5],
        "The data of Extension::Unknown(0xff11) does not match the expected data"
    );
}

// Test that unknown group context and leaf node extensions can be used in groups
#[openmls_test]
fn unknown_extensions() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("Alice", ciphersuite, alice_provider);

    let unknown_gc_extension = Extension::Unknown(0xff00, UnknownExtension(vec![0, 1, 2, 3]));
    let unknown_leaf_extension = Extension::Unknown(0xff01, UnknownExtension(vec![4, 5, 6, 7]));
    let unknown_kp_extension = Extension::Unknown(0xff02, UnknownExtension(vec![8, 9, 10, 11]));
    let required_extensions = &[
        ExtensionType::Unknown(0xff00),
        ExtensionType::Unknown(0xff01),
    ];
    let required_capabilities =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[], &[], &[]));
    let capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(required_extensions),
        None,
        Some(&[CredentialType::Basic]),
    );
    let test_gc_extensions = Extensions::from_vec(vec![
        unknown_gc_extension.clone(),
        required_capabilities.clone(),
    ])
    .expect("error creating group context extensions");
    let test_kp_extensions = Extensions::single(unknown_kp_extension.clone())
        .expect("failed to create single-element extensions list");

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_capabilities(capabilities.clone())
        .with_leaf_node_extensions(
            Extensions::single(unknown_leaf_extension.clone())
                .expect("failed to create single-element extensions list"),
        )
        .expect("error adding unknown leaf extension to builder")
        .with_group_context_extensions(test_gc_extensions.clone())
        .build(alice_provider, &alice_signer, alice_credential_with_key)
        .expect("error creating group using builder");

    // Check that everything was added successfully
    let group_context_extensions = alice_group.export_group_context().extensions();
    assert_eq!(group_context_extensions, &test_gc_extensions);
    let leaf_node = alice_group.own_leaf().expect("error getting own leaf");
    assert_eq!(
        leaf_node.extensions(),
        &Extensions::single(unknown_leaf_extension)
            .expect("failed to create single-element extensions list")
    );

    // Now let's add Bob to the group and make sure that he joins the group successfully

    // === Alice adds Bob ===
    let (bob_credential_with_key, _bob_kpb, bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    // Generate a KP that supports the unknown extensions
    let bob_key_package = KeyPackage::builder()
        .leaf_node_capabilities(capabilities)
        .key_package_extensions(test_kp_extensions.clone())
        .build(
            ciphersuite,
            bob_provider,
            &bob_signer,
            bob_credential_with_key,
        )
        .expect("error building key package");

    assert_eq!(
        bob_key_package.key_package().extensions(),
        &Extensions::single(unknown_kp_extension)
            .expect("failed to create single-element extensions list")
    );

    // alice adds bob and bob processes the welcome to ensure that the unknown
    // extensions are processed correctly
    let (_, welcome, _) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(bob_key_package.key_package()),
        )
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    let _bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating staged join from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from staged join");
}

#[openmls_test]
fn join_multiple_groups_last_resort_key_package() {
    // start with alice, bob, charlie, common config items
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let charlie_provider = &Provider::default();
    let (alice_credential_with_key, _alice_kpb, alice_signer, _alice_pk) =
        setup_client("alice", ciphersuite, alice_provider);
    let (bob_credential_with_key, _bob_kpb, bob_signer, _bob_pk) =
        setup_client("bob", ciphersuite, bob_provider);
    let (charlie_credential_with_key, _charlie_kpb, charlie_signer, _charlie_pk) =
        setup_client("charlie", ciphersuite, charlie_provider);
    #[cfg(feature = "extensions-draft")]
    let last_resort_extension_type = ExtensionType::AppDataDictionary;
    #[cfg(not(feature = "extensions-draft"))]
    let last_resort_extension_type = ExtensionType::LastResort;
    let leaf_capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(&[last_resort_extension_type]),
        None,
        Some(&[CredentialType::Basic]),
    );
    // alice creates MlsGroup
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build(alice_provider, &alice_signer, alice_credential_with_key)
        .expect("error creating group for alice using builder");
    // bob creates MlsGroup
    let mut bob_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build(bob_provider, &bob_signer, bob_credential_with_key)
        .expect("error creating group for bob using builder");
    // charlie creates KeyPackage
    let charlie_keypkg = KeyPackage::builder()
        .leaf_node_capabilities(leaf_capabilities)
        .mark_as_last_resort()
        .build(
            ciphersuite,
            charlie_provider,
            &charlie_signer,
            charlie_credential_with_key,
        )
        .expect("error building key package for charlie");
    // alice calls add_members(...) with charlie's KeyPackage; produces Commit and Welcome messages
    let (_, alice_welcome, _) = alice_group
        .add_members(
            alice_provider,
            &alice_signer,
            from_ref(charlie_keypkg.key_package()),
        )
        .expect("error adding charlie to alice's group");
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging commit for alice's group");

    // charlie calls new_from_welcome(...) with alice's Welcome message; SHOULD SUCCEED
    let alice_welcome: MlsMessageIn = alice_welcome.into();
    let alice_welcome = alice_welcome
        .into_welcome()
        .expect("expected message to be a welcome");

    StagedWelcome::new_from_welcome(
        charlie_provider,
        &MlsGroupJoinConfig::default(),
        alice_welcome,
        None,
    )
    .expect("error creating staged join from welcome")
    .into_group(charlie_provider)
    .expect("error creating group from staged join");

    // bob calls add_members(...) with charlie's KeyPackage; produces Commit and Welcome messages
    let (_, bob_welcome, _) = bob_group
        .add_members(
            bob_provider,
            &bob_signer,
            from_ref(charlie_keypkg.key_package()),
        )
        .expect("error adding charlie to bob's group");
    bob_group
        .merge_pending_commit(bob_provider)
        .expect("error merging commit for bob's group");

    // charlie calls new_from_welcome(...) with bob's Welcome message; SHOULD SUCCEED
    let bob_welcome: MlsMessageIn = bob_welcome.into();
    let bob_welcome = bob_welcome
        .into_welcome()
        .expect("expected message to be a welcome");
    StagedWelcome::new_from_welcome(
        charlie_provider,
        &MlsGroupJoinConfig::default(),
        bob_welcome,
        None,
    )
    .expect("error creating staged join from welcome")
    .into_group(charlie_provider)
    .expect("error creating group from staged join");
    // done :-)
}

#[openmls_test]
fn deletion() {
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, alice_kpb, alice_signer, alice_pk) =
        setup_client("alice", ciphersuite, alice_provider);

    // delete the kpb from the provider, as we don't need it

    <StorageProvider as openmls_traits::storage::StorageProvider<CURRENT_VERSION>>::delete_key_package
        (
            alice_provider.storage(),
            &alice_kpb.key_package().hash_ref(alice_provider.crypto()).unwrap(),
        ).unwrap();

    <StorageProvider as openmls_traits::storage::StorageProvider<CURRENT_VERSION>>::delete_encryption_key_pair
        (alice_provider
        .storage(),alice_kpb.key_package().leaf_node().encryption_key())
        .unwrap();

    // alice creates MlsGroup
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build(alice_provider, &alice_signer, alice_credential_with_key)
        .expect("error creating group for alice using builder");

    SignatureKeyPair::delete(
        alice_provider.storage(),
        alice_pk.as_slice(),
        ciphersuite.signature_algorithm(),
    )
    .unwrap();

    // alice deletes the group
    alice_group.delete(alice_provider.storage()).unwrap();

    let storage = alice_provider.storage();
    let group_id = alice_group.group_id();
    let current_epoch = alice_group.epoch();
    let own_leaf_index = alice_group.own_leaf_index();

    let all_gone = storage.tree::<_, TreeSync>(group_id).unwrap().is_none()
        && storage
            .confirmation_tag::<_, ConfirmationTag>(group_id)
            .unwrap()
            .is_none()
        && storage
            .group_context::<_, GroupContext>(group_id)
            .unwrap()
            .is_none()
        && storage
            .interim_transcript_hash::<_, InterimTranscriptHash>(group_id)
            .unwrap()
            .is_none()
        && storage
            .own_leaf_index::<_, LeafNodeIndex>(group_id)
            .unwrap()
            .is_none()
        && storage
            .group_epoch_secrets::<_, GroupEpochSecrets>(group_id)
            .unwrap()
            .is_none()
        && storage
            .message_secrets::<_, MessageSecretsStore>(group_id)
            .unwrap()
            .is_none()
        && storage
            .mls_group_join_config::<_, MlsGroupJoinConfig>(group_id)
            .unwrap()
            .is_none()
        && storage
            .own_leaf_nodes::<_, LeafNode>(group_id)
            .unwrap()
            .is_empty()
        && storage
            .group_state::<MlsGroupState, _>(group_id)
            .unwrap()
            .is_none()
        && storage
            .encryption_epoch_key_pairs::<_, _, EncryptionKeyPair>(
                group_id,
                &current_epoch,
                own_leaf_index.u32(),
            )
            .unwrap()
            .is_empty()
        && alice_group.proposal_store().is_empty();

    // The trait doesn't allow us to check whether the proposal queue is empty,
    // or whether all resumption PSKs have been deleted.

    assert!(all_gone);
}

#[openmls_test::openmls_test]
fn failed_groupinfo_decryption() {
    let provider = &Provider::default();
    let epoch = 123;
    let group_id = GroupId::random(provider.crypto());
    let tree_hash = vec![1, 2, 3, 4, 5, 6, 7, 8, 9];
    let confirmed_transcript_hash = vec![1, 1, 1];
    let extensions = Extensions::empty();
    let confirmation_tag = ConfirmationTag(Mac {
        mac_value: vec![1, 2, 3, 4, 5, 6, 7, 8, 9].into(),
    });

    // Create credentials and keys
    let (alice_credential_with_key, alice_signature_keys) =
        new_credential(provider, b"Alice", ciphersuite.signature_algorithm());

    let key_package_bundle = KeyPackageBundle::generate(
        provider,
        &alice_signature_keys,
        ciphersuite,
        alice_credential_with_key,
    );

    let group_info_tbs = {
        let group_context = GroupContext::new(
            ciphersuite,
            group_id,
            epoch,
            tree_hash,
            confirmed_transcript_hash,
            Extensions::empty(),
        );

        GroupInfoTBS::new(
            group_context,
            extensions,
            confirmation_tag,
            LeafNodeIndex::new(0),
        )
        .unwrap()
    };

    // Generate key and nonce for the symmetric cipher.
    let welcome_key = AeadKey::random(ciphersuite, provider.crypto());
    let welcome_nonce = AeadNonce::random(provider.crypto());

    // Generate receiver key pair.
    let receiver_key_pair = provider
        .crypto()
        .derive_hpke_keypair(
            ciphersuite.hpke_config(),
            Secret::random(ciphersuite, provider.crypto())
                .expect("Not enough randomness.")
                .as_slice(),
        )
        .expect("error deriving receiver hpke key pair");
    let hpke_context = b"group info welcome test info";
    let group_secrets = b"these should be the group secrets";
    let mut encrypted_group_secrets = hpke::encrypt_with_label(
        receiver_key_pair.public.as_slice(),
        "Welcome",
        hpke_context,
        group_secrets,
        ciphersuite,
        provider.crypto(),
    )
    .unwrap();

    let group_info = group_info_tbs
        .sign(&alice_signature_keys)
        .expect("Error signing group info");

    // Mess with the ciphertext by flipping the last byte.
    flip_last_byte(&mut encrypted_group_secrets);

    let broken_secrets = vec![EncryptedGroupSecrets::new(
        key_package_bundle
            .key_package
            .hash_ref(provider.crypto())
            .expect("Could not hash KeyPackage."),
        encrypted_group_secrets,
    )];

    // Encrypt the group info.
    let encrypted_group_info = welcome_key
        .aead_seal(
            provider.crypto(),
            &group_info
                .tls_serialize_detached()
                .expect("An unexpected error occurred."),
            &[],
            &welcome_nonce,
        )
        .expect("An unexpected error occurred.");

    // Now build the welcome message.
    let broken_welcome = Welcome::new(ciphersuite, broken_secrets, encrypted_group_info);

    let error = StagedWelcome::new_from_welcome(
        provider,
        &MlsGroupJoinConfig::default(),
        broken_welcome,
        None,
    )
    .and_then(|staged_join| staged_join.into_group(provider))
    .expect_err("Creation of mls group from a broken Welcome was successful.");

    assert!(matches!(
        error,
        WelcomeError::GroupSecrets(GroupSecretsError::DecryptionFailed)
    ))
}

/// Test what happens if the KEM ciphertext for the receiver in the UpdatePath
/// is broken.
#[openmls_test::openmls_test]
fn update_path() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    // === Alice creates a group with her and Bob ===
    // TODO: don't let alice and bob share the provider
    let (
        mut alice_group,
        _alice_signature_keys,
        mut bob_group,
        bob_signature_keys,
        _alice_credential_with_key,
        _bob_credential_with_key,
    ) = setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);

    // === Bob updates and commits ===
    let mut bob_new_leaf_node = bob_group.own_leaf_node().unwrap().clone();
    bob_new_leaf_node
        .update(
            ciphersuite,
            bob_provider,
            &bob_signature_keys,
            bob_group.group_id().clone(),
            bob_group.own_leaf_index(),
            LeafNodeParameters::default(),
            &bob_group.public_group().leaf_node_constraints(),
        )
        .unwrap();

    let (update_bob, _welcome_option, _group_info_option) = bob_group
        .self_update(
            bob_provider,
            &bob_signature_keys,
            LeafNodeParameters::default(),
        )
        .expect("Could not create proposal.")
        .into_contents();

    // Now we break Alice's HPKE ciphertext in Bob's commit by breaking
    // apart the commit, manipulating the ciphertexts and the piecing it
    // back together.
    let pm = match update_bob.body {
        mls_group::MlsMessageBodyOut::PublicMessage(pm) => pm,
        _ => panic!("Wrong message type"),
    };

    let franken_pm = FrankenPublicMessage::from(pm.clone());
    let mut content = franken_pm.content.clone();
    let FrankenFramedContentBody::Commit(ref mut commit) = content.body else {
        panic!("Unexpected content type");
    };
    let Some(ref mut path) = commit.path else {
        panic!("No path in commit.");
    };

    for node in &mut path.nodes {
        for eps in &mut node.encrypted_path_secrets {
            let mut eps_ctxt_vec = Vec::<u8>::from(eps.ciphertext.clone());
            eps_ctxt_vec[0] ^= 0xff;
            eps.ciphertext = eps_ctxt_vec.into();
        }
    }

    // Rebuild the PublicMessage with the new content
    let group_context = bob_group.export_group_context().clone();
    let membership_key = bob_group.message_secrets().membership_key().as_slice();

    let broken_message = FrankenPublicMessage::auth(
        bob_provider,
        ciphersuite,
        &bob_signature_keys,
        content,
        Some(&group_context.into()),
        Some(membership_key),
        Some(pm.confirmation_tag().unwrap().0.mac_value.clone()),
    );

    let protocol_message = ProtocolMessage::from(PublicMessage::from(broken_message));

    let result = alice_group.process_message(alice_provider, protocol_message);
    assert_eq!(
        result.expect_err("Successful processing of a broken commit."),
        ProcessMessageError::InvalidCommit(StageCommitError::UpdatePathError(
            ApplyUpdatePathError::UnableToDecrypt
        ))
    );
}

// Test several scenarios when PSKs are used in a group
#[openmls_test::openmls_test]
fn psks() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    // Basic group setup.
    let (
        alice_credential_with_key,
        alice_signature_keys,
        bob_key_package_bundle,
        bob_signature_keys,
    ) = setup_alice_bob(ciphersuite, alice_provider, bob_provider);

    // === Alice creates a group with a PSK ===
    let psk_id = vec![1u8, 2, 3];

    let secret =
        Secret::random(ciphersuite, alice_provider.crypto()).expect("Not enough randomness.");
    let external_psk = ExternalPsk::new(psk_id);
    let preshared_key_id = PreSharedKeyId::new(
        ciphersuite,
        alice_provider.crypto(),
        Psk::External(external_psk),
    )
    .expect("An unexpected error occured.");
    preshared_key_id
        .store(alice_provider, secret.as_slice())
        .unwrap();
    preshared_key_id
        .store(bob_provider, secret.as_slice())
        .unwrap();
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    // === Alice creates a PSK proposal ===
    log::info!(" >>> Creating psk proposal ...");
    let (_psk_proposal, _proposal_ref) = alice_group
        .propose_pre_shared_key(alice_provider, &alice_signature_keys, preshared_key_id)
        .expect("Could not create PSK proposal");

    // === Alice adds Bob (and commits to PSK proposal) ===
    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            alice_provider,
            &alice_signature_keys,
            from_ref(bob_key_package_bundle.key_package()),
        )
        .expect("Could not create commit");

    log::info!(" >>> Merging commit ...");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    let ratchet_tree = alice_group.export_ratchet_tree();

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome.into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Could not stage welcome")
    .into_group(bob_provider)
    .expect("Could not create group from welcome");

    // === Bob updates and commits ===
    let (_commit, _welcome_option, _group_info_option) = bob_group
        .self_update(
            bob_provider,
            &bob_signature_keys,
            LeafNodeParameters::default(),
        )
        .expect("An unexpected error occurred.")
        .into_contents();
}

// Test that application PSKs can be proposed (by reference and by value) and committed in a group
#[cfg(feature = "extensions-draft")]
#[openmls_test::openmls_test]
fn application_psks() {
    use crate::{group::mls_group::proposal::Propose, schedule::psk::ApplicationPsk};

    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    // Basic group setup.
    let (
        alice_credential_with_key,
        alice_signature_keys,
        bob_key_package_bundle,
        _bob_signature_keys,
    ) = setup_alice_bob(ciphersuite, alice_provider, bob_provider);

    let component_id = 0x8000;

    // === Alice creates a group with an application PSK ===
    let secret =
        Secret::random(ciphersuite, alice_provider.crypto()).expect("Not enough randomness.");
    let application_psk = ApplicationPsk::new(component_id, vec![1, 2, 3].into());
    let preshared_key_id = PreSharedKeyId::new(
        ciphersuite,
        alice_provider.crypto(),
        Psk::Application(application_psk),
    )
    .expect("An unexpected error occured.");
    preshared_key_id
        .store(alice_provider, secret.as_slice())
        .unwrap();
    preshared_key_id
        .store(bob_provider, secret.as_slice())
        .unwrap();
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    // === Alice proposes the application PSK by reference ===
    let (_psk_proposal, _proposal_ref) = alice_group
        .propose(
            alice_provider,
            &alice_signature_keys,
            Propose::PreSharedKey(preshared_key_id),
            ProposalOrRefType::Reference,
        )
        .expect("Could not create PSK proposal");

    // === Alice adds Bob (and commits to the PSK proposal) ===
    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            alice_provider,
            &alice_signature_keys,
            from_ref(bob_key_package_bundle.key_package()),
        )
        .expect("Could not create commit");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    let ratchet_tree = alice_group.export_ratchet_tree();

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build(),
        welcome.into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Could not stage welcome")
    .into_group(bob_provider)
    .expect("Could not create group from welcome");

    assert_eq!(
        alice_group.epoch_authenticator().as_slice(),
        bob_group.epoch_authenticator().as_slice()
    );

    // === Alice proposes a second application PSK by value and commits ===
    let second_secret =
        Secret::random(ciphersuite, alice_provider.crypto()).expect("Not enough randomness.");
    let second_psk_id = PreSharedKeyId::new(
        ciphersuite,
        alice_provider.crypto(),
        Psk::Application(ApplicationPsk::new(component_id, vec![4, 5, 6].into())),
    )
    .expect("An unexpected error occured.");
    second_psk_id
        .store(alice_provider, second_secret.as_slice())
        .unwrap();
    second_psk_id
        .store(bob_provider, second_secret.as_slice())
        .unwrap();

    let (_psk_proposal, _proposal_ref) = alice_group
        .propose(
            alice_provider,
            &alice_signature_keys,
            Propose::PreSharedKey(second_psk_id),
            ProposalOrRefType::Proposal,
        )
        .expect("Could not create PSK proposal");

    let (commit, _welcome_option, _group_info_option) = alice_group
        .commit_to_pending_proposals(alice_provider, &alice_signature_keys)
        .expect("Could not create commit");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    // === Bob processes the commit ===
    let processed_message = bob_group
        .process_message(bob_provider, commit.into_protocol_message().unwrap())
        .expect("Could not process commit");

    match processed_message.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
            bob_group
                .merge_staged_commit(bob_provider, *staged_commit)
                .expect("Could not merge staged commit");
        }
        _ => unreachable!(),
    }

    assert_eq!(
        alice_group.epoch_authenticator().as_slice(),
        bob_group.epoch_authenticator().as_slice()
    );
}

// Test several scenarios when PSKs are used in a group
#[openmls_test::openmls_test]
fn staged_commit_creation() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    // Basic group setup.
    let (alice_credential_with_key, alice_signature_keys, bob_key_package_bundle, _) =
        setup_alice_bob(ciphersuite, alice_provider, bob_provider);

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    // === Alice adds Bob ===
    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            alice_provider,
            &alice_signature_keys,
            from_ref(bob_key_package_bundle.key_package()),
        )
        .expect("Could not create commit");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    let ratchet_tree = alice_group.export_ratchet_tree();

    let bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome.into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Could not stage welcome")
    .into_group(bob_provider)
    .expect("Could not create group from welcome");

    // Let's make sure we end up in the same group state.
    assert_eq!(
        bob_group.epoch_authenticator(),
        alice_group.epoch_authenticator()
    );
    assert_eq!(
        bob_group.export_ratchet_tree(),
        alice_group.export_ratchet_tree()
    )
}

// Test processing of own commits
#[openmls_test::openmls_test]
fn own_commit_processing() {
    // Basic group setup.
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, alice_signature_keys) =
        new_credential(alice_provider, b"Alice", ciphersuite.signature_algorithm());

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    // Alice creates a commit
    let (commit_out, _welcome_option, _group_info_option) = alice_group
        .self_update(
            alice_provider,
            &alice_signature_keys,
            LeafNodeParameters::default(),
        )
        .expect("Could not create commit")
        .into_contents();

    let commit_in = MlsMessageIn::from(commit_out);

    // Alice processes her own commit: it matches the pending commit, so it is
    // surfaced as `OwnPendingCommit` rather than staged.
    let processed = alice_group
        .process_message(alice_provider, commit_in.into_protocol_message().unwrap())
        .expect("error while processing own commit");
    assert!(matches!(
        processed.into_content(),
        ProcessedMessageContent::OwnPendingCommit
    ));

    // The pending commit is untouched and can still be merged.
    assert!(alice_group.pending_commit().is_some());
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit after processing own commit");
}

// Test that an own commit which no longer matches a pending commit is rejected.
#[openmls_test::openmls_test]
fn own_commit_mismatch() {
    // Basic group setup.
    let alice_provider = &Provider::default();
    let (alice_credential_with_key, alice_signature_keys) =
        new_credential(alice_provider, b"Alice", ciphersuite.signature_algorithm());

    // === Alice creates a group ===
    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    // Alice creates a commit
    let (commit_out, _welcome_option, _group_info_option) = alice_group
        .self_update(
            alice_provider,
            &alice_signature_keys,
            LeafNodeParameters::default(),
        )
        .expect("Could not create commit")
        .into_contents();

    let first_commit = MlsMessageIn::from(commit_out)
        .into_protocol_message()
        .unwrap();

    // Happy path: the echoed commit matches the pending commit, so it is
    // surfaced as `OwnPendingCommit`.
    let processed = alice_group
        .process_message(alice_provider, first_commit.clone())
        .expect("error while processing own commit");
    assert!(matches!(
        processed.into_content(),
        ProcessedMessageContent::OwnPendingCommit
    ));

    // Alice discards the pending commit without advancing the epoch. The
    // echoed commit is still validly signed by her own leaf at the current
    // epoch, so it reaches the own-commit check, but there is no pending
    // commit to match against.
    alice_group
        .clear_pending_commit(alice_provider.storage())
        .expect("error clearing pending commit");
    assert!(alice_group.pending_commit().is_none());

    let error = alice_group
        .process_message(alice_provider, first_commit.clone())
        .expect_err("no error while processing own commit without pending commit");
    assert_eq!(
        error,
        ProcessMessageError::InvalidCommit(StageCommitError::OwnCommitMismatch)
    );

    // Alice creates a second commit at the same epoch. The first commit is now
    // stale: it is still validly signed by her own leaf, but its confirmation
    // tag no longer matches the new pending commit.
    let _ = alice_group
        .self_update(
            alice_provider,
            &alice_signature_keys,
            LeafNodeParameters::default(),
        )
        .expect("Could not create second commit");
    assert!(alice_group.pending_commit().is_some());

    let error = alice_group
        .process_message(alice_provider, first_commit)
        .expect_err("no error while processing stale own commit");
    assert_eq!(
        error,
        ProcessMessageError::InvalidCommit(StageCommitError::OwnCommitMismatch)
    );
}

// A Commit without an UpdatePath from our own leaf that no longer matches a
// pending commit is staged as a regular commit rather than rejected. Unlike a
// Commit with an UpdatePath, a Commit without an UpdatePath holds no
// author-private material, so it applies from the prior epoch and the public
// proposals alone.
#[openmls_test::openmls_test]
fn own_commit_without_update_path_without_pending_is_staged() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    let (alice_credential_with_key, alice_signature_keys) =
        new_credential(alice_provider, b"Alice", ciphersuite.signature_algorithm());
    let (_bob_credential, bob_kpb, _bob_signer, _bob_pk) =
        setup_client("Bob", ciphersuite, bob_provider);

    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    // Alice creates an add-only commit, which carries no path.
    let (commit_out, _welcome, _group_info) = alice_group
        .add_members_without_update(
            alice_provider,
            &alice_signature_keys,
            &[bob_kpb.key_package().clone()],
        )
        .expect("Could not create add-only commit");
    assert!(
        alice_group
            .pending_commit()
            .expect("pending commit")
            .update_path_leaf_node()
            .is_none(),
        "an add-only commit must not carry a path"
    );

    let commit = MlsMessageIn::from(commit_out)
        .into_protocol_message()
        .unwrap();

    // While the pending commit is held, the echo matches it and surfaces as
    // `OwnPendingCommit`.
    let processed = alice_group
        .process_message(alice_provider, commit.clone())
        .expect("error while processing own pending add-only commit");
    assert!(matches!(
        processed.into_content(),
        ProcessedMessageContent::OwnPendingCommit
    ));

    // Alice discards the pending commit without advancing the epoch. The echo
    // no longer matches a pending commit, but a Commit without an UpdatePath
    // can be staged from public information, so it is applied rather than
    // rejected.
    alice_group
        .clear_pending_commit(alice_provider.storage())
        .expect("error clearing pending commit");
    assert!(alice_group.pending_commit().is_none());

    let processed = alice_group
        .process_message(alice_provider, commit)
        .expect("own commit without an UpdatePath without pending must be staged");
    let staged = match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => *staged,
        other => panic!("expected staged commit, got {other:?}"),
    };
    alice_group
        .merge_staged_commit(alice_provider, staged)
        .expect("error merging staged commit without an UpdatePath");

    // The commit applied: Bob is now a member.
    assert_eq!(alice_group.members().count(), 2);
}

#[openmls_test::openmls_test]
fn proposal_application_after_self_was_removed() {
    // We're going to test if proposals are still applied, even after a client
    // notices that it was removed from a group.  We do so by having Alice
    // create a group, add Bob and then create a commit where Bob is removed and
    // Charlie is added in a single commit (by Alice). We then check if
    // everyone's membership list is as expected.

    // Basic group setup.
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let charlie_provider = &Provider::default();

    let (alice_credential_with_key, _, alice_signature_keys, _pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_, bob_kpb, _, _) = setup_client("Bob", ciphersuite, bob_provider);
    let (_, charlie_kpb, _, _) = setup_client("Charlie", ciphersuite, charlie_provider);

    let join_group_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();

    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            alice_provider,
            &alice_signature_keys,
            from_ref(bob_kpb.key_package()),
        )
        .expect("Could not create commit");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    let ratchet_tree = alice_group.export_ratchet_tree();

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &join_group_config,
        welcome.into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Could not stage welcome")
    .into_group(bob_provider)
    .expect("Could not create group from welcome");

    // Alice adds Charlie and removes Bob in the same commit.
    // She first creates a proposal to remove Bob
    let bob_index = alice_group
        .members()
        .find(
            |Member {
                 index: _,
                 credential,
                 ..
             }| { credential.serialized_content() == b"Bob" },
        )
        .expect("Couldn't find Bob in tree.")
        .index;

    assert_eq!(bob_index.u32(), 1);

    let (bob_remove_proposal, _bob_remove_proposal_ref) = alice_group
        .propose_remove_member(alice_provider, &alice_signature_keys, bob_index)
        .expect("Could not create proposal");

    // Bob processes the proposal
    let processed_message = bob_group
        .process_message(
            bob_provider,
            bob_remove_proposal.into_protocol_message().unwrap(),
        )
        .unwrap();

    let staged_proposal = match processed_message.into_content() {
        ProcessedMessageContent::ProposalMessage(proposal) => *proposal,
        _ => panic!("Wrong message type"),
    };

    bob_group
        .store_pending_proposal(bob_provider.storage(), staged_proposal)
        .expect("Error storing proposal");

    // Alice then commit to the proposal and at the same time adds Charlie
    let (commit, welcome, _group_info_option) = alice_group
        .add_members(
            alice_provider,
            &alice_signature_keys,
            from_ref(charlie_kpb.key_package()),
        )
        .expect("Could not create commit");

    // Alice merges her own commit
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    // Bob processes the commit
    println!("Bob processes the commit");
    let processed_message = bob_group
        .process_message(bob_provider, commit.into_protocol_message().unwrap())
        .unwrap();

    let staged_commit = match processed_message.into_content() {
        ProcessedMessageContent::StagedCommitMessage(commit) => *commit,
        _ => panic!("Wrong message type"),
    };

    bob_group
        .merge_staged_commit(bob_provider, staged_commit)
        .expect("Error merging commit.");

    // Charlie processes the welcome
    println!("Charlie processes the commit");
    let ratchet_tree = alice_group.export_ratchet_tree();

    let charlie_group = StagedWelcome::new_from_welcome(
        charlie_provider,
        &join_group_config,
        welcome.into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Error staging welcome.")
    .into_group(charlie_provider)
    .expect("Error creating group from welcome.");

    // We can now check that Bob correctly processed his commit and applied the changes
    // to his tree after he was removed by comparing membership lists. In
    // particular, Bob's list should show that he was removed and Charlie was
    // added.
    let alice_members = alice_group.members();

    let bob_members = bob_group.members();

    let charlie_members = charlie_group.members();

    for (alice_member, (bob_member, charlie_member)) in
        alice_members.zip(bob_members.zip(charlie_members))
    {
        // Note that we can't compare encryption keys for Bob because they
        // didn't get updated.
        assert_eq!(alice_member.index, bob_member.index);

        let alice_id = alice_member.credential.serialized_content();
        let bob_id = bob_member.credential.serialized_content();
        let charlie_id = charlie_member.credential.serialized_content();
        assert_eq!(alice_id, bob_id);
        assert_eq!(alice_member.signature_key, bob_member.signature_key);
        assert_eq!(charlie_member.index, bob_member.index);
        assert_eq!(charlie_id, bob_id);
        assert_eq!(charlie_member.signature_key, bob_member.signature_key);
        assert_eq!(charlie_member.encryption_key, alice_member.encryption_key);
    }

    let mut bob_members = bob_group.members();

    let member = bob_members.next().unwrap();
    let bob_next_id = member.credential.serialized_content();
    assert_eq!(bob_next_id, b"Alice");
    let member = bob_members.next().unwrap();
    let bob_next_id = member.credential.serialized_content();
    assert_eq!(bob_next_id, b"Charlie");
}

#[openmls_test::openmls_test]
fn proposal_application_after_self_was_removed_ref() {
    // We're going to test if proposals are still applied, even after a client
    // notices that it was removed from a group.  We do so by having Alice
    // create a group, add Bob and then create a commit where Bob is removed and
    // Charlie is added in a single commit (by Alice). We then check if
    // everyone's membership list is as expected.

    // Basic group setup.
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let charlie_provider = &Provider::default();

    let (alice_credential_with_key, _, alice_signature_keys, _pk) =
        setup_client("Alice", ciphersuite, alice_provider);
    let (_, bob_kpb, _, _) = setup_client("Bob", ciphersuite, bob_provider);
    let (_, charlie_kpb, _, _) = setup_client("Charlie", ciphersuite, charlie_provider);

    let join_group_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();

    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build(
            alice_provider,
            &alice_signature_keys,
            alice_credential_with_key,
        )
        .expect("Error creating group.");

    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            alice_provider,
            &alice_signature_keys,
            from_ref(bob_kpb.key_package()),
        )
        .expect("Could not create commit");

    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");

    let ratchet_tree = alice_group.export_ratchet_tree();

    let mut bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        &join_group_config,
        welcome.into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Could not stage welcome")
    .into_group(bob_provider)
    .expect("Could not create group from welcome");

    // Alice adds Charlie and removes Bob in the same commit.
    // She first creates a proposal to remove Bob
    let bob_index = alice_group
        .members()
        .find(
            |Member {
                 index: _,
                 credential,
                 ..
             }| { credential.serialized_content() == b"Bob" },
        )
        .expect("Couldn't find Bob in tree.")
        .index;

    assert_eq!(bob_index.u32(), 1);

    let (bob_remove_proposal, _bob_remove_proposal_ref) = alice_group
        .propose_remove_member(alice_provider, &alice_signature_keys, bob_index)
        .expect("Could not create proposal");

    let (charlie_add_proposal, _charlie_add_proposal_ref) = alice_group
        .propose_add_member(
            alice_provider,
            &alice_signature_keys,
            charlie_kpb.key_package(),
        )
        .expect("Could not create proposal");

    // Bob processes the proposals
    let processed_message = bob_group
        .process_message(
            bob_provider,
            bob_remove_proposal.into_protocol_message().unwrap(),
        )
        .unwrap();

    let staged_proposal = match processed_message.into_content() {
        ProcessedMessageContent::ProposalMessage(proposal) => *proposal,
        _ => panic!("Wrong message type"),
    };

    bob_group
        .store_pending_proposal(bob_provider.storage(), staged_proposal)
        .expect("Error storing proposal");

    let processed_message = bob_group
        .process_message(
            bob_provider,
            charlie_add_proposal.into_protocol_message().unwrap(),
        )
        .unwrap();

    let staged_proposal = match processed_message.into_content() {
        ProcessedMessageContent::ProposalMessage(proposal) => *proposal,
        _ => panic!("Wrong message type"),
    };

    bob_group
        .store_pending_proposal(bob_provider.storage(), staged_proposal)
        .expect("Error storing proposal");

    // Alice then commits to the proposal and at the same time adds Charlie
    alice_group.print_ratchet_tree("Alice's tree before commit\n");
    let alice_rt_before = alice_group.export_ratchet_tree();
    let (commit, welcome, _group_info_option) = alice_group
        .commit_to_pending_proposals(alice_provider, &alice_signature_keys)
        .expect("Could not create commit");

    // Alice merges her own commit
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("Could not merge commit");
    alice_group.print_ratchet_tree("Alice's tree after commit\n");

    // Bob processes the commit
    println!("Bob processes the commit");
    bob_group.print_ratchet_tree("Bob's tree before processing the commit\n");
    let bob_rt_before = bob_group.export_ratchet_tree();
    assert_eq!(alice_rt_before, bob_rt_before);
    let processed_message = bob_group
        .process_message(bob_provider, commit.into_protocol_message().unwrap())
        .unwrap();
    println!("Bob finished processesing the commit");

    let staged_commit = match processed_message.into_content() {
        ProcessedMessageContent::StagedCommitMessage(commit) => *commit,
        _ => panic!("Wrong message type"),
    };

    bob_group
        .merge_staged_commit(bob_provider, staged_commit)
        .expect("Error merging commit.");

    // Charlie processes the welcome
    println!("Charlie processes the commit");
    let ratchet_tree = alice_group.export_ratchet_tree();

    let charlie_group = StagedWelcome::new_from_welcome(
        charlie_provider,
        &join_group_config,
        welcome.unwrap().into_welcome().unwrap(),
        Some(ratchet_tree.into()),
    )
    .expect("Error staging welcome.")
    .into_group(charlie_provider)
    .expect("Error creating group from welcome.");

    // We can now check that Bob correctly processed his and applied the changes
    // to his tree after he was removed by comparing membership lists. In
    // particular, Bob's list should show that he was removed and Charlie was
    // added.
    let alice_members = alice_group.members();

    let bob_members = bob_group.members();

    let charlie_members = charlie_group.members();

    for (alice_member, (bob_member, charlie_member)) in
        alice_members.zip(bob_members.zip(charlie_members))
    {
        // Note that we can't compare encryption keys for Bob because they
        // didn't get updated.
        assert_eq!(alice_member.index, bob_member.index);

        let alice_id = alice_member.credential.serialized_content();
        let bob_id = bob_member.credential.serialized_content();
        let charlie_id = charlie_member.credential.serialized_content();
        assert_eq!(alice_id, bob_id);
        assert_eq!(alice_member.signature_key, bob_member.signature_key);
        assert_eq!(charlie_member.index, bob_member.index);
        assert_eq!(charlie_id, bob_id);
        assert_eq!(charlie_member.signature_key, bob_member.signature_key);
        assert_eq!(charlie_member.encryption_key, alice_member.encryption_key);
    }

    let mut bob_members = bob_group.members();

    let member = bob_members.next().unwrap();
    let bob_next_id = member.credential.serialized_content();
    assert_eq!(bob_next_id, b"Alice");
    let member = bob_members.next().unwrap();
    let bob_next_id = member.credential.serialized_content();
    assert_eq!(bob_next_id, b"Charlie");
}

// Test processing of own commits
#[openmls_test::openmls_test]
fn signature_key_rotation() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let old_credential_with_key = alice_pre_group.credential_with_key.clone();
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    // Create config
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();

    // Join config
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    // Initialize the group state
    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    // Generate a new signer for Alice
    let new_pre_group_state = alice_party.generate_pre_group(ciphersuite);

    // Create a commit that updates Alice's signer
    let [alice_group_state] = group_state.members_mut(&["alice"]);

    let old_signature_key = alice_group_state
        .party
        .credential_with_key
        .signature_key
        .clone();
    let new_signature_key = new_pre_group_state
        .credential_with_key
        .signature_key
        .clone();
    assert_ne!(old_signature_key, new_signature_key);

    // Pass leaf node parameters with old credential with key (to make it fail)
    let leaf_node_parameters = LeafNodeParameters::builder()
        .with_credential_with_key(old_credential_with_key)
        .build();

    let new_signer = NewSignerBundle {
        signer: &new_pre_group_state.signer,
        credential_with_key: new_pre_group_state.credential_with_key,
    };

    let err = alice_group_state
        .group
        .self_update_with_new_signer(
            &alice_group_state.party.core_state.provider,
            &alice_group_state.party.signer,
            new_signer.clone(),
            leaf_node_parameters,
        )
        .unwrap_err();

    assert_eq!(
        err,
        SelfUpdateError::CreateCommitError(CreateCommitError::InvalidLeafNodeParameters)
    );

    // Calling with default LeafNodeParameters should work
    let bundle = alice_group_state
        .group
        .self_update_with_new_signer(
            &alice_group_state.party.core_state.provider,
            &alice_group_state.party.signer,
            new_signer,
            LeafNodeParameters::default(),
        )
        .unwrap();

    alice_group_state
        .group
        .merge_pending_commit(&alice_group_state.party.core_state.provider)
        .unwrap();

    group_state
        .deliver_and_apply_if(bundle.into_commit().into(), |state| {
            state.party.core_state.name != "alice"
        })
        .unwrap();

    // Check that the signature key was rotated
    let [bob_group_state] = group_state.members_mut(&["bob"]);
    let alice_signature_key = bob_group_state
        .group
        .members()
        .find(|m| m.index == LeafNodeIndex::new(0))
        .unwrap()
        .signature_key;
    assert_eq!(alice_signature_key.as_slice(), new_signature_key.as_slice());

    // Check that we can send messages using the new signer.
    let [alice_group_state] = group_state.members_mut(&["alice"]);

    let bundle = alice_group_state
        .group
        .self_update(
            &alice_group_state.party.core_state.provider,
            &new_pre_group_state.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();

    group_state
        .deliver_and_apply_if(bundle.into_commit().into(), |state| {
            state.party.core_state.name != "alice"
        })
        .unwrap();
}

#[openmls_test::openmls_test]
fn group_replacement() {
    // Create a group with Alice and Bob
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);

    let alice_credential_with_key = alice_pre_group.credential_with_key.clone();
    let alice_signer = alice_pre_group.signer.clone();

    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    let bob_kpb = KeyPackageBundle::generate(
        &bob_party.provider,
        &bob_pre_group.signer,
        ciphersuite,
        bob_pre_group.credential_with_key.clone(),
    );

    let bob_kpb2 = KeyPackageBundle::generate(
        &bob_party.provider,
        &bob_pre_group.signer,
        ciphersuite,
        bob_pre_group.credential_with_key.clone(),
    );

    // Create config
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();

    // Join config
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    // Initialize the group state
    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id.clone(), alice_pre_group, mls_group_create_config)
            .unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    // Creating a new group with the same ID should fail
    let err = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_group_id(group_id.clone())
        .use_ratchet_tree_extension(true)
        .build(
            &alice_party.provider,
            &alice_signer,
            alice_credential_with_key.clone(),
        )
        .expect_err("Creating a group with an existing ID succeeded unexpectedly.");
    assert_eq!(err, NewGroupError::GroupAlreadyExists);

    let mut alice_group = MlsGroup::builder()
        .replace_old_group()
        .ciphersuite(ciphersuite)
        .with_group_id(group_id.clone())
        .use_ratchet_tree_extension(true)
        .build(
            &alice_party.provider,
            &alice_signer,
            alice_credential_with_key.clone(),
        )
        .expect("Group creation failed despite replace flag");

    // Alice invites Bob to the new group
    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            &alice_party.provider,
            &alice_signer,
            &[bob_kpb.key_package().clone()],
        )
        .unwrap();

    let welcome = welcome.into_welcome().unwrap();
    let processed_welcome = ProcessedWelcome::new_from_welcome(
        &bob_party.provider,
        &mls_group_join_config,
        welcome.clone(),
    )
    .unwrap();
    let err = JoinBuilder::new(&bob_party.provider, processed_welcome)
        .build()
        .expect_err("Bob joined the new group unexpectedly.");
    assert_eq!(err, WelcomeError::GroupAlreadyExists);

    let mut alice_group = MlsGroup::builder()
        .replace_old_group()
        .ciphersuite(ciphersuite)
        .with_group_id(group_id)
        .use_ratchet_tree_extension(true)
        .build(
            &alice_party.provider,
            &alice_signer,
            alice_credential_with_key,
        )
        .expect("Group creation failed despite replace flag");

    // Alice invites Bob to the new group
    let (_commit, welcome, _group_info_option) = alice_group
        .add_members(
            &alice_party.provider,
            &alice_signer,
            &[bob_kpb2.key_package().clone()],
        )
        .unwrap();

    let welcome = welcome.into_welcome().unwrap();

    let processed_welcome = ProcessedWelcome::new_from_welcome(
        &bob_party.provider,
        &mls_group_join_config,
        welcome.clone(),
    )
    .unwrap();

    let _ = JoinBuilder::new(&bob_party.provider, processed_welcome)
        .replace_old_group()
        .build()
        .expect("Bob failed to join the new group despite replace flag.");
}

// A mismatched `leaf_node_parameters.credential_with_key` vs
// `new_signer.credential_with_key` on the propose-side yields the new
// `InvalidLeafNodeParameters` variant.
#[openmls_test::openmls_test]
fn propose_self_update_with_new_signer_mismatched_credential() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let old_credential_with_key = alice_pre_group.credential_with_key.clone();
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    // Generate a new signer/credential for Alice.
    let new_pre_group_state = alice_party.generate_pre_group(ciphersuite);

    let [alice_group_state] = group_state.members_mut(&["alice"]);

    // Disagreeing credentials: leaf_node_parameters pins the OLD credential
    // while new_signer carries the NEW credential.
    let leaf_node_parameters = LeafNodeParameters::builder()
        .with_credential_with_key(old_credential_with_key)
        .build();

    let new_signer = NewSignerBundle {
        signer: &new_pre_group_state.signer,
        credential_with_key: new_pre_group_state.credential_with_key,
    };

    let err = alice_group_state
        .group
        .propose_self_update_with_new_signer(
            &alice_group_state.party.core_state.provider,
            &alice_group_state.party.signer,
            new_signer,
            leaf_node_parameters,
        )
        .unwrap_err();

    assert_eq!(err, ProposeSelfUpdateError::InvalidLeafNodeParameters);
}

// A `NewSignerBundle` whose `signer` uses a signature scheme that does not
// match the group's ciphersuite is rejected with `InvalidSignerCiphersuite`
// before any proposal is staged.
#[openmls_test::openmls_test]
fn propose_self_update_with_new_signer_mismatched_ciphersuite() {
    use crate::credentials::{BasicCredential, CredentialWithKey};
    use openmls_traits::types::SignatureScheme;

    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    // Pick a signature scheme that differs from the group's ciphersuite.
    // Ed25519 covers every non-Ed25519 ciphersuite; P-256 covers the Ed25519
    // ones. Both schemes are supported by the rust-crypto test provider.
    let group_scheme = ciphersuite.signature_algorithm();
    let mismatched_scheme = if group_scheme == SignatureScheme::ED25519 {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    } else {
        SignatureScheme::ED25519
    };

    let [alice_group_state] = group_state.members_mut(&["alice"]);
    let mismatched_signer = SignatureKeyPair::new(mismatched_scheme).unwrap();
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(b"alice".to_vec()).into(),
        signature_key: mismatched_signer.to_public_vec().into(),
    };

    let new_signer = NewSignerBundle {
        signer: &mismatched_signer,
        credential_with_key,
    };

    let err = alice_group_state
        .group
        .propose_self_update_with_new_signer(
            &alice_group_state.party.core_state.provider,
            &alice_group_state.party.signer,
            new_signer,
            LeafNodeParameters::default(),
        )
        .unwrap_err();

    assert_eq!(err, ProposeSelfUpdateError::InvalidSignerCiphersuite);
}

#[openmls_test::openmls_test]
fn commit_with_new_signer_mismatched_ciphersuite() {
    use crate::credentials::{BasicCredential, CredentialWithKey};
    use openmls_traits::types::SignatureScheme;

    let provider = &Provider::default();
    let (credential_with_key, _key_package, signer, _signature_key) =
        setup_client("Alice", ciphersuite, provider);
    let mut group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .build(provider, &signer, credential_with_key)
        .unwrap();

    let group_scheme = ciphersuite.signature_algorithm();
    let mismatched_scheme = if group_scheme == SignatureScheme::ED25519 {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    } else {
        SignatureScheme::ED25519
    };
    let mismatched_signer = SignatureKeyPair::new(mismatched_scheme).unwrap();
    let mismatched_credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(b"Alice".to_vec()).into(),
        signature_key: mismatched_signer.to_public_vec().into(),
    };
    let new_signer = NewSignerBundle {
        signer: &mismatched_signer,
        credential_with_key: mismatched_credential_with_key,
    };

    let err = group
        .commit_builder()
        .load_psks(provider.storage())
        .unwrap()
        .build_with_new_signer(provider.crypto(), &signer, new_signer, |_| true)
        .unwrap_err();

    assert_eq!(err, CreateCommitError::InvalidSignerCiphersuite);
}

// A member commit whose `leaf_node_parameters` pin a credential that differs
// from the new signer's credential is rejected with
// `InvalidLeafNodeParameters`.
#[openmls_test::openmls_test]
fn commit_with_new_signer_mismatched_credential() {
    use crate::credentials::{BasicCredential, CredentialWithKey};

    let provider = &Provider::default();
    let (credential_with_key, _key_package, signer, _signature_key) =
        setup_client("Alice", ciphersuite, provider);
    let mut group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .build(provider, &signer, credential_with_key.clone())
        .unwrap();

    let new_signer_keys = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let new_credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(b"Alice".to_vec()).into(),
        signature_key: new_signer_keys.to_public_vec().into(),
    };
    let new_signer = NewSignerBundle {
        signer: &new_signer_keys,
        credential_with_key: new_credential_with_key,
    };

    // Disagreeing credentials: leaf_node_parameters pins the OLD credential
    // while new_signer carries the NEW credential.
    let leaf_node_parameters = LeafNodeParameters::builder()
        .with_credential_with_key(credential_with_key)
        .build();

    let err = group
        .commit_builder()
        .leaf_node_parameters(leaf_node_parameters)
        .load_psks(provider.storage())
        .unwrap()
        .build_with_new_signer(provider.crypto(), &signer, new_signer, |_| true)
        .unwrap_err();

    assert_eq!(err, CreateCommitError::InvalidLeafNodeParameters);
}

// https://validation.openmls.tech/#valn0111
#[openmls_test::openmls_test]
fn commit_with_new_signer_duplicate_signature_key() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, _bob_group, bob_signer, _, bob_credential_with_key) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);

    let new_signer = NewSignerBundle {
        signer: &bob_signer,
        credential_with_key: bob_credential_with_key,
    };

    let err = alice_group
        .commit_builder()
        .load_psks(alice_provider.storage())
        .unwrap()
        .build_with_new_signer(alice_provider.crypto(), &alice_signer, new_signer, |_| true)
        .unwrap_err();

    assert_eq!(
        err,
        CreateCommitError::ProposalValidationError(ProposalValidationError::DuplicateSignatureKey)
    );
}

// Alice proposes a signer swap; Bob processes the proposal (envelope verifies
// against Alice's OLD leaf sig key, embedded leaf verifies against the NEW sig
// key), stores it, and commits it. After both merge, everyone's view of
// Alice's leaf carries the NEW credential + NEW sig key.
#[openmls_test::openmls_test]
fn propose_self_update_with_new_signer_roundtrip() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    // Alice generates a new signer + credential.
    let new_pre_group_state = alice_party.generate_pre_group(ciphersuite);
    let new_signature_key = new_pre_group_state
        .credential_with_key
        .signature_key
        .clone();

    let new_signer_bundle = NewSignerBundle {
        signer: &new_pre_group_state.signer,
        credential_with_key: new_pre_group_state.credential_with_key.clone(),
    };

    // Alice proposes the swap.
    let (proposal_msg, _proposal_ref) = {
        let [alice_group_state] = group_state.members_mut(&["alice"]);
        alice_group_state
            .group
            .propose_self_update_with_new_signer(
                &alice_group_state.party.core_state.provider,
                &alice_group_state.party.signer,
                new_signer_bundle,
                LeafNodeParameters::default(),
            )
            .expect("Alice failed to create proposal")
    };

    // Bob processes Alice's proposal and stores it.
    {
        let [bob_group_state] = group_state.members_mut(&["bob"]);
        let processed = bob_group_state
            .group
            .process_message(
                &bob_group_state.party.core_state.provider,
                proposal_msg
                    .clone()
                    .into_protocol_message()
                    .expect("proposal is a protocol message"),
            )
            .expect("Bob failed to process proposal (envelope/leaf signatures)");
        let ProcessedMessageContent::ProposalMessage(staged) = processed.into_content() else {
            panic!("expected a proposal");
        };
        bob_group_state
            .group
            .store_pending_proposal(bob_group_state.party.core_state.provider.storage(), *staged)
            .expect("Bob failed to store proposal");
    }

    // Bob commits to the pending proposal.
    let bob_commit = {
        let [bob_group_state] = group_state.members_mut(&["bob"]);
        let bundle = bob_group_state
            .group
            .commit_to_pending_proposals(
                &bob_group_state.party.core_state.provider,
                &bob_group_state.party.signer,
            )
            .expect("Bob failed to commit to pending proposals");
        bob_group_state
            .group
            .merge_pending_commit(&bob_group_state.party.core_state.provider)
            .expect("Bob failed to merge his own commit");
        let (commit, _welcome, _gi) = bundle;
        commit
    };

    // Alice applies Bob's commit.
    group_state
        .deliver_and_apply_if(bob_commit.into(), |state| {
            state.party.core_state.name != "bob"
        })
        .expect("Alice failed to apply Bob's commit");

    // Both parties see the NEW signature key on Alice's leaf.
    for name in ["alice", "bob"] {
        let [member] = group_state.members_mut(&[name]);
        let alice_sigkey = member
            .group
            .members()
            .find(|m| m.index == LeafNodeIndex::new(0))
            .unwrap()
            .signature_key;
        assert_eq!(
            alice_sigkey.as_slice(),
            new_signature_key.as_slice(),
            "{name} sees stale signature key for Alice",
        );
    }

    // Alice can now sign with her new signer.
    let [alice_group_state] = group_state.members_mut(&["alice"]);
    let bundle = alice_group_state
        .group
        .self_update(
            &alice_group_state.party.core_state.provider,
            &new_pre_group_state.signer,
            LeafNodeParameters::default(),
        )
        .expect("Alice failed to self_update with new signer");
    group_state
        .deliver_and_apply_if(bundle.into_commit().into(), |state| {
            state.party.core_state.name != "alice"
        })
        .expect("Bob failed to apply Alice's follow-up commit");
}

// Alice proposes a signer swap and then commits the proposal herself via
// `commit_builder().build_with_new_signer(...)`. The pending-proposal-queue +
// `own_leaf_nodes` path must route through the NEW signer on commit, because
// a single-signer `commit_to_pending_proposals(old_signer)` would ignore the
// queued Update's rotation.
#[openmls_test::openmls_test]
fn propose_self_update_with_new_signer_committed_by_proposer() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    let new_pre_group_state = alice_party.generate_pre_group(ciphersuite);
    let new_signature_key = new_pre_group_state
        .credential_with_key
        .signature_key
        .clone();

    // Alice proposes, then Alice commits via build_with_new_signer.
    let commit = {
        let [alice_group_state] = group_state.members_mut(&["alice"]);
        let new_signer_bundle = NewSignerBundle {
            signer: &new_pre_group_state.signer,
            credential_with_key: new_pre_group_state.credential_with_key.clone(),
        };
        alice_group_state
            .group
            .propose_self_update_with_new_signer(
                &alice_group_state.party.core_state.provider,
                &alice_group_state.party.signer,
                new_signer_bundle,
                LeafNodeParameters::default(),
            )
            .expect("Alice failed to create proposal");

        let new_signer_for_build = NewSignerBundle {
            signer: &new_pre_group_state.signer,
            credential_with_key: new_pre_group_state.credential_with_key.clone(),
        };

        let provider = &alice_group_state.party.core_state.provider;
        let bundle = alice_group_state
            .group
            .commit_builder()
            .consume_proposal_store(true)
            .load_psks(provider.storage())
            .expect("load_psks")
            .build_with_new_signer(
                provider.crypto(),
                &alice_group_state.party.signer,
                new_signer_for_build,
                |_| true,
            )
            .expect("build_with_new_signer")
            .stage_commit(provider)
            .expect("stage_commit");
        alice_group_state
            .group
            .merge_pending_commit(provider)
            .expect("Alice failed to merge her commit");
        bundle.into_commit()
    };

    group_state
        .deliver_and_apply_if(commit.into(), |state| {
            state.party.core_state.name != "alice"
        })
        .expect("Bob failed to apply Alice's self-committed rotation");

    for name in ["alice", "bob"] {
        let [member] = group_state.members_mut(&[name]);
        let alice_sigkey = member
            .group
            .members()
            .find(|m| m.index == LeafNodeIndex::new(0))
            .unwrap()
            .signature_key;
        assert_eq!(
            alice_sigkey.as_slice(),
            new_signature_key.as_slice(),
            "{name} sees stale signature key for Alice after self-committed rotation",
        );
    }
}

// Alice adds Charlie and rotates her own signature key in the same commit. Both
// GroupInfos that fall out of that commit are verified by their receivers
// against Alice's leaf in the post-commit ratchet tree, which already carries
// the new signature key, so both have to be signed with the new signer.
#[openmls_test::openmls_test]
fn commit_with_new_signer_signs_group_info_with_new_signer() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let charlie_party = CorePartyState::<Provider>::new("charlie");

    let alice_pre_group = alice_party.generate_pre_group(ciphersuite);
    let bob_pre_group = bob_party.generate_pre_group(ciphersuite);
    let charlie_pre_group = charlie_party.generate_pre_group(ciphersuite);

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();
    let mls_group_join_config = mls_group_create_config.join_config().clone();

    let group_id = GroupId::from_slice(b"test");
    let mut group_state =
        GroupState::new_from_party(group_id, alice_pre_group, mls_group_create_config).unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config: mls_group_join_config.clone(),
            tree: None,
        })
        .expect("Could not add member");

    let new_pre_group_state = alice_party.generate_pre_group(ciphersuite);
    let new_signature_key = new_pre_group_state
        .credential_with_key
        .signature_key
        .clone();
    let charlie_key_package = charlie_pre_group.key_package_bundle.key_package().clone();

    // An Add on its own does not require a path, but the new signer does: the
    // new signature key only reaches Alice's leaf through an UpdatePath.
    let (commit, welcome, group_info) = {
        let [alice_group_state] = group_state.members_mut(&["alice"]);
        let provider = &alice_group_state.party.core_state.provider;
        let new_signer = NewSignerBundle {
            signer: &new_pre_group_state.signer,
            credential_with_key: new_pre_group_state.credential_with_key.clone(),
        };

        let bundle = alice_group_state
            .group
            .commit_builder()
            .propose_adds(Some(charlie_key_package))
            .load_psks(provider.storage())
            .expect("load_psks")
            .build_with_new_signer(
                provider.crypto(),
                &alice_group_state.party.signer,
                new_signer,
                |_| true,
            )
            .expect("build_with_new_signer")
            .stage_commit(provider)
            .expect("stage_commit");

        // The new signer alone must have forced an UpdatePath that carries the
        // new signature key.
        let update_path_leaf_node = alice_group_state
            .group
            .pending_commit()
            .expect("expected a pending commit")
            .update_path_leaf_node()
            .expect("the new signer must force an UpdatePath");
        assert_eq!(
            update_path_leaf_node.signature_key().as_slice(),
            new_signature_key.as_slice()
        );

        alice_group_state
            .group
            .merge_pending_commit(provider)
            .expect("Alice failed to merge her commit");

        let (commit, welcome, group_info) = bundle.into_messages();
        (
            commit,
            welcome.expect("the Add should have produced a Welcome"),
            group_info.expect("the group uses the ratchet tree extension"),
        )
    };

    // Bob verifies the commit against Alice's old leaf, which is still the one
    // in his pre-commit tree.
    group_state
        .deliver_and_apply_if(commit.into(), |state| state.party.core_state.name == "bob")
        .expect("Bob failed to apply Alice's rotation commit");

    let ratchet_tree = {
        let [alice_group_state] = group_state.members_mut(&["alice"]);
        alice_group_state.group.export_ratchet_tree()
    };

    for name in ["alice", "bob"] {
        let [member] = group_state.members_mut(&[name]);
        let alice_sigkey = member
            .group
            .members()
            .find(|m| m.index == LeafNodeIndex::new(0))
            .unwrap()
            .signature_key;
        assert_eq!(
            alice_sigkey.as_slice(),
            new_signature_key.as_slice(),
            "{name} sees stale signature key for Alice after the rotation commit",
        );
    }

    // The Welcome's GroupInfo.
    let welcome = welcome.into_welcome().expect("expected a Welcome");
    StagedWelcome::new_from_welcome(
        &charlie_party.provider,
        &mls_group_join_config,
        welcome,
        Some(ratchet_tree.clone().into()),
    )
    .expect("Charlie failed to process the Welcome");

    // The exported GroupInfo.
    let verifiable_group_info = group_info
        .into_verifiable_group_info()
        .expect("expected a GroupInfo");
    PublicGroup::from_external(
        charlie_party.provider.crypto(),
        charlie_party.provider.storage(),
        ratchet_tree.into(),
        verifiable_group_info,
        ProposalStore::new(),
    )
    .expect("Charlie failed to track the group from the exported GroupInfo");
}

/// Returns the encryption key of the leaf node that the most recent
/// `propose_self_update` call queued in `group`.
fn last_proposed_update_key(group: &MlsGroup) -> EncryptionKey {
    group
        .own_leaf_nodes
        .last()
        .expect("no own update leaf node queued")
        .encryption_key()
        .clone()
}

/// When we merge our own commit, none of our pending update proposals are
/// applied (a committer can't apply an update proposal for its own leaf). The
/// encryption key pairs generated for those updates are dead and must be
/// deleted from storage.
#[openmls_test]
fn merging_own_commit_deletes_unapplied_update_key_pairs() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, _bob_group, _bob_signer, _, _) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);

    // === Alice proposes an update, then commits herself ===
    alice_group
        .propose_self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error proposing self update");
    let update_key = last_proposed_update_key(&alice_group);
    assert!(
        EncryptionKeyPair::read(alice_provider, &update_key).is_some(),
        "the update leaf's key pair should be stored after proposing"
    );

    alice_group
        .self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error creating self-update commit");
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging pending commit");

    // The update was not applied and its proposal is gone, so its key pair
    // is unreachable and must have been deleted.
    assert_ne!(
        alice_group.own_leaf_node().unwrap().encryption_key(),
        &update_key
    );
    assert!(
        EncryptionKeyPair::read(alice_provider, &update_key).is_none(),
        "the key pair of an unapplied update proposal leaked into storage"
    );
}

/// When we merge someone else's commit that applies one of our update
/// proposals, the key pairs of our other (unapplied) update proposals are dead
/// and must be deleted from storage.
#[openmls_test]
fn merging_foreign_commit_deletes_unapplied_update_key_pairs() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, alice_signer, mut bob_group, bob_signer, _, _) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);

    // === Alice proposes two updates ===
    let (_unapplied_proposal, _) = alice_group
        .propose_self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error proposing first self update");
    let unapplied_key = last_proposed_update_key(&alice_group);

    let (applied_proposal, _) = alice_group
        .propose_self_update(alice_provider, &alice_signer, LeafNodeParameters::default())
        .expect("error proposing second self update");
    let applied_key = last_proposed_update_key(&alice_group);

    assert!(EncryptionKeyPair::read(alice_provider, &unapplied_key).is_some());
    assert!(EncryptionKeyPair::read(alice_provider, &applied_key).is_some());

    // === Bob only receives the second update and commits it ===
    let processed_message = bob_group
        .process_message(
            bob_provider,
            applied_proposal.into_protocol_message().unwrap(),
        )
        .expect("bob failed processing the update proposal");
    let ProcessedMessageContent::ProposalMessage(proposal_msg) = processed_message.into_content()
    else {
        panic!("expected proposal");
    };
    bob_group
        .store_pending_proposal(bob_provider.storage(), *proposal_msg)
        .unwrap();

    let (commit, _, _) = bob_group
        .commit_to_pending_proposals(bob_provider, &bob_signer)
        .expect("error committing to pending proposals");
    bob_group
        .merge_pending_commit(bob_provider)
        .expect("error merging pending commit");

    // === Alice merges Bob's commit ===
    let processed_message = alice_group
        .process_message(alice_provider, commit.into_protocol_message().unwrap())
        .expect("alice failed processing the commit");
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) =
        processed_message.into_content()
    else {
        panic!("expected a commit");
    };
    alice_group
        .merge_staged_commit(alice_provider, *staged_commit)
        .expect("error merging commit");

    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );
    assert_eq!(
        alice_group.own_leaf_node().unwrap().encryption_key(),
        &applied_key
    );

    // The applied update's key pair has moved into the epoch key pairs, so
    // the standalone copy is deleted.
    assert!(EncryptionKeyPair::read(alice_provider, &applied_key).is_none());
    // The other update was not applied and its proposal is gone, so its key
    // pair is unreachable and must have been deleted.
    assert!(
        EncryptionKeyPair::read(alice_provider, &unapplied_key).is_none(),
        "the key pair of an unapplied update proposal leaked into storage"
    );
}

/// Number of epochs (out of the first few) for which `leaf_index` of
/// `group_id` still has epoch key pairs in storage.
fn epoch_key_pair_records(
    provider: &impl crate::storage::OpenMlsProvider,
    group_id: &GroupId,
    leaf_index: LeafNodeIndex,
) -> usize {
    use openmls_traits::storage::StorageProvider as _;
    (0..16u64)
        .filter(|&epoch| {
            let key_pairs: Vec<EncryptionKeyPair> = provider
                .storage()
                .encryption_epoch_key_pairs(group_id, &GroupEpoch::from(epoch), leaf_index.u32())
                .unwrap();
            !key_pairs.is_empty()
        })
        .count()
}

/// An evicted group may stay in storage, so merging our own removal must
/// already delete our epoch key pairs, not only `MlsGroup::delete`.
#[openmls_test]
fn epoch_keys_deleted_when_merging_self_removal() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, _alice_signer, mut bob_group, bob_signer, _, _) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);
    let alice_group_id = alice_group.group_id().clone();
    let alice_leaf = alice_group.own_leaf_index();

    assert!(epoch_key_pair_records(alice_provider, &alice_group_id, alice_leaf) > 0);

    let (commit, _welcome, _gi) = bob_group
        .remove_members(bob_provider, &bob_signer, &[alice_group.own_leaf_index()])
        .unwrap();
    bob_group.merge_pending_commit(bob_provider).unwrap();

    let commit: MlsMessageIn = commit.into();
    let processed = alice_group
        .process_message(alice_provider, commit.try_into_protocol_message().unwrap())
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected a staged commit");
    };
    assert!(staged.self_removed());
    alice_group
        .merge_staged_commit(alice_provider, *staged)
        .unwrap();

    assert_eq!(
        epoch_key_pair_records(alice_provider, &alice_group_id, alice_leaf),
        0,
        "epoch key pairs survive merging our own removal"
    );

    // The rest of the group's private state is deleted as well, so the group
    // can't be loaded anymore.
    let storage = alice_provider.storage();
    let group_epoch_secrets: Option<GroupEpochSecrets> =
        storage.group_epoch_secrets(&alice_group_id).unwrap();
    assert!(group_epoch_secrets.is_none());
    let message_secrets: Option<MessageSecretsStore> =
        storage.message_secrets(&alice_group_id).unwrap();
    assert!(message_secrets.is_none());
    let resumption_psk_store: Option<crate::schedule::psk::store::ResumptionPskStore> =
        storage.resumption_psk_store(&alice_group_id).unwrap();
    assert!(resumption_psk_store.is_none());
    assert!(MlsGroup::load(storage, &alice_group_id).unwrap().is_none());
}

/// Merging a reinit commit deletes the private state that the suspended group
/// doesn't need anymore, but the group can still be loaded to export the
/// reinit info.
#[openmls_test]
fn reinit_deletes_epoch_key_pairs() {
    let provider = &Provider::default();
    let (mut group, _credential, signer, _pk) = setup_alice_group(ciphersuite, provider);
    let group_id = group.group_id().clone();
    let own_leaf = group.own_leaf_index();
    assert!(epoch_key_pair_records(provider, &group_id, own_leaf) > 0);

    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        crate::versions::ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    group
        .commit_builder()
        .add_proposal(Proposal::re_init(reinit_proposal.clone()))
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(provider)
        .unwrap();
    group.merge_pending_commit(provider).unwrap();
    assert!(!group.is_active());

    assert_eq!(
        epoch_key_pair_records(provider, &group_id, own_leaf),
        0,
        "epoch key pairs survive merging a reinit commit"
    );
    #[cfg(feature = "extensions-draft")]
    {
        use openmls_traits::storage::StorageProvider as _;
        let application_export_tree: Option<
            crate::schedule::application_export_tree::ApplicationExportTree,
        > = provider
            .storage()
            .application_export_tree(&group_id)
            .unwrap();
        assert!(application_export_tree.is_none());
    }

    let loaded = MlsGroup::load(provider.storage(), &group_id)
        .unwrap()
        .expect("the suspended group can't be loaded");
    assert!(loaded.reinit_info(reinit_proposal).is_some());
}

/// If storing our own update leaf node fails, the update's encryption key
/// pair must not stay in storage.
#[test]
fn failed_self_update_proposal_leaves_no_key_pair() {
    use openmls_traits::{types::Ciphersuite, OpenMlsProvider as _};
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let provider = &openmls_rust_crypto::OpenMlsRustCrypto::default();
    let (mut group, _credential, signer, _pk) = setup_alice_group(ciphersuite, provider);
    let stored_before = provider.storage().values.read().unwrap().clone();

    let failing_storage = TestStorageProvider {
        delegate: provider.storage(),
        errors: RefCell::new(HashMap::from([(
            "append_own_leaf_node",
            vec![TestStorageError::Injected("append own leaf node")],
        )])),
    };
    let failing_provider = TestProvider {
        storage: &failing_storage,
        crypto: provider.crypto(),
    };
    group
        .propose_self_update(&failing_provider, &signer, LeafNodeParameters::default())
        .expect_err("injected storage error should surface");

    assert!(
        *provider.storage().values.read().unwrap() == stored_before,
        "a failed self-update proposal changed storage"
    );
}

/// Removing our own pending update proposal deletes its leaf node and
/// encryption key pair.
#[openmls_test]
fn remove_own_update_proposal_deletes_key_pair() {
    let provider = &Provider::default();
    let (mut group, _credential, signer, _pk) = setup_alice_group(ciphersuite, provider);

    let (_, removed_ref) = group
        .propose_self_update(provider, &signer, LeafNodeParameters::default())
        .unwrap();
    let removed_key = last_proposed_update_key(&group);
    let (_, _kept_ref) = group
        .propose_self_update(provider, &signer, LeafNodeParameters::default())
        .unwrap();
    let kept_key = last_proposed_update_key(&group);

    group
        .remove_pending_proposal(provider.storage(), &removed_ref)
        .unwrap();

    assert!(EncryptionKeyPair::read(provider, &removed_key).is_none());
    assert!(EncryptionKeyPair::read(provider, &kept_key).is_some());
    let stored_leaf_nodes: Vec<LeafNode> =
        provider.storage().own_leaf_nodes(group.group_id()).unwrap();
    assert_eq!(stored_leaf_nodes.len(), 1);
    assert_eq!(stored_leaf_nodes[0].encryption_key(), &kept_key);
}

/// If deleting the previous epoch's key pairs fails during a merge, a later
/// `MlsGroup::delete` must still remove them.
#[openmls_test]
fn epoch_keys_deleted_after_failed_previous_epoch_cleanup() {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();
    let (mut alice_group, _alice_signer, mut bob_group, bob_signer, _, _) =
        setup_alice_bob_group(ciphersuite, alice_provider, bob_provider);
    let alice_group_id = alice_group.group_id().clone();
    let alice_leaf = alice_group.own_leaf_index();

    let commit = bob_group
        .self_update(bob_provider, &bob_signer, LeafNodeParameters::default())
        .unwrap()
        .into_commit();
    bob_group.merge_pending_commit(bob_provider).unwrap();

    let commit: MlsMessageIn = commit.into();
    let processed = alice_group
        .process_message(alice_provider, commit.try_into_protocol_message().unwrap())
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected a staged commit");
    };

    let failing_storage = TestStorageProvider {
        delegate: alice_provider.storage(),
        errors: RefCell::new(HashMap::from([(
            "delete_encryption_epoch_key_pairs",
            vec![TestStorageError::Injected(
                "delete previous epoch key pairs",
            )],
        )])),
    };
    let failing_provider = TestProvider {
        storage: &failing_storage,
        crypto: alice_provider.crypto(),
    };
    alice_group
        .merge_staged_commit(&failing_provider, *staged)
        .expect_err("injected storage error should surface");
    // Both the previous and the new epoch's key pairs are now stored.
    assert_eq!(
        epoch_key_pair_records(alice_provider, &alice_group_id, alice_leaf),
        2
    );

    alice_group.delete(alice_provider.storage()).unwrap();
    assert_eq!(
        epoch_key_pair_records(alice_provider, &alice_group_id, alice_leaf),
        0,
        "previous epoch key pairs survive MlsGroup::delete after a failed merge cleanup"
    );
}
