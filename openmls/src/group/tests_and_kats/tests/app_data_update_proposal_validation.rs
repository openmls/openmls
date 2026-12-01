use crate::component::*;
use crate::extensions::*;
use crate::group::tests_and_kats::utils::{
    generate_credential_with_key, CredentialWithKeyAndSigner,
};
use crate::prelude::*;
use crate::test_utils::{frankenstein::*, single_group_test_framework::*};
use openmls_test::openmls_test;
use tls_codec::{Deserialize as _, Serialize as _};

fn setup<'a, Provider: OpenMlsProvider>(
    alice_party: &'a CorePartyState<Provider>,
    bob_party: &'a CorePartyState<Provider>,
    ciphersuite: Ciphersuite,
    include_required_capabilities: bool,
) -> GroupState<'a, Provider> {
    // Required capabilities for leaf node
    let capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(&[ExtensionType::AppDataDictionary]),
        Some(&[ProposalType::AppDataUpdate]),
        Some(&[CredentialType::Basic]),
    );

    let required_capabilities_extension =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
            &[],
        ));
    let group_context_extensions = if include_required_capabilities {
        Extensions::single(required_capabilities_extension).unwrap()
    } else {
        Extensions::default()
    };

    // Set up the PreGroups with the required Capabilities
    let alice_pre_group = alice_party.pre_group_builder(ciphersuite).build();
    let bob_pre_group = bob_party
        .pre_group_builder(ciphersuite)
        .with_leaf_node_capabilities(capabilities.clone())
        .build();

    // Define the MlsGroup configuration
    let create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .capabilities(capabilities.clone())
        .use_ratchet_tree_extension(true)
        // so that commit messages are PublicMessages, which can be deserialized
        // using the tools in test_utils::frankenstein
        .wire_format_policy(crate::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .with_group_context_extensions(group_context_extensions)
        .build();
    let join_config = create_config.join_config().clone();

    let mut group_state = GroupState::new_from_party(
        GroupId::from_slice(b"Test Group"),
        alice_pre_group,
        create_config,
    )
    .unwrap();

    group_state
        .add_member(AddMemberConfig {
            adder: "alice",
            addees: vec![bob_pre_group],
            join_config,
            tree: None,
        })
        .expect("Could not add member");

    group_state
}

/// Alice commits AppDataUpdate proposals that set data for `component_ids`, and both Alice and
/// Bob merge the commit.
fn seed_components<Provider: OpenMlsProvider>(
    alice: &mut MemberState<'_, Provider>,
    bob: &mut MemberState<'_, Provider>,
    component_ids: &[ComponentId],
) {
    let alice_provider = &alice.party.core_state.provider;
    let bob_provider = &bob.party.core_state.provider;

    let proposals: Vec<_> = component_ids
        .iter()
        .map(|id| Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(*id, b"seed"))))
        .collect();
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(proposals)
        .load_psks(alice_provider.storage())
        .unwrap();
    let mut updater = stage.app_data_dictionary_updater();
    for id in component_ids {
        updater.set(ComponentData::from_parts(*id, b"seed".to_vec().into()));
    }
    stage.with_app_data_dictionary_updates(updater.changes());
    let (commit, _, _) = stage
        .build(
            alice_provider.rand(),
            alice_provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(alice_provider)
        .unwrap()
        .into_contents();
    alice.group.merge_pending_commit(alice_provider).unwrap();

    let processed_message = bob
        .group
        .process_message(bob_provider, commit.into_protocol_message().unwrap())
        .unwrap();
    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) =
        processed_message.into_content()
    else {
        panic!("Expected an unresolved AppDataUpdate commit.");
    };
    let mut updater = bob.group.app_data_dictionary_updater();
    for id in component_ids {
        updater.set(ComponentData::from_parts(*id, b"seed".to_vec().into()));
    }
    let staged_commit = bob
        .group
        .stage_app_data_commit(bob_provider, *unresolved_commit, updater.changes())
        .unwrap();
    bob.group
        .merge_staged_commit(bob_provider, staged_commit)
        .unwrap();
}

/// A Commit may list a GroupContextExtensions proposal after AppDataUpdate
/// proposals. draft-ietf-mls-extensions §4.7 does not order them (mls-extensions
/// #108, #109); RFC 9420 §12.3 applies the GroupContextExtensions proposal
/// first wherever it appears.
#[openmls_test]
fn test_group_context_update_after_app_data_update() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    // setup() requires support for AppDataUpdate proposals. This
    // GroupContextExtensions proposal replaces RequiredCapabilities with one
    // that lists no proposal types, so the assertion at the end can tell that
    // it was applied.
    let required_capabilities_extension = Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(&[ExtensionType::AppDataDictionary], &[], &[]),
    );

    // Alice commits [AppDataUpdate, GroupContextExtensions], in that order.
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![
            Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                0xf042,
                b"test_value",
            ))),
            Proposal::GroupContextExtensions(Box::new(GroupContextExtensionProposal::new(
                Extensions::single(required_capabilities_extension).unwrap(),
            ))),
        ])
        .load_psks(alice_party.provider.storage())
        .unwrap();

    let mut alice_updater = stage.app_data_dictionary_updater();
    for proposal in stage.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            alice_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    stage.with_app_data_dictionary_updates(alice_updater.changes());

    let commit_bundle = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .expect("AppDataUpdate before GroupContextExtensions is a valid order")
        .stage_commit(&alice_party.provider)
        .unwrap();

    let (commit_message, _, _) = commit_bundle.into_contents();

    // Bob accepts the same order.
    let processed_message = bob
        .group
        .process_message(
            &bob_party.provider,
            commit_message
                .into_protocol_message()
                .expect("not a protocol message"),
        )
        .expect("failed to process commit");

    let unresolved_commit = match processed_message.into_content() {
        ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) => unresolved_commit,
        other => panic!(
            "Expected UnresolvedAppDataCommit, got: {:?}",
            std::mem::discriminant(&other)
        ),
    };

    let mut bob_updater = bob.group.app_data_dictionary_updater();
    for proposal in unresolved_commit.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            bob_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }

    let staged_commit = bob
        .group
        .stage_app_data_commit(
            &bob_party.provider,
            *unresolved_commit,
            bob_updater.changes(),
        )
        .expect("AppDataUpdate before GroupContextExtensions is a valid order");

    bob.group
        .merge_staged_commit(&bob_party.provider, staged_commit)
        .unwrap();
    alice
        .group
        .merge_pending_commit(&alice_party.provider)
        .unwrap();

    // Both proposals took effect.
    for group in [&alice.group, &bob.group] {
        let extensions = group.extensions();
        assert_eq!(
            extensions
                .app_data_dictionary()
                .expect("dictionary")
                .dictionary()
                .get(&0xf042),
            Some(b"test_value".as_slice())
        );
        assert!(extensions
            .required_capabilities()
            .expect("required capabilities")
            .proposal_types()
            .is_empty());
    }
}

/// Commit creation:
/// Test the invalid case where a GroupContextExtensionProposal updates the AppDataDictionary.
#[openmls_test]
fn test_group_context_update_dictionary() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice] = group_state.members_mut(&["alice"]);

    let required_capabilities_extension =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
            &[],
        ));

    let dictionary_extension = Extension::AppDataDictionary(AppDataDictionaryExtension::default());

    alice
        .group
        .propose_group_context_extensions(
            &alice_party.provider,
            Extensions::from_vec(vec![required_capabilities_extension, dictionary_extension])
                .unwrap(),
            &alice.party.signer,
        )
        .unwrap();

    // Alice sends a commit containing an AppDataUpdate proposal
    alice
        .group
        .propose_app_data_update(
            &alice_party.provider,
            &alice.party.signer,
            16,
            AppDataUpdateOperation::Update(b"ignored".into()),
        )
        .unwrap();

    let err = alice
        .group
        .commit_to_pending_proposals(&alice_party.provider, &alice.party.signer)
        .unwrap_err();

    assert_eq!(
        err,
        CommitToPendingProposalsError::CreateCommitError(
            CreateCommitError::AppDataUpdateValidationError(
                AppDataUpdateValidationError::CannotUpdateDictionaryDirectly
            )
        )
    );
}

/// Commit creation:
/// Regression: a GroupContextExtensions proposal that modifies the AppDataDictionary MUST be
/// rejected even when the commit carries NO AppDataUpdate proposals. Otherwise a bare
/// GroupContextExtensions proposal bypasses the AppDataUpdate machinery and rewrites the
/// dictionary directly, in violation of draft-ietf-mls-extensions §4.7-6.
#[openmls_test]
fn test_group_context_update_dictionary_without_app_data_update() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice] = group_state.members_mut(&["alice"]);

    let required_capabilities_extension =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
            &[],
        ));

    let dictionary_extension = Extension::AppDataDictionary(AppDataDictionaryExtension::default());

    // Bare GroupContextExtensions proposal that touches the dictionary, with NO accompanying
    // AppDataUpdate proposal.
    alice
        .group
        .propose_group_context_extensions(
            &alice_party.provider,
            Extensions::from_vec(vec![required_capabilities_extension, dictionary_extension])
                .unwrap(),
            &alice.party.signer,
        )
        .unwrap();

    let err = alice
        .group
        .commit_to_pending_proposals(&alice_party.provider, &alice.party.signer)
        .unwrap_err();

    assert_eq!(
        err,
        CommitToPendingProposalsError::CreateCommitError(
            CreateCommitError::AppDataUpdateValidationError(
                AppDataUpdateValidationError::CannotUpdateDictionaryDirectly
            )
        )
    );
}

/// Commit creation:
/// Test the case where a GroupContextExtensionProposal updates the AppDataDictionary after
/// removing AppDataUpdate from the required capabilities.
#[openmls_test]
fn test_group_context_update_dictionary_after_deactivating() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice] = group_state.members_mut(&["alice"]);

    let required_capabilities_extension =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[], &[], &[]));

    let dictionary_extension = Extension::AppDataDictionary(AppDataDictionaryExtension::default());

    alice
        .group
        .propose_group_context_extensions(
            &alice_party.provider,
            Extensions::from_vec(vec![required_capabilities_extension, dictionary_extension])
                .unwrap(),
            &alice.party.signer,
        )
        .unwrap();

    let err = alice
        .group
        .commit_to_pending_proposals(&alice_party.provider, &alice.party.signer)
        .unwrap_err();

    assert_eq!(
        err,
        CommitToPendingProposalsError::CreateCommitError(
            CreateCommitError::GroupContextExtensionsProposalValidationError(
                GroupContextExtensionsProposalValidationError::ExtensionNotInRequiredCapabilities
            )
        )
    );
}

/// Commit creation:
/// Test the invalid case where there are multiple Remove AppDataUpdate proposals
/// for a single ComponentId.
///
/// NOTE: A valid commit is produced by `MlsGroup::commit_to_pending_proposals()`,
/// since the duplicate Remove AppDataUpdate proposals are filtered out automatically.
#[openmls_test]
fn test_app_data_update_multi_remove_validate_outgoing() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    // A Remove is only valid for a component that has data.
    seed_components(alice, bob, &[16]);

    // Alice sends a commit containing an AppDataUpdate proposal
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![
            Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::remove(16))),
            Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::remove(16))),
        ])
        .load_psks(alice_party.provider.storage())
        .unwrap();

    let mut app_data_updater = stage.app_data_dictionary_updater();

    for proposal in stage.app_data_update_proposals() {
        let operation = proposal.operation();
        let component_id = proposal.component_id();

        if let AppDataUpdateOperation::Remove = operation {
            app_data_updater.remove(&component_id);
        }
    }

    let changes = app_data_updater.changes();
    assert_eq!(changes.as_ref().unwrap().len(), 1);

    stage.with_app_data_dictionary_updates(changes);

    let commit_bundle = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_party.provider)
        .unwrap();

    let (commit, _, _) = commit_bundle.into_contents();

    // check number of proposals in commit
    let franken_commit = FrankenMlsMessage::from(commit);

    let body = match franken_commit.body {
        FrankenMlsMessageBody::PublicMessage(ref message) => message,
        _ => unimplemented!(),
    };

    let commit = match body.content.body {
        FrankenFramedContentBody::Commit(ref commit) => commit,
        _ => unimplemented!(),
    };

    // check that duplicate proposals have been filtered out
    assert_eq!(commit.proposals.len(), 1);
}

/// Test that `process_message` returns a commit containing AppDataUpdate
/// proposals as `ProcessedMessageContent::UnresolvedAppDataCommit`, with the
/// covered proposals resolved and accessible, and that staging resumes via
/// `stage_app_data_commit`.
#[openmls_test]
fn test_process_message_returns_unresolved_app_data_commit() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice creates a commit with an AppDataUpdate proposal
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(0xf042, b"test_value"),
        ))])
        .load_psks(alice_party.provider.storage())
        .unwrap();

    // Alice computes the app data updates properly
    let mut alice_updater = stage.app_data_dictionary_updater();
    for proposal in stage.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            alice_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    stage.with_app_data_dictionary_updates(alice_updater.changes());

    let commit_bundle = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_party.provider)
        .unwrap();

    let (commit_message, _, _) = commit_bundle.into_contents();

    // Bob processes the commit with `process_message`. Since the commit
    // covers AppDataUpdate proposals, it must come back unresolved.
    let processed_message = bob
        .group
        .process_message(
            &bob_party.provider,
            commit_message
                .into_protocol_message()
                .expect("not a protocol message"),
        )
        .expect("failed to process commit");

    let unresolved_commit = match processed_message.into_content() {
        ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) => unresolved_commit,
        other => panic!(
            "Expected UnresolvedAppDataCommit, got: {:?}",
            std::mem::discriminant(&other)
        ),
    };

    // The covered proposals are accessible on the unresolved commit
    let proposals: Vec<_> = unresolved_commit.app_data_update_proposals().collect();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].component_id(), 0xf042);
    assert!(matches!(
        proposals[0].operation(),
        AppDataUpdateOperation::Update(data) if data.as_slice() == b"test_value"
    ));

    // Bob computes the updates and resumes staging
    let mut bob_updater = bob.group.app_data_dictionary_updater();
    for proposal in unresolved_commit.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            bob_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }

    let staged_commit = bob
        .group
        .stage_app_data_commit(
            &bob_party.provider,
            *unresolved_commit,
            bob_updater.changes(),
        )
        .expect("failed to stage commit");

    bob.group
        .merge_staged_commit(&bob_party.provider, staged_commit)
        .unwrap();
    alice
        .group
        .merge_pending_commit(&alice_party.provider)
        .unwrap();

    // Both parties agree on the dictionary
    assert_eq!(
        alice.group.extensions().app_data_dictionary(),
        bob.group.extensions().app_data_dictionary()
    );
}

/// Test that creating a commit with AppDataUpdate proposals but NOT providing
/// the updated AppDataDictionary fails with an appropriate error.
///
/// When building a commit that includes AppDataUpdate proposals, the caller MUST:
/// 1. Create an AppDataDictionaryUpdater
/// 2. Process all AppDataUpdate proposals to compute the new state
/// 3. Call `with_app_data_dictionary_updates` to provide the computed state
///
/// If step 3 is skipped, the commit creation should fail.
#[openmls_test]
fn test_commit_with_app_data_update_without_providing_updates_fails() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, _bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice tries to create a commit with an AppDataUpdate proposal
    // but does NOT call with_app_data_dictionary_updates
    let stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(0xf042, b"test_value"),
        ))])
        .load_psks(alice_party.provider.storage())
        .unwrap();

    // INTENTIONALLY skip processing app data updates and providing them to the builder
    // stage.with_app_data_dictionary_updates(None);  // This is implicitly None

    // The build should fail because we have AppDataUpdate proposals but didn't
    // provide the computed updates
    let err = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .expect_err(
            "Commit creation should have failed when AppDataUpdate proposals are \
                 present but no updates were provided. This is a bug - the commit \
                 would result in an inconsistent AppDataDictionary.",
        );

    if !matches!(
        err,
        CreateCommitError::ApplyAppDataUpdateError(ApplyAppDataUpdateError::MissingAppDataUpdates)
    ) {
        // Document the actual error for debugging
        panic!(
            "Expected CreateCommitError::ApplyAppDataUpdateError(MissingAppDataUpdates), \
                 but got: {err:?}\n\
                 The API should fail clearly when AppDataUpdate proposals are added \
                 but with_app_data_dictionary_updates is not called.",
        );
    }
}

/// Test that providing app data updates when there are no AppDataUpdate proposals
/// fails with an appropriate error.
///
/// This prevents accidental misuse where the caller provides updates that don't
/// correspond to any proposals.
#[openmls_test]
fn test_commit_with_superfluous_app_data_updates_fails() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, _bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice creates a commit WITHOUT any AppDataUpdate proposals
    let mut stage = alice
        .group
        .commit_builder()
        // No AppDataUpdate proposals added
        .load_psks(alice_party.provider.storage())
        .unwrap();

    // But she provides app data updates anyway (this is a bug in the caller's code)
    let mut updater = stage.app_data_dictionary_updater();
    updater.set(ComponentData::from_parts(
        0xf042,
        b"spurious_value".to_vec().into(),
    ));
    stage.with_app_data_dictionary_updates(updater.changes());

    // The build should fail because we provided updates without corresponding proposals
    let err = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .expect_err(
            "Commit creation should have failed when app data updates are provided \
                 without corresponding proposals. This would lead to confusion.",
        );

    if !matches!(
        err,
        CreateCommitError::ApplyAppDataUpdateError(
            crate::group::public_group::errors::ApplyAppDataUpdateError::SuperfluousAppDataUpdates,
        ),
    ) {
        panic!(
            "Expected CreateCommitError::ApplyAppDataUpdateError(SuperfluousAppDataUpdates), \
                 but got: {err:?}\n\
                 The API should fail when app data updates are provided but no \
                 AppDataUpdate proposals exist.",
        );
    }
}

/// Test that staging an unresolved app data commit without providing the
/// computed updates fails with a clear error.
#[openmls_test]
fn test_stage_app_data_commit_without_updates_returns_clear_error() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice creates a valid commit with AppDataUpdate proposals
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(0xf042, b"test_value"),
        ))])
        .load_psks(alice_party.provider.storage())
        .unwrap();

    let mut alice_updater = stage.app_data_dictionary_updater();
    for proposal in stage.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            alice_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    stage.with_app_data_dictionary_updates(alice_updater.changes());

    let commit_bundle = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_party.provider)
        .unwrap();

    let (commit_message, _, _) = commit_bundle.into_contents();

    // Bob processes the message and receives the unresolved commit
    let commit_in: MlsMessageIn = commit_message.into();
    let processed_message = bob
        .group
        .process_message(
            &bob_party.provider,
            commit_in.into_protocol_message().unwrap(),
        )
        .unwrap();

    let unresolved_commit = match processed_message.into_content() {
        ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) => unresolved_commit,
        _ => panic!("Expected UnresolvedAppDataCommit"),
    };

    // Bob tries to stage WITHOUT providing app data updates (using None)
    let err = bob
        .group
        .stage_app_data_commit(
            &bob_party.provider,
            *unresolved_commit,
            None, // Intentionally not providing the updates
        )
        .expect_err(
            "Staging should have failed when AppDataUpdate proposals are present \
                 but no updates were provided.",
        );

    if !matches!(
        err,
        StageCommitError::ApplyAppDataUpdateError(
            crate::group::public_group::errors::ApplyAppDataUpdateError::MissingAppDataUpdates,
        )
    ) {
        panic!(
            "Expected StageCommitError::ApplyAppDataUpdateError(MissingAppDataUpdates), \
                 but got: {:?}\n\
                 The error should clearly indicate that app data updates are required.",
            err
        );
    }
}

/// Test that mismatched app data updates (wrong component IDs) are handled correctly.
#[openmls_test]
fn test_process_with_wrong_app_data_updates() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice creates a valid commit with AppDataUpdate proposals for component 0xf042
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(0xf042, b"correct_value"),
        ))])
        .load_psks(alice_party.provider.storage())
        .unwrap();

    let mut alice_updater = stage.app_data_dictionary_updater();
    for proposal in stage.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            alice_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    stage.with_app_data_dictionary_updates(alice_updater.changes());

    let commit_bundle = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_party.provider)
        .unwrap();

    let (commit_message, _, _) = commit_bundle.into_contents();

    // Bob processes the message and receives the unresolved commit
    let commit_in: MlsMessageIn = commit_message.into();
    let processed_message = bob
        .group
        .process_message(
            &bob_party.provider,
            commit_in.into_protocol_message().unwrap(),
        )
        .unwrap();

    let unresolved_commit = match processed_message.into_content() {
        ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) => unresolved_commit,
        _ => panic!("Expected UnresolvedAppDataCommit"),
    };

    // Bob provides updates for the WRONG component ID
    let mut bob_updater = bob.group.app_data_dictionary_updater();
    // Intentionally using wrong component ID (0xf099 instead of 0xf042)
    bob_updater.set(ComponentData::from_parts(
        0xf099,
        b"wrong_component".to_vec().into(),
    ));

    // Stage with the wrong updates
    let result = bob.group.stage_app_data_commit(
        &bob_party.provider,
        *unresolved_commit,
        bob_updater.changes(),
    );

    // This should succeed (the API doesn't validate that updates match proposals),
    // but the resulting state will be different from Alice's.
    // This test documents the current behavior.
    match result {
        Ok(staged_commit) => {
            // The commit staged, but let's verify the state is inconsistent
            bob.group
                .merge_staged_commit(&bob_party.provider, staged_commit)
                .unwrap();

            // Merge Alice's commit too
            alice
                .group
                .merge_pending_commit(&alice_party.provider)
                .unwrap();

            // The dictionaries should NOT match because Bob provided wrong updates
            let alice_dict = alice.group.extensions().app_data_dictionary();
            let bob_dict = bob.group.extensions().app_data_dictionary();

            // Note: This documents that the API allows mismatched updates
            // A stricter API might want to validate this
            if alice_dict == bob_dict {
                panic!(
                    "Expected dictionaries to differ when Bob provides wrong updates, \
                     but they are the same. This suggests the API might be validating \
                     updates against proposals (which would be good!)."
                );
            }
        }
        Err(e) => {
            // If the API validates updates against proposals, this error is acceptable
            println!(
                "API validates updates against proposals (good!). Error: {:?}",
                e
            );
        }
    }
}

/// Test that an AppDataUpdate proposal is allowed as an inline proposal in an external commit.
#[openmls_test]
fn test_external_commit_with_app_data_update_proposal() {
    let alice_provider = &Provider::default();
    let charlie_provider = &Provider::default();

    let CredentialWithKeyAndSigner {
        credential_with_key: alice_credential_with_key,
        signer: alice_signer,
    } = generate_credential_with_key(
        b"alice".into(),
        ciphersuite.signature_algorithm(),
        alice_provider,
    );

    let CredentialWithKeyAndSigner {
        credential_with_key: charlie_credential_with_key,
        signer: charlie_signer,
    } = generate_credential_with_key(
        b"charlie".into(),
        ciphersuite.signature_algorithm(),
        charlie_provider,
    );

    // Members must support the AppDataDictionary extension and the AppDataUpdate proposal for the
    // group to allow committing AppDataUpdate proposals.
    let capabilities = Capabilities::new(
        None,
        Some(&[ciphersuite]),
        Some(&[ExtensionType::AppDataDictionary]),
        Some(&[ProposalType::AppDataUpdate]),
        Some(&[CredentialType::Basic]),
    );

    let required_capabilities_extension =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::AppDataDictionary],
            &[ProposalType::AppDataUpdate],
            &[],
        ));

    let mut alice_group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .with_wire_format_policy(crate::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .with_capabilities(capabilities.clone())
        .with_group_context_extensions(Extensions::single(required_capabilities_extension).unwrap())
        .build(alice_provider, &alice_signer, alice_credential_with_key)
        .unwrap();

    // Alice sets an initial entry in the group's AppDataDictionary, so that Charlie's external
    // commit joins a group with a non-empty dictionary.
    let mut stage = alice_group
        .commit_builder()
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(0xf042, b"alice"),
        ))])
        .load_psks(alice_provider.storage())
        .unwrap();

    let mut updater = stage.app_data_dictionary_updater();
    for proposal in stage.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    stage.with_app_data_dictionary_updates(updater.changes());

    stage
        .build(
            alice_provider.rand(),
            alice_provider.crypto(),
            &alice_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(alice_provider)
        .unwrap();

    alice_group.merge_pending_commit(alice_provider).unwrap();

    assert_eq!(
        alice_group
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .get(&0xf042),
        Some(b"alice".as_slice())
    );

    // Alice exports a group info for Charlie to join externally.
    let verifiable_group_info = alice_group
        .export_group_info(alice_provider.crypto(), &alice_signer, false)
        .unwrap()
        .into_verifiable_group_info()
        .unwrap();

    // Charlie can inspect the (unverified) AppDataDictionary via the group context before deciding
    // what to include in the AppDataUpdate proposal of the external commit.
    assert_eq!(
        verifiable_group_info
            .group_context()
            .app_data_dict()
            .unwrap()
            .get(&0xf042),
        Some(b"alice".as_slice())
    );

    let tree_option = alice_group.export_ratchet_tree();

    // Charlie joins externally and includes an AppDataUpdate proposal as an inline proposal of the
    // external commit. This must be allowed by `validate_external_commit`.
    let mut stage = MlsGroup::external_commit_builder()
        .with_ratchet_tree(tree_option.into())
        .build_group(
            charlie_provider,
            verifiable_group_info,
            charlie_credential_with_key.clone(),
        )
        .unwrap()
        .leaf_node_parameters(
            LeafNodeParameters::builder()
                .with_capabilities(capabilities)
                .build(),
        )
        .add_app_data_update_proposal(AppDataUpdateProposal::update(0xf043, b"charlie"))
        .load_psks(charlie_provider.storage())
        .unwrap();

    let mut charlie_updater = stage.app_data_dictionary_updater();
    for proposal in stage.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            charlie_updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    stage.with_app_data_dictionary_updates(charlie_updater.changes());

    let (charlie_group, commit_message_bundle) = stage
        .build(
            charlie_provider.rand(),
            charlie_provider.crypto(),
            &charlie_signer,
            |_| true,
        )
        .unwrap()
        .finalize(charlie_provider)
        .unwrap();

    // Charlie's view of the AppDataDictionary contains both Alice's and Charlie's entries.
    let charlie_dict = charlie_group
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert_eq!(charlie_dict.get(&0xf042), Some(b"alice".as_slice()));
    assert_eq!(charlie_dict.get(&0xf043), Some(b"charlie".as_slice()));

    // Alice processes Charlie's external commit, which carries the AppDataUpdate proposal inline.
    let plaintext = commit_message_bundle
        .into_commit()
        .into_protocol_message()
        .unwrap();

    let processed_message = alice_group
        .process_message(alice_provider, plaintext)
        .unwrap();

    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) =
        processed_message.into_content()
    else {
        panic!("Expected an unresolved AppDataUpdate commit.");
    };

    let mut alice_updater = alice_group.app_data_dictionary_updater();
    alice_updater.set(ComponentData::from_parts(
        0xf043,
        b"charlie".to_vec().into(),
    ));

    let staged_commit = alice_group
        .stage_app_data_commit(alice_provider, *unresolved_commit, alice_updater.changes())
        .unwrap();
    alice_group
        .merge_staged_commit(alice_provider, staged_commit)
        .unwrap();

    let alice_dict = alice_group
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert_eq!(alice_dict, charlie_dict);
}

/// Test that standalone AppDataUpdate proposals can be processed normally
/// with process_message (they don't require special handling until committed).
#[openmls_test]
fn test_standalone_app_data_update_proposal_processes_normally() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice sends a standalone AppDataUpdate proposal (not in a commit)
    let (proposal_message, _proposal_ref) = alice
        .group
        .propose_app_data_update(
            &alice_party.provider,
            &alice.party.signer,
            0xf042,
            AppDataUpdateOperation::Update(b"proposal_value".to_vec().into()),
        )
        .expect("failed to create proposal");

    // Bob processes the standalone proposal using the regular process_message
    // This should succeed because proposals don't apply updates yet
    let processed = bob
        .group
        .process_message(
            &bob_party.provider,
            proposal_message
                .into_protocol_message()
                .expect("not a protocol message"),
        )
        .expect(
            "Standalone AppDataUpdate proposals should be processable with regular process_message.",
        );

    // Verify it's a proposal message
    match processed.into_content() {
        ProcessedMessageContent::ProposalMessage(proposal) => {
            // Store it for later
            bob.group
                .store_pending_proposal(bob_party.provider.storage(), *proposal)
                .expect("failed to store proposal");
        }
        other => {
            panic!(
                "Expected ProposalMessage, got: {:?}",
                std::mem::discriminant(&other)
            );
        }
    }
}

/// Test that creating a commit by reference to a stored AppDataUpdate proposal
/// still requires providing app data updates.
#[openmls_test]
fn test_commit_by_reference_requires_app_data_updates() {
    // Set up parties
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");

    let mut group_state = setup(&alice_party, &bob_party, ciphersuite, true);

    let [alice, _bob] = group_state.members_mut(&["alice", "bob"]);

    // Alice first creates and stores a standalone proposal
    let (_proposal_message, _proposal_ref) = alice
        .group
        .propose_app_data_update(
            &alice_party.provider,
            &alice.party.signer,
            0xf042,
            AppDataUpdateOperation::Update(b"proposal_value".to_vec().into()),
        )
        .expect("failed to create proposal");

    // Now Alice tries to commit to pending proposals WITHOUT providing app data updates
    let err = alice
        .group
        .commit_to_pending_proposals(&alice_party.provider, &alice.party.signer)
        .expect_err(
            "commit_to_pending_proposals should fail when there are AppDataUpdate \
                 proposals in the queue, as it doesn't support app data update handling.",
        );

    // This should fail because there's an AppDataUpdate proposal in the queue
    if !matches!(
        err,
        CommitToPendingProposalsError::CreateCommitError(
            CreateCommitError::ApplyAppDataUpdateError(
                crate::group::public_group::errors::ApplyAppDataUpdateError::MissingAppDataUpdates,
            ),
        )
    ) {
        // Document the actual error
        panic!(
            "Expected CreateCommitError::ApplyAppDataUpdateError(MissingAppDataUpdates), \
                 but got: {err:?}",
        );
    }
}

/// Component with data in the group context of [`seeded_group`].
const SEEDED_X: ComponentId = 0xf042;
/// Component with data in the group context of [`seeded_group`].
const SEEDED_Y: ComponentId = 0xf043;
/// Component without data in the group context of [`seeded_group`].
const ABSENT_Z: ComponentId = 0xf044;

/// Sets up the group and seeds [`SEEDED_X`] and [`SEEDED_Y`] with data.
fn seeded_group<'a, Provider: OpenMlsProvider>(
    alice_party: &'a CorePartyState<Provider>,
    bob_party: &'a CorePartyState<Provider>,
    ciphersuite: Ciphersuite,
) -> GroupState<'a, Provider> {
    let mut group_state = setup(alice_party, bob_party, ciphersuite, true);
    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);
    seed_components(alice, bob, &[SEEDED_X, SEEDED_Y]);
    group_state
}

/// An inline AppDataUpdate proposal committed by `member`.
fn inline_app_data_update<Provider: OpenMlsProvider>(
    member: &MemberState<'_, Provider>,
    ciphersuite: Ciphersuite,
    proposal: AppDataUpdateProposal,
) -> QueuedProposal {
    QueuedProposal::from_proposal_and_sender(
        ciphersuite,
        member.party.core_state.provider.crypto(),
        Proposal::AppDataUpdate(Box::new(proposal)),
        &Sender::Member(member.group.own_leaf_index()),
    )
    .unwrap()
}

/// Runs the AppDataUpdate validation of `member`'s group on a proposal list without a
/// GroupContextExtensions proposal.
fn validate_app_data_updates<Provider: OpenMlsProvider>(
    member: &MemberState<'_, Provider>,
    proposals: Vec<QueuedProposal>,
) -> Result<(), AppDataUpdateValidationError> {
    let mut proposal_queue = ProposalQueue::default();
    for proposal in proposals {
        proposal_queue.add(proposal);
    }
    member
        .group
        .public_group()
        .validate_app_data_update_proposals_and_group_context(&proposal_queue)
}

/// Regression test for #2283: two Removes for the same component, one by reference and one
/// inline (so they have different proposal references and both stay in the queue), are invalid
/// without a GroupContextExtensions proposal in the commit.
#[openmls_test]
fn test_app_data_update_duplicate_remove_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    alice
        .group
        .propose_app_data_update(
            &alice_party.provider,
            &alice.party.signer,
            SEEDED_X,
            AppDataUpdateOperation::Remove,
        )
        .unwrap();
    let by_reference = alice.group.pending_proposals().next().unwrap().clone();
    let inline =
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_X));

    assert_eq!(
        validate_app_data_updates(alice, vec![by_reference, inline]),
        Err(AppDataUpdateValidationError::MoreThanOneRemovePerComponentId)
    );
}

/// Regression test for #2283: a Remove and an Update for the same component are invalid without
/// a GroupContextExtensions proposal in the commit.
#[openmls_test]
fn test_app_data_update_remove_and_update_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    let proposals = vec![
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_X)),
        inline_app_data_update(
            alice,
            ciphersuite,
            AppDataUpdateProposal::update(SEEDED_X, b"new"),
        ),
    ];

    assert_eq!(
        validate_app_data_updates(alice, proposals),
        Err(AppDataUpdateValidationError::CombinedRemoveAndUpdateOperations)
    );
}

/// Regression test for #2283: a Remove for a component that has no data in the group context is
/// invalid without a GroupContextExtensions proposal in the commit.
#[openmls_test]
fn test_app_data_update_remove_absent_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    let proposals = vec![inline_app_data_update(
        alice,
        ciphersuite,
        AppDataUpdateProposal::remove(ABSENT_Z),
    )];

    assert_eq!(
        validate_app_data_updates(alice, proposals),
        Err(AppDataUpdateValidationError::CannotRemoveNonexistentComponent)
    );
}

/// Regression test for #2283: a valid Remove for one component does not end validation, so a
/// Remove and an Update for a later component are still rejected.
#[openmls_test]
fn test_app_data_update_valid_remove_then_remove_and_update_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    let proposals = vec![
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_X)),
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_Y)),
        inline_app_data_update(
            alice,
            ciphersuite,
            AppDataUpdateProposal::update(SEEDED_Y, b"new"),
        ),
    ];

    assert_eq!(
        validate_app_data_updates(alice, proposals),
        Err(AppDataUpdateValidationError::CombinedRemoveAndUpdateOperations)
    );
}

/// Regression test for #2283: a valid Remove for one component does not end validation, so a
/// Remove for a later component without data is still rejected.
#[openmls_test]
fn test_app_data_update_valid_remove_then_remove_absent_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    let proposals = vec![
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_X)),
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(ABSENT_Z)),
    ];

    assert_eq!(
        validate_app_data_updates(alice, proposals),
        Err(AppDataUpdateValidationError::CannotRemoveNonexistentComponent)
    );
}

/// A valid Remove for one component does not end validation, so duplicate Removes for a later
/// component are still rejected: [Remove(X), Remove(Y), Remove(Y)] without a
/// GroupContextExtensions proposal is invalid.
#[openmls_test]
fn test_app_data_update_valid_remove_then_duplicate_remove_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    // One Remove(Y) by reference and one inline, so they have different proposal references and
    // both stay in the queue.
    alice
        .group
        .propose_app_data_update(
            &alice_party.provider,
            &alice.party.signer,
            SEEDED_Y,
            AppDataUpdateOperation::Remove,
        )
        .unwrap();
    let remove_y_by_reference = alice.group.pending_proposals().next().unwrap().clone();

    let proposals = vec![
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_X)),
        remove_y_by_reference,
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_Y)),
    ];

    assert_eq!(
        validate_app_data_updates(alice, proposals),
        Err(AppDataUpdateValidationError::MoreThanOneRemovePerComponentId)
    );
}

/// A single Remove of a component with data plus Updates of other components is valid.
#[openmls_test]
fn test_app_data_update_remove_and_other_updates_without_gce() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice] = group_state.members_mut(&["alice"]);

    let proposals = vec![
        inline_app_data_update(alice, ciphersuite, AppDataUpdateProposal::remove(SEEDED_X)),
        inline_app_data_update(
            alice,
            ciphersuite,
            AppDataUpdateProposal::update(SEEDED_Y, b"new"),
        ),
        inline_app_data_update(
            alice,
            ciphersuite,
            AppDataUpdateProposal::update(ABSENT_Z, b"new"),
        ),
    ];

    assert_eq!(validate_app_data_updates(alice, proposals), Ok(()));
}

/// Regression test for #2283: a receiver rejects a commit carrying a Remove and an Update for the
/// same component and no GroupContextExtensions proposal.
///
/// The commit builder refuses such a proposal list, so Alice builds a valid commit with a single
/// Remove, and the test appends an Update for the same component, re-signs the commit and
/// recomputes its membership tag.
#[openmls_test]
fn test_app_data_update_receiver_rejects_remove_and_update() {
    let alice_party = CorePartyState::<Provider>::new("alice");
    let bob_party = CorePartyState::<Provider>::new("bob");
    let mut group_state = seeded_group(&alice_party, &bob_party, ciphersuite);
    let [alice, bob] = group_state.members_mut(&["alice", "bob"]);

    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(vec![Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::remove(SEEDED_X),
        ))])
        .load_psks(alice_party.provider.storage())
        .unwrap();
    let mut updater = stage.app_data_dictionary_updater();
    updater.remove(&SEEDED_X);
    stage.with_app_data_dictionary_updates(updater.changes());
    let (commit, _, _) = stage
        .build(
            alice_party.provider.rand(),
            alice_party.provider.crypto(),
            &alice.party.signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_party.provider)
        .unwrap()
        .into_contents();

    let FrankenMlsMessage {
        version,
        body:
            FrankenMlsMessageBody::PublicMessage(FrankenPublicMessage {
                mut content, auth, ..
            }),
    } = FrankenMlsMessage::from(commit)
    else {
        unreachable!()
    };
    let FrankenFramedContentBody::Commit(ref mut franken_commit) = content.body else {
        unreachable!()
    };
    franken_commit
        .proposals
        .push(FrankenProposalOrRef::Proposal(
            FrankenProposal::AppDataUpdate(FrankenAppDataUpdateProposal {
                component_id: SEEDED_X,
                operation: AppDataUpdateOperation::Update(b"new".into()),
            }),
        ));

    // The confirmation tag no longer matches the commit, but the AppDataUpdate validation runs
    // before the confirmation tag is checked.
    let group_context = alice.group.export_group_context().clone();
    let membership_key = alice.group.message_secrets().membership_key().as_slice();
    let tampered_commit = FrankenMlsMessage {
        version,
        body: FrankenMlsMessageBody::PublicMessage(FrankenPublicMessage::auth(
            &alice_party.provider,
            ciphersuite,
            &alice.party.signer,
            content,
            Some(&group_context.into()),
            Some(membership_key),
            auth.confirmation_tag,
        )),
    };
    let tampered_commit =
        MlsMessageIn::tls_deserialize_exact(tampered_commit.tls_serialize_detached().unwrap())
            .unwrap();

    let processed_message = bob
        .group
        .process_message(
            &bob_party.provider,
            tampered_commit.try_into_protocol_message().unwrap(),
        )
        .unwrap();
    let ProcessedMessageContent::UnresolvedAppDataCommit(unresolved_commit) =
        processed_message.into_content()
    else {
        panic!("Expected an unresolved AppDataUpdate commit.");
    };

    // Bob applies the proposals in the order he gets them, relying on OpenMLS to reject an
    // invalid proposal list.
    let mut updater = bob.group.app_data_dictionary_updater();
    for proposal in unresolved_commit.app_data_update_proposals() {
        match proposal.operation() {
            AppDataUpdateOperation::Update(data) => updater.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            )),
            AppDataUpdateOperation::Remove => updater.remove(&proposal.component_id()),
        }
    }
    let err = bob
        .group
        .stage_app_data_commit(&bob_party.provider, *unresolved_commit, updater.changes())
        .unwrap_err();

    assert!(
        matches!(
            err,
            StageCommitError::AppDataUpdateValidationError(
                AppDataUpdateValidationError::CombinedRemoveAndUpdateOperations
            )
        ),
        "got wrong error: {err:#?}"
    );
}
