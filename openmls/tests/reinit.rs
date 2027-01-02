//! Tests for group reinitialization (ReInit).
//!
//! A group can be reinitialized into a new successor group with new
//! parameters (group id, protocol version, ciphersuite, extensions). Committing
//! a ReInit proposal suspends the old group; the successor group is then seeded
//! with a resumption PSK from the old group's final epoch.
//! <https://www.rfc-editor.org/rfc/rfc9420.html#name-reinitialization>

#[cfg(feature = "extensions-draft")]
use openmls::{component::ComponentData, schedule::psk::ApplicationPsk};
use openmls::{prelude::*, test_utils::single_group_test_framework::generate_credential};
use openmls_test::openmls_test;
use openmls_traits::signatures::Signer;

/// Set up a group with Alice and Bob, where Bob joins via the regular welcome
/// path. Returns Alice's and Bob's credentials/signers and their two group
/// views.
#[allow(clippy::type_complexity)]
fn setup_group(
    ciphersuite: Ciphersuite,
    create_config: &MlsGroupCreateConfig,
    alice_provider: &impl OpenMlsProvider,
    bob_provider: &impl OpenMlsProvider,
) -> (
    (CredentialWithKey, impl Signer),
    (CredentialWithKey, impl Signer),
    MlsGroup,
    MlsGroup,
) {
    let (alice_credential, alice_signer) = generate_credential(
        b"Alice".to_vec(),
        ciphersuite.signature_algorithm(),
        alice_provider,
    );
    let (bob_credential, bob_signer) = generate_credential(
        b"Bob".to_vec(),
        ciphersuite.signature_algorithm(),
        bob_provider,
    );

    let bob_key_package = KeyPackage::builder()
        .build(
            ciphersuite,
            bob_provider,
            &bob_signer,
            bob_credential.clone(),
        )
        .unwrap();

    let mut alice_group = MlsGroup::new(
        alice_provider,
        &alice_signer,
        create_config,
        alice_credential.clone(),
    )
    .expect("An unexpected error occurred.");

    let welcome = match alice_group.add_members(
        alice_provider,
        &alice_signer,
        &[bob_key_package.key_package().clone()],
    ) {
        Ok((_, welcome, _)) => welcome,
        Err(e) => panic!("Could not add member to group: {e:?}"),
    };
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected the message to be a welcome message");

    let bob_group = StagedWelcome::new_from_welcome(
        bob_provider,
        create_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Error creating StagedWelcome from Welcome")
    .into_group(bob_provider)
    .expect("Error creating group from StagedWelcome");

    (
        (alice_credential, alice_signer),
        (bob_credential, bob_signer),
        alice_group,
        bob_group,
    )
}

/// Pick a ciphersuite different from `ciphersuite` but with the same signature
/// scheme (so the same credentials can be reused) that the provider supports.
/// Falls back to `ciphersuite` if no such alternative is available.
fn alternate_ciphersuite(ciphersuite: Ciphersuite, provider: &impl OpenMlsProvider) -> Ciphersuite {
    const CANDIDATES: &[Ciphersuite] = &[
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
        Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
    ];
    CANDIDATES
        .iter()
        .copied()
        .find(|cs| {
            *cs != ciphersuite
                && cs.signature_algorithm() == ciphersuite.signature_algorithm()
                && provider.crypto().supports(*cs).is_ok()
        })
        .unwrap_or(ciphersuite)
}

/// Runs the full reinit flow (old group Alice+Bob -> successor group Alice+Bob)
/// and asserts the old groups are suspended and the successor is consistent.
///
/// `by_value` selects whether the ReInit is committed by value (inline in the
/// commit) or by reference (a standalone proposal committed afterwards).
fn run_reinit_flow<Provider: OpenMlsProvider + Default>(
    ciphersuite: Ciphersuite,
    new_ciphersuite: Ciphersuite,
    by_value: bool,
) {
    let alice_provider = &Provider::default();
    let bob_provider = &Provider::default();

    let old_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();

    let (
        (alice_credential, alice_signer),
        (bob_credential, bob_signer),
        mut alice_group,
        mut bob_group,
    ) = setup_group(
        ciphersuite,
        &old_create_config,
        alice_provider,
        bob_provider,
    );

    // === Alice proposes and commits a ReInit ===
    let new_group_id = GroupId::from_slice(b"successor group id");
    let reinit_proposal = ReInitProposal::new(
        new_group_id.clone(),
        ProtocolVersion::Mls10,
        new_ciphersuite,
        Extensions::empty(),
    );

    let commit_message = if by_value {
        // Commit the ReInit inline (by value).
        let bundle = alice_group
            .commit_builder()
            .add_proposal(Proposal::re_init(reinit_proposal.clone()))
            .load_psks(alice_provider.storage())
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(alice_provider)
            .unwrap();
        bundle.into_commit()
    } else {
        // Propose the ReInit (by reference), let Bob store it, then commit the
        // pending proposal store.
        let (proposal_message, _proposal_ref) = alice_group
            .propose_reinit(alice_provider, reinit_proposal.clone(), &alice_signer)
            .unwrap();

        let processed = bob_group
            .process_message(
                bob_provider,
                proposal_message.into_protocol_message().unwrap(),
            )
            .unwrap();
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(queued) => bob_group
                .store_pending_proposal(bob_provider.storage(), *queued)
                .unwrap(),
            other => panic!("expected a proposal message, got {other:?}"),
        }

        let bundle = alice_group
            .commit_builder()
            .consume_proposal_store(true)
            .load_psks(alice_provider.storage())
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(alice_provider)
            .unwrap();
        bundle.into_commit()
    };

    // Alice merges the ReInit commit: her group is now suspended (inactive).
    alice_group.merge_pending_commit(alice_provider).unwrap();
    assert!(
        !alice_group.is_active(),
        "old group must be suspended (inactive)"
    );

    // Bob processes the ReInit commit and merges it: his group is suspended too.
    let processed = bob_group
        .process_message(
            bob_provider,
            commit_message.into_protocol_message().unwrap(),
        )
        .unwrap();
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            bob_group
                .merge_staged_commit(bob_provider, *staged)
                .unwrap();
        }
        other => panic!("expected a staged commit message, got {other:?}"),
    }
    assert!(!bob_group.is_active(), "Bob's old group must be suspended");
    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator(),
        "reinit epoch authenticators must match"
    );

    // Bob no longer needs the predecessor
    // He could use a new provider but doesn't need to.
    // For this test, we use a new one to avoid accidentally leaking state.
    let bob_successor_provider = &Provider::default();

    // === Alice creates the successor group and welcomes Bob ===

    let bob_new_key_package = KeyPackage::builder()
        .build(
            new_ciphersuite,
            bob_successor_provider,
            &bob_signer,
            bob_credential,
        )
        .unwrap();

    // Alice exports the ReInitInfo
    let alice_reinit_info = alice_group.reinit_info(reinit_proposal.clone()).unwrap();
    // Alice no longer needs the predecessor

    // As the successor is simply a new group, Alice can store it in the same provider.
    // She can also create a new one, e.g. to switch to one that supports a
    // new ciphersuite required by the reinit.
    let alice_successor_provider = Provider::default();

    let (mut alice_successor, bundle) = MlsGroup::builder()
        .use_ratchet_tree_extension(true)
        .reinit(&alice_reinit_info)
        .build_reinit(
            &alice_successor_provider,
            &alice_signer,
            alice_credential,
            [bob_new_key_package.key_package().clone()],
        )
        .expect("failed to build successor group");

    let successor_welcome = bundle
        .into_welcome()
        .expect("successor produced no welcome");

    alice_successor
        .merge_pending_commit(&alice_successor_provider)
        .unwrap();

    // === Bob joins the successor group from the reinit welcome ===
    let bob_reinit_info = bob_group
        .reinit_info(reinit_proposal.clone())
        .expect("Bob's old group must be suspended");

    let successor_join_config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    let bob_successor = StagedWelcome::build_from_reinit(
        bob_successor_provider,
        &successor_join_config,
        successor_welcome,
        bob_reinit_info,
    )
    .expect("Bob could not process the successor welcome")
    .with_ratchet_tree(alice_successor.export_ratchet_tree().into())
    .build()
    .expect("Bob could not join the successor group")
    .into_group(bob_successor_provider)
    .expect("Error creating successor group from StagedWelcome");

    assert_eq!(alice_successor.ciphersuite(), new_ciphersuite);
    assert_eq!(alice_successor.group_id(), &new_group_id);
    assert_eq!(
        alice_successor.confirmation_tag(),
        bob_successor.confirmation_tag(),
        "successor confirmation tags must match"
    );
}

/// Happy path: reinit committed by reference, same ciphersuite.
#[openmls_test]
fn reinit_by_reference_same_ciphersuite() {
    run_reinit_flow::<Provider>(ciphersuite, ciphersuite, false);
}

/// Happy path: reinit committed by value, same ciphersuite.
#[openmls_test]
fn reinit_by_value_same_ciphersuite() {
    run_reinit_flow::<Provider>(ciphersuite, ciphersuite, true);
}

/// Happy path: reinit into a different ciphersuite (by reference), when an
/// alternative ciphersuite with the same signature scheme is available.
#[openmls_test]
fn reinit_cross_ciphersuite() {
    let provider = Provider::default();
    let new_ciphersuite = alternate_ciphersuite(ciphersuite, &provider);
    run_reinit_flow::<Provider>(ciphersuite, new_ciphersuite, false);
}

/// Run a reinit with the given identities in the first and second group.
///
/// - `predecessor_identities` are all members of the predecessor group.
///   `predecessor_identities[0]` creates and reinits the predecessor group and creates the Welcome.
/// - `successor_identities` are the members of the successor group.
///   `successor_identities.last()` processes the Welcome.
///
/// We need `predecessor_identities[0] == `successor_identities[0]` for correct key package generation.
fn run_reinit_membership_check<Provider: openmls::storage::OpenMlsProvider + Default>(
    ciphersuite: Ciphersuite,
    predecessor_identities: &[&[u8]],
    successor_identities: &[&[u8]],
) -> Result<(), WelcomeError<Provider::StorageError>> {
    assert_eq!(predecessor_identities[0], successor_identities[0]);

    let sender_provider = &Provider::default();
    let receiver_provider = &Provider::default();
    // Holds the other members that don't take part.
    let other_provider = &Provider::default();

    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();

    // === Predecessor group ===
    let (sender_credential, sender_signer) = generate_credential(
        predecessor_identities[0].to_vec(),
        ciphersuite.signature_algorithm(),
        sender_provider,
    );
    let mut sender_group = MlsGroup::new(
        sender_provider,
        &sender_signer,
        &mls_group_create_config,
        sender_credential.clone(),
    )
    .unwrap();

    // Use special provider for the first key package of the receiver
    let receiver_index = predecessor_identities[1..]
        .iter()
        .position(|identity| identity == successor_identities.last().unwrap())
        .expect("receiver not in predeccessor");

    let predecessor_key_packages: Vec<_> = predecessor_identities[1..]
        .iter()
        .enumerate()
        .map(|(i, identity)| {
            let provider = if i == receiver_index {
                receiver_provider
            } else {
                other_provider
            };
            let (credential, signer) = generate_credential(
                identity.to_vec(),
                ciphersuite.signature_algorithm(),
                provider,
            );
            KeyPackage::builder()
                .build(ciphersuite, provider, &signer, credential)
                .unwrap()
                .key_package()
                .clone()
        })
        .collect();

    let (_, welcome, _) = sender_group
        .add_members(sender_provider, &sender_signer, &predecessor_key_packages)
        .expect("Could not add members to group");
    sender_group.merge_pending_commit(sender_provider).unwrap();

    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome
        .into_welcome()
        .expect("expected the message to be a welcome message");

    let mut receiver_group = StagedWelcome::new_from_welcome(
        receiver_provider,
        mls_group_create_config.join_config(),
        welcome,
        Some(sender_group.export_ratchet_tree().into()),
    )
    .expect("Error creating StagedWelcome from Welcome")
    .into_group(receiver_provider)
    .expect("Error creating group from StagedWelcome");

    // === Sender commits a ReInit, which suspends the predecessor ===
    let reinit_proposal = ReInitProposal::new(
        GroupId::random(sender_provider.crypto()),
        ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    let bundle = sender_group
        .commit_builder()
        .add_proposal(Proposal::re_init(reinit_proposal.clone()))
        .load_psks(sender_provider.storage())
        .unwrap()
        .build(sender_provider.crypto(), &sender_signer, |_| true)
        .unwrap()
        .stage_commit(sender_provider)
        .unwrap();
    let reinit_commit = bundle.into_commit();

    sender_group.merge_pending_commit(sender_provider).unwrap();
    let sender_reinit_info = sender_group
        .reinit_info(reinit_proposal.clone())
        .expect("group not reinitialized");
    assert_eq!(
        sender_reinit_info.member_credentials().len(),
        predecessor_identities.len()
    );

    let processed = receiver_group
        .process_message(
            receiver_provider,
            reinit_commit.into_protocol_message().unwrap(),
        )
        .unwrap();
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            receiver_group
                .merge_staged_commit(receiver_provider, *staged)
                .unwrap();
        }
        other => panic!("expected a staged commit message, got {other:?}"),
    }
    let receiver_reinit_info = receiver_group
        .reinit_info(reinit_proposal)
        .expect("group not reinitialized");

    // === Sender creates the successor group ===
    let successor_key_packages: Vec<_> = successor_identities[1..]
        .iter()
        .enumerate()
        .map(|(i, identity)| {
            // receiver is last, and first was skipped
            let provider = if i == successor_identities.len() - 2 {
                receiver_provider
            } else {
                other_provider
            };
            let (credential, signer) = generate_credential(
                identity.to_vec(),
                ciphersuite.signature_algorithm(),
                provider,
            );
            KeyPackage::builder()
                .build(ciphersuite, provider, &signer, credential)
                .unwrap()
                .key_package()
                .clone()
        })
        .collect();

    let (mut sender_successor_group, commit_message_bundle) = MlsGroup::builder()
        .use_ratchet_tree_extension(true)
        .reinit(&sender_reinit_info)
        .build_reinit(
            sender_provider,
            &sender_signer,
            sender_credential,
            successor_key_packages,
        )
        .unwrap();
    sender_successor_group
        .merge_pending_commit(sender_provider)
        .unwrap();

    let welcome = MlsMessageOut::from_welcome(
        commit_message_bundle.welcome().unwrap().clone(),
        ProtocolVersion::Mls10,
    );
    let welcome: MlsMessageIn = welcome.into();
    let welcome = welcome.into_welcome().unwrap();

    // === The receiver checks the successor against the predecessor ===
    StagedWelcome::build_from_reinit(
        receiver_provider,
        mls_group_create_config.join_config(),
        welcome,
        receiver_reinit_info,
    )
    .expect("Receiver could not process the reinit welcome")
    .check_members(true)
    .build()
    .map(|welcome| {
        // Welcome succeeds if a `StagedWelcome` could be built
        let receiver_successor_group = welcome
            .into_group(receiver_provider)
            .expect("expected group creation to succeed");

        assert_eq!(
            receiver_successor_group.epoch_authenticator(),
            sender_successor_group.epoch_authenticator()
        );
    })
}

#[openmls_test]
fn reinit_members_same() {
    assert_eq!(
        run_reinit_membership_check::<Provider>(ciphersuite, &[b"A", b"B"], &[b"A", b"B"]),
        Ok(())
    )
}

#[openmls_test]
fn reinit_members_same_reordered() {
    assert_eq!(
        run_reinit_membership_check::<Provider>(
            ciphersuite,
            &[b"A", b"B", b"C"],
            &[b"A", b"C", b"B"]
        ),
        Ok(())
    )
}

#[openmls_test]
fn reinit_members_subset() {
    assert_eq!(
        run_reinit_membership_check::<Provider>(ciphersuite, &[b"A", b"B", b"C"], &[b"A", b"B"]),
        Err(WelcomeError::ReInitLeafMismatch)
    )
}

#[openmls_test]
fn reinit_members_superset() {
    assert_eq!(
        run_reinit_membership_check::<Provider>(ciphersuite, &[b"A", b"C"], &[b"A", b"B", b"C"]),
        Err(WelcomeError::ReInitLeafMismatch)
    )
}

#[openmls_test]
fn reinit_members_same_multiset() {
    assert_eq!(
        run_reinit_membership_check::<Provider>(
            ciphersuite,
            &[b"A", b"A", b"B"],
            &[b"A", b"A", b"B"]
        ),
        Ok(())
    )
}

#[openmls_test]
fn reinit_members_different_multiset() {
    assert_eq!(
        run_reinit_membership_check::<Provider>(
            ciphersuite,
            &[b"A", b"A", b"B"],
            &[b"A", b"B", b"B"]
        ),
        Err(WelcomeError::ReInitLeafMismatch)
    )
}

#[cfg(feature = "extensions-draft")]
const COMPONENT_ID: u16 = 0x0006;

#[cfg(feature = "extensions-draft")]
const SUCCESSOR_COMPONENT_DATA: &[u8] = b"successor component data";

struct Member<Provider> {
    provider: Provider,
    credential: CredentialWithKey,
    signer: openmls_basic_credential::SignatureKeyPair,
}

impl<Provider: OpenMlsProvider + Default> Member<Provider> {
    fn new(name: &str, ciphersuite: Ciphersuite) -> Self {
        let provider = Provider::default();
        let (credential, signer) = generate_credential(
            name.as_bytes().to_vec(),
            ciphersuite.signature_algorithm(),
            &provider,
        );
        Self {
            provider,
            credential,
            signer,
        }
    }

    fn key_package(&self, ciphersuite: Ciphersuite) -> KeyPackage {
        KeyPackage::builder()
            .leaf_node_capabilities(member_capabilities(ciphersuite))
            .build(
                ciphersuite,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .unwrap()
            .key_package()
            .clone()
    }

    fn reinit_info_of_own_group(
        &self,
        ciphersuite: Ciphersuite,
        reinit_proposal: &ReInitProposal,
    ) -> ReInitInfo {
        let mut group = MlsGroup::builder()
            .ciphersuite(ciphersuite)
            .build(&self.provider, &self.signer, self.credential.clone())
            .unwrap();
        group
            .commit_builder()
            .add_proposal(Proposal::re_init(reinit_proposal.clone()))
            .load_psks(self.provider.storage())
            .unwrap()
            .build(self.provider.crypto(), &self.signer, |_| true)
            .unwrap()
            .stage_commit(&self.provider)
            .unwrap();
        group.merge_pending_commit(&self.provider).unwrap();
        group.reinit_info(reinit_proposal.clone()).unwrap()
    }
}

fn member_capabilities(ciphersuite: Ciphersuite) -> Capabilities {
    #[cfg(feature = "extensions-draft")]
    let (extensions, proposals) = (
        Some(&[ExtensionType::AppDataDictionary][..]),
        Some(&[ProposalType::AppDataUpdate][..]),
    );
    #[cfg(not(feature = "extensions-draft"))]
    let (extensions, proposals) = (None, None);
    Capabilities::new(
        None,
        Some(&[ciphersuite]),
        extensions,
        proposals,
        Some(&[CredentialType::Basic]),
    )
}

fn successor_extensions() -> Extensions<GroupContext> {
    #[cfg(feature = "extensions-draft")]
    {
        let mut dictionary = AppDataDictionary::new();
        dictionary.insert(COMPONENT_ID, SUCCESSOR_COMPONENT_DATA.to_vec());
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[ExtensionType::AppDataDictionary],
                &[ProposalType::AppDataUpdate],
                &[],
            )),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
        ])
        .unwrap()
    }
    #[cfg(not(feature = "extensions-draft"))]
    Extensions::empty()
}

fn extra_psk() -> Psk {
    #[cfg(feature = "extensions-draft")]
    {
        Psk::Application(ApplicationPsk::new(
            COMPONENT_ID,
            b"extra psk".to_vec().into(),
        ))
    }
    #[cfg(not(feature = "extensions-draft"))]
    Psk::External(ExternalPsk::new(b"extra psk".to_vec()))
}

#[openmls_test]
fn reinit_with_extra_proposals_in_first_commit() {
    let alice = Member::<Provider>::new("Alice", ciphersuite);
    let bob = Member::<Provider>::new("Bob", ciphersuite);
    let charlie = Member::<Provider>::new("Charlie", ciphersuite);

    // === Predecessor group of Alice, Bob and Charlie ===
    let create_config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .use_ratchet_tree_extension(true)
        .build();
    let mut alice_group = MlsGroup::new(
        &alice.provider,
        &alice.signer,
        &create_config,
        alice.credential.clone(),
    )
    .unwrap();
    let (_, welcome, _) = alice_group
        .add_members(
            &alice.provider,
            &alice.signer,
            &[
                bob.key_package(ciphersuite),
                charlie.key_package(ciphersuite),
            ],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice.provider).unwrap();
    let welcome = MlsMessageIn::from(welcome).into_welcome().unwrap();
    let mut others: Vec<(&Member<Provider>, MlsGroup)> = [&bob, &charlie]
        .into_iter()
        .map(|member| {
            let group = StagedWelcome::new_from_welcome(
                &member.provider,
                create_config.join_config(),
                welcome.clone(),
                None,
            )
            .unwrap()
            .into_group(&member.provider)
            .unwrap();
            (member, group)
        })
        .collect();

    // === Alice commits a ReInit, which suspends the predecessor ===
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        ProtocolVersion::Mls10,
        ciphersuite,
        successor_extensions(),
    );
    let reinit_commit = alice_group
        .commit_builder()
        .add_proposal(Proposal::re_init(reinit_proposal.clone()))
        .load_psks(alice.provider.storage())
        .unwrap()
        .build(alice.provider.crypto(), &alice.signer, |_| true)
        .unwrap()
        .stage_commit(&alice.provider)
        .unwrap()
        .into_commit();
    alice_group.merge_pending_commit(&alice.provider).unwrap();
    for (member, group) in &mut others {
        let processed = group
            .process_message(
                &member.provider,
                reinit_commit.clone().into_protocol_message().unwrap(),
            )
            .unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("expected a staged commit message");
        };
        group
            .merge_staged_commit(&member.provider, *staged)
            .unwrap();
    }

    // === All members know the extra PSK ===
    let extra_psk_id =
        PreSharedKeyId::new(ciphersuite, alice.provider.crypto(), extra_psk()).unwrap();
    let extra_psk_secret = [7u8; 32];
    for member in [&alice, &bob, &charlie] {
        extra_psk_id
            .store(&member.provider, &extra_psk_secret)
            .unwrap();
    }

    // === Alice creates the successor and its first commit in two steps ===
    let alice_reinit_info = alice_group.reinit_info(reinit_proposal.clone()).unwrap();
    let mut alice_successor = MlsGroup::builder()
        .use_ratchet_tree_extension(true)
        .with_capabilities(member_capabilities(ciphersuite))
        .reinit(&alice_reinit_info)
        .build_group(&alice.provider, &alice.signer, alice.credential.clone())
        .unwrap();
    assert_eq!(alice_successor.epoch(), GroupEpoch::from(0));

    let commit_builder = alice_successor
        .commit_builder()
        .reinit(alice.provider.crypto(), &alice_reinit_info)
        .unwrap()
        .propose_adds([
            bob.key_package(ciphersuite),
            charlie.key_package(ciphersuite),
        ])
        .propose_psks([extra_psk_id.clone()])
        .unwrap();
    #[cfg(feature = "extensions-draft")]
    let commit_builder = commit_builder.add_proposal(Proposal::AppDataUpdate(Box::new(
        AppDataUpdateProposal::update(COMPONENT_ID, SUCCESSOR_COMPONENT_DATA),
    )));
    let stage = commit_builder.load_psks(alice.provider.storage()).unwrap();
    #[cfg(feature = "extensions-draft")]
    let stage = {
        let mut stage = stage;
        let mut updater = stage.app_data_dictionary_updater();
        updater.set(ComponentData::from_parts(
            COMPONENT_ID,
            SUCCESSOR_COMPONENT_DATA.to_vec().into(),
        ));
        stage.with_app_data_dictionary_updates(updater.changes());
        stage
    };
    let successor_welcome = stage
        .build(alice.provider.crypto(), &alice.signer, |_| true)
        .unwrap()
        .stage_commit(&alice.provider)
        .unwrap()
        .into_welcome()
        .unwrap();

    let pending_commit = alice_successor.pending_commit().unwrap();
    let committed_psks: Vec<PreSharedKeyId> = pending_commit
        .psk_proposals()
        .map(|proposal| proposal.psk_proposal().psk().clone())
        .collect();
    let reinit_psk = Psk::Resumption(ResumptionPsk::new(
        ResumptionPskUsage::Reinit,
        alice_reinit_info.old_group_id().clone(),
        alice_reinit_info.old_group_epoch(),
    ));
    assert_eq!(committed_psks.len(), 2);
    assert!(committed_psks.contains(&extra_psk_id));
    assert!(committed_psks
        .iter()
        .any(|psk_id| psk_id.psk() == &reinit_psk));
    #[cfg(feature = "extensions-draft")]
    assert_eq!(
        pending_commit
            .app_data_update_proposals()
            .map(|proposal| proposal.app_data_update_proposal().clone())
            .collect::<Vec<_>>(),
        [AppDataUpdateProposal::update(
            COMPONENT_ID,
            SUCCESSOR_COMPONENT_DATA
        )]
    );

    alice_successor
        .merge_pending_commit(&alice.provider)
        .unwrap();
    assert_eq!(alice_successor.epoch(), GroupEpoch::from(1));
    assert_eq!(alice_successor.extensions(), reinit_proposal.extensions());

    // === Bob and Charlie join the successor ===
    for (member, group) in &others {
        let reinit_info = group.reinit_info(reinit_proposal.clone()).unwrap();
        let successor = StagedWelcome::build_from_reinit(
            &member.provider,
            &MlsGroupJoinConfig::default(),
            successor_welcome.clone(),
            reinit_info,
        )
        .unwrap()
        .build()
        .unwrap()
        .into_group(&member.provider)
        .unwrap();
        assert_eq!(successor.epoch(), GroupEpoch::from(1));
        assert_eq!(successor.extensions(), reinit_proposal.extensions());
        assert_eq!(
            successor.epoch_authenticator(),
            alice_successor.epoch_authenticator()
        );
    }
}

#[openmls_test]
fn commit_builder_reinit_rejects_ordinary_group() {
    let alice = Member::<Provider>::new("Alice", ciphersuite);
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    let reinit_info = alice.reinit_info_of_own_group(ciphersuite, &reinit_proposal);

    let mut group = MlsGroup::builder()
        .ciphersuite(ciphersuite)
        .build(&alice.provider, &alice.signer, alice.credential.clone())
        .unwrap();
    let result = group
        .commit_builder()
        .reinit(alice.provider.crypto(), &reinit_info);
    assert_eq!(
        result.err(),
        Some(CreateCommitError::ReInitParameterMismatch)
    );

    group
        .self_update(
            &alice.provider,
            &alice.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    group.merge_pending_commit(&alice.provider).unwrap();
    let result = group
        .commit_builder()
        .reinit(alice.provider.crypto(), &reinit_info);
    assert_eq!(result.err(), Some(CreateCommitError::ReInitEpochInvalid));
}

#[openmls_test]
fn commit_builder_reinit_rejects_successor_past_epoch_zero() {
    let alice = Member::<Provider>::new("Alice", ciphersuite);
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    let reinit_info = alice.reinit_info_of_own_group(ciphersuite, &reinit_proposal);

    let (mut successor, _) = MlsGroup::builder()
        .reinit(&reinit_info)
        .build_reinit(&alice.provider, &alice.signer, alice.credential.clone(), [])
        .unwrap();
    successor.merge_pending_commit(&alice.provider).unwrap();
    assert_eq!(successor.epoch(), GroupEpoch::from(1));

    let result = successor
        .commit_builder()
        .reinit(alice.provider.crypto(), &reinit_info);
    assert_eq!(result.err(), Some(CreateCommitError::ReInitEpochInvalid));
}

#[openmls_test]
fn commit_builder_reinit_rejects_second_call() {
    let alice = Member::<Provider>::new("Alice", ciphersuite);
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    let reinit_info = alice.reinit_info_of_own_group(ciphersuite, &reinit_proposal);
    let mut successor = MlsGroup::builder()
        .reinit(&reinit_info)
        .build_group(&alice.provider, &alice.signer, alice.credential.clone())
        .unwrap();

    let result = successor
        .commit_builder()
        .reinit(alice.provider.crypto(), &reinit_info)
        .unwrap()
        .reinit(alice.provider.crypto(), &reinit_info);
    assert_eq!(result.err(), Some(CreateCommitError::ReInitAlreadyAdded));
}

#[openmls_test]
fn reinit_commit_rejects_group_context_extensions_change() {
    let alice = Member::<Provider>::new("Alice", ciphersuite);
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        ProtocolVersion::Mls10,
        ciphersuite,
        Extensions::empty(),
    );
    let reinit_info = alice.reinit_info_of_own_group(ciphersuite, &reinit_proposal);
    let mut successor = MlsGroup::builder()
        .reinit(&reinit_info)
        .build_group(&alice.provider, &alice.signer, alice.credential.clone())
        .unwrap();

    let changed_extensions = Extensions::single(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(&[], &[], &[]),
    ))
    .unwrap();
    let result = successor
        .commit_builder()
        .reinit(alice.provider.crypto(), &reinit_info)
        .unwrap()
        .propose_group_context_extensions(changed_extensions)
        .unwrap()
        .load_psks(alice.provider.storage())
        .unwrap()
        .build(alice.provider.crypto(), &alice.signer, |_| true);
    assert_eq!(
        result.err(),
        Some(CreateCommitError::ReInitParameterMismatch)
    );
}

#[cfg(feature = "extensions-draft")]
#[openmls_test]
fn reinit_commit_rejects_app_data_dictionary_change() {
    const CHANGED_COMPONENT_DATA: &[u8] = b"changed component data";

    let alice = Member::<Provider>::new("Alice", ciphersuite);
    let reinit_proposal = ReInitProposal::new(
        GroupId::from_slice(b"successor group id"),
        ProtocolVersion::Mls10,
        ciphersuite,
        successor_extensions(),
    );
    let reinit_info = alice.reinit_info_of_own_group(ciphersuite, &reinit_proposal);
    let mut successor = MlsGroup::builder()
        .with_capabilities(member_capabilities(ciphersuite))
        .reinit(&reinit_info)
        .build_group(&alice.provider, &alice.signer, alice.credential.clone())
        .unwrap();

    let mut stage = successor
        .commit_builder()
        .reinit(alice.provider.crypto(), &reinit_info)
        .unwrap()
        .add_proposal(Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(COMPONENT_ID, CHANGED_COMPONENT_DATA),
        )))
        .load_psks(alice.provider.storage())
        .unwrap();
    let mut updater = stage.app_data_dictionary_updater();
    updater.set(ComponentData::from_parts(
        COMPONENT_ID,
        CHANGED_COMPONENT_DATA.to_vec().into(),
    ));
    stage.with_app_data_dictionary_updates(updater.changes());
    let result = stage.build(alice.provider.crypto(), &alice.signer, |_| true);
    assert_eq!(
        result.err(),
        Some(CreateCommitError::ReInitParameterMismatch)
    );
}
