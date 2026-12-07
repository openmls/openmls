//! `ProcessedMessage::signature_key` is the key of the sender's leaf in the
//! message's epoch.

use openmls::prelude::{test_utils::new_credential, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_test::openmls_test;

/// Bob sends a message in epoch 1, then Carol takes his leaf. Alice processes
/// Bob's message in epoch 3 and gets Bob's key, not Carol's.
#[openmls_test]
fn signature_key_of_a_past_epochs_sender() {
    let alice_provider = Provider::default();
    let bob_provider = Provider::default();
    let carol_provider = Provider::default();
    let scheme = ciphersuite.signature_algorithm();
    let (alice_credential, alice_signer) = new_credential(&alice_provider, b"Alice", scheme);
    let (bob_credential, bob_signer) = new_credential(&bob_provider, b"Bob", scheme);
    let (carol_credential, carol_signer) = new_credential(&carol_provider, b"Carol", scheme);

    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(ciphersuite)
        .set_past_epoch_deletion_policy(PastEpochDeletionPolicy::MaxEpochs(5))
        .build();
    let mut alice =
        MlsGroup::new(&alice_provider, &alice_signer, &config, alice_credential).unwrap();

    let key_package = |provider: &Provider, signer: &SignatureKeyPair, credential| {
        KeyPackage::builder()
            .build(ciphersuite, provider, signer, credential)
            .unwrap()
            .key_package()
            .clone()
    };

    let (_, welcome, _) = alice
        .add_members(
            &alice_provider,
            &alice_signer,
            &[key_package(&bob_provider, &bob_signer, bob_credential)],
        )
        .unwrap();
    alice.merge_pending_commit(&alice_provider).unwrap();
    let welcome = MlsMessageIn::from(welcome).into_welcome().unwrap();
    let mut bob = StagedWelcome::new_from_welcome(
        &bob_provider,
        config.join_config(),
        welcome,
        Some(alice.export_ratchet_tree().into()),
    )
    .unwrap()
    .into_group(&bob_provider)
    .unwrap();

    let message = bob
        .create_message(&bob_provider, &bob_signer, b"hello")
        .unwrap();

    let bob_leaf = LeafNodeIndex::new(1);
    alice
        .remove_members(&alice_provider, &alice_signer, &[bob_leaf])
        .unwrap();
    alice.merge_pending_commit(&alice_provider).unwrap();
    alice
        .add_members(
            &alice_provider,
            &alice_signer,
            &[key_package(
                &carol_provider,
                &carol_signer,
                carol_credential,
            )],
        )
        .unwrap();
    alice.merge_pending_commit(&alice_provider).unwrap();
    assert_eq!(
        alice.member_at(bob_leaf).unwrap().signature_key,
        carol_signer.public()
    );

    let processed = alice
        .process_message(
            &alice_provider,
            MlsMessageIn::from(message)
                .try_into_protocol_message()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(processed.epoch(), GroupEpoch::from(1));
    assert_eq!(processed.sender(), &Sender::Member(bob_leaf));
    assert_eq!(processed.credential().serialized_content(), b"Bob");
    assert_eq!(processed.signature_key().as_slice(), bob_signer.public());
}
