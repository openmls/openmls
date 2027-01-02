mod common;

use common::*;
use openmls_sqlx_storage::SqliteStorageProvider;
use openmls_traits::storage::StorageProvider;
use sqlx::Connection as _;

#[tokio::test(flavor = "multi_thread")]
async fn migrations_retain_the_provider_table_name() {
    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();

    {
        let mut storage = SqliteStorageProvider::<JsonCodec>::new(&mut connection);
        storage.run_migrations().await.unwrap();
        // Applying migrations again exercises SQLx's lookup of the existing
        // provider-specific migration history.
        storage.run_migrations().await.unwrap();
    }

    let provider_table_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sqlite_master \
         WHERE type = 'table' AND name = '_openmls_sqlx_migrations'",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap();
    let default_table_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM sqlite_master \
         WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap();

    assert_eq!(provider_table_count, 1);
    assert_eq!(default_table_count, 0);
}

#[tokio::test]
async fn migrations_reject_a_changed_checksum_in_provider_history() {
    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    SqliteStorageProvider::<JsonCodec>::new(&mut connection)
        .run_migrations()
        .await
        .unwrap();

    // Corrupt the recorded checksum so the next run must validate the
    // provider's migration history before using the database.
    let version: i64 = sqlx::query_scalar(
        "UPDATE _openmls_sqlx_migrations SET checksum = X'00' \
         WHERE version = (SELECT MIN(version) FROM _openmls_sqlx_migrations) \
         RETURNING version",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap();

    let result = SqliteStorageProvider::<JsonCodec>::new(&mut connection)
        .run_migrations()
        .await;
    assert!(matches!(
        result,
        Err(sqlx::migrate::MigrateError::VersionMismatch(found)) if found == version
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn proposals() {
    let group_id = TestGroupId(b"TestGroupId".to_vec());
    let proposals = (0..10)
        .map(|i| TestProposal(format!("TestProposal{i}").as_bytes().to_vec()))
        .collect::<Vec<_>>();
    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut storage = SqliteStorageProvider::<JsonCodec>::new(&mut connection);

    storage.run_migrations().await.unwrap();

    for (i, proposal) in proposals.iter().enumerate() {
        storage
            .queue_proposal(&group_id, &TestProposalRef(i), proposal)
            .await
            .unwrap();
    }

    let proposal_refs_read: Vec<TestProposalRef> =
        storage.queued_proposal_refs(&group_id).await.unwrap();
    assert_eq!(
        (0..10).map(TestProposalRef).collect::<Vec<_>>(),
        proposal_refs_read
    );

    let proposals_read: Vec<(TestProposalRef, TestProposal)> =
        storage.queued_proposals(&group_id).await.unwrap();
    let proposals_expected: Vec<(TestProposalRef, TestProposal)> = (0..10)
        .map(TestProposalRef)
        .zip(proposals.clone())
        .collect();
    assert_eq!(proposals_expected, proposals_read);

    storage
        .remove_proposal(&group_id, &TestProposalRef(5))
        .await
        .unwrap();

    let proposal_refs_read: Vec<TestProposalRef> =
        storage.queued_proposal_refs(&group_id).await.unwrap();
    let mut expected = (0..10).map(TestProposalRef).collect::<Vec<_>>();
    expected.remove(5);
    assert_eq!(expected, proposal_refs_read);

    let proposals_read: Vec<(TestProposalRef, TestProposal)> =
        storage.queued_proposals(&group_id).await.unwrap();
    let mut proposals_expected: Vec<(TestProposalRef, TestProposal)> = (0..10)
        .map(TestProposalRef)
        .zip(proposals.clone())
        .collect();
    proposals_expected.remove(5);
    assert_eq!(proposals_expected, proposals_read);

    storage
        .clear_proposal_queue::<TestGroupId, TestProposalRef>(&group_id)
        .await
        .unwrap();
    let proposal_refs_read: Vec<TestProposalRef> =
        storage.queued_proposal_refs(&group_id).await.unwrap();
    assert!(proposal_refs_read.is_empty());

    let proposals_read: Vec<(TestProposalRef, TestProposal)> =
        storage.queued_proposals(&group_id).await.unwrap();
    assert!(proposals_read.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn group_data_roundtrip() {
    let group_id = TestGroupId(b"group-data".to_vec());
    let join_config = TestBlob(b"join-config".to_vec());
    let tree = TestBlob(b"tree".to_vec());
    let group_context = TestBlob(b"context".to_vec());
    let interim = TestBlob(b"interim".to_vec());
    let confirmation = TestBlob(b"confirmation".to_vec());
    let group_state = TestBlob(b"group-state".to_vec());
    let message_secrets = TestBlob(b"message-secrets".to_vec());
    let resumption = TestBlob(b"resumption".to_vec());
    let epoch_secrets = TestBlob(b"epoch-secrets".to_vec());
    let own_leaf_index = TestLeafIndex(42);
    let leaf_a = TestBlob(b"leaf-a".to_vec());
    let leaf_b = TestBlob(b"leaf-b".to_vec());

    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut storage = SqliteStorageProvider::<JsonCodec>::new(&mut connection);
    storage.run_migrations().await.unwrap();

    storage
        .write_mls_join_config(&group_id, &join_config)
        .await
        .unwrap();
    let join_read: Option<TestBlob> = storage.mls_group_join_config(&group_id).await.unwrap();
    assert_eq!(Some(join_config.clone()), join_read);
    storage.delete_group_config(&group_id).await.unwrap();
    let join_after_delete: Option<TestBlob> =
        storage.mls_group_join_config(&group_id).await.unwrap();
    assert!(join_after_delete.is_none());

    storage.write_tree(&group_id, &tree).await.unwrap();
    let tree_read: Option<TestBlob> = storage.tree(&group_id).await.unwrap();
    assert_eq!(Some(tree.clone()), tree_read);
    storage.delete_tree(&group_id).await.unwrap();
    let tree_after_delete: Option<TestBlob> = storage.tree(&group_id).await.unwrap();
    assert!(tree_after_delete.is_none());

    storage
        .write_context(&group_id, &group_context)
        .await
        .unwrap();
    let context_read: Option<TestBlob> = storage.group_context(&group_id).await.unwrap();
    assert_eq!(Some(group_context.clone()), context_read);
    storage.delete_context(&group_id).await.unwrap();
    let context_after_delete: Option<TestBlob> = storage.group_context(&group_id).await.unwrap();
    assert!(context_after_delete.is_none());

    storage
        .write_interim_transcript_hash(&group_id, &interim)
        .await
        .unwrap();
    let interim_read: Option<TestBlob> = storage.interim_transcript_hash(&group_id).await.unwrap();
    assert_eq!(Some(interim.clone()), interim_read);
    storage
        .delete_interim_transcript_hash(&group_id)
        .await
        .unwrap();
    let interim_after_delete: Option<TestBlob> =
        storage.interim_transcript_hash(&group_id).await.unwrap();
    assert!(interim_after_delete.is_none());

    storage
        .write_confirmation_tag(&group_id, &confirmation)
        .await
        .unwrap();
    let confirmation_read: Option<TestBlob> = storage.confirmation_tag(&group_id).await.unwrap();
    assert_eq!(Some(confirmation.clone()), confirmation_read);
    storage.delete_confirmation_tag(&group_id).await.unwrap();
    let confirmation_after_delete: Option<TestBlob> =
        storage.confirmation_tag(&group_id).await.unwrap();
    assert!(confirmation_after_delete.is_none());

    storage
        .write_group_state(&group_id, &group_state)
        .await
        .unwrap();
    let group_state_read: Option<TestBlob> = storage.group_state(&group_id).await.unwrap();
    assert_eq!(Some(group_state.clone()), group_state_read);
    storage.delete_group_state(&group_id).await.unwrap();
    let group_state_after_delete: Option<TestBlob> = storage.group_state(&group_id).await.unwrap();
    assert!(group_state_after_delete.is_none());

    storage
        .write_message_secrets(&group_id, &message_secrets)
        .await
        .unwrap();
    let message_secrets_read: Option<TestBlob> = storage.message_secrets(&group_id).await.unwrap();
    assert_eq!(Some(message_secrets.clone()), message_secrets_read);
    storage.delete_message_secrets(&group_id).await.unwrap();
    let message_secrets_after_delete: Option<TestBlob> =
        storage.message_secrets(&group_id).await.unwrap();
    assert!(message_secrets_after_delete.is_none());

    storage
        .write_resumption_psk_store(&group_id, &resumption)
        .await
        .unwrap();
    let resumption_read: Option<TestBlob> = storage.resumption_psk_store(&group_id).await.unwrap();
    assert_eq!(Some(resumption.clone()), resumption_read);
    storage
        .delete_all_resumption_psk_secrets(&group_id)
        .await
        .unwrap();
    let resumption_after_delete: Option<TestBlob> =
        storage.resumption_psk_store(&group_id).await.unwrap();
    assert!(resumption_after_delete.is_none());

    storage
        .write_group_epoch_secrets(&group_id, &epoch_secrets)
        .await
        .unwrap();
    let epoch_secrets_read: Option<TestBlob> =
        storage.group_epoch_secrets(&group_id).await.unwrap();
    assert_eq!(Some(epoch_secrets.clone()), epoch_secrets_read);
    storage.delete_group_epoch_secrets(&group_id).await.unwrap();
    let epoch_secrets_after_delete: Option<TestBlob> =
        storage.group_epoch_secrets(&group_id).await.unwrap();
    assert!(epoch_secrets_after_delete.is_none());

    storage
        .write_own_leaf_index(&group_id, &own_leaf_index)
        .await
        .unwrap();
    let own_index_read: Option<TestLeafIndex> = storage.own_leaf_index(&group_id).await.unwrap();
    assert_eq!(Some(own_leaf_index.clone()), own_index_read);
    storage.delete_own_leaf_index(&group_id).await.unwrap();
    let own_index_after_delete: Option<TestLeafIndex> =
        storage.own_leaf_index(&group_id).await.unwrap();
    assert!(own_index_after_delete.is_none());

    storage
        .append_own_leaf_node(&group_id, &leaf_a)
        .await
        .unwrap();
    let leaf_nodes_read: Vec<TestBlob> = storage.own_leaf_nodes(&group_id).await.unwrap();
    assert_eq!(vec![leaf_a.clone()], leaf_nodes_read);

    storage.delete_own_leaf_nodes(&group_id).await.unwrap();
    storage
        .append_own_leaf_node(&group_id, &leaf_b)
        .await
        .unwrap();
    let leaf_nodes_replaced: Vec<TestBlob> = storage.own_leaf_nodes(&group_id).await.unwrap();
    assert_eq!(vec![leaf_b.clone()], leaf_nodes_replaced);

    storage.delete_own_leaf_nodes(&group_id).await.unwrap();
    let leaf_nodes_after_delete: Vec<TestBlob> = storage.own_leaf_nodes(&group_id).await.unwrap();
    assert!(leaf_nodes_after_delete.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn key_material_roundtrip() {
    let group_id = TestGroupId(b"key-material-group".to_vec());
    let signature_public_key = TestSignaturePublicKey(b"signature-public".to_vec());
    let signature_key_pair = TestSignatureKeyPair(b"signature-key-pair".to_vec());
    let encryption_key = TestEncryptionKey(b"encryption-public".to_vec());
    let encryption_pair = TestHpkeKeyPair(b"encryption-pair".to_vec());
    let epoch = TestEpochKey(b"epoch".to_vec());
    let epoch_pairs = vec![
        TestHpkeKeyPair(b"epoch-pair-a".to_vec()),
        TestHpkeKeyPair(b"epoch-pair-b".to_vec()),
    ];
    let hash_ref = TestHashRef(b"hash-ref".to_vec());
    let key_package = TestKeyPackage(b"key-package".to_vec());
    let psk_id = TestPskId(b"psk-id".to_vec());
    let psk_bundle = TestPskBundle(b"psk-bundle".to_vec());
    let leaf_index: u32 = 7;

    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut storage = SqliteStorageProvider::<JsonCodec>::new(&mut connection);
    storage.run_migrations().await.unwrap();

    storage
        .write_signature_key_pair(&signature_public_key, &signature_key_pair)
        .await
        .unwrap();
    let signature_pair_read: Option<TestSignatureKeyPair> = storage
        .signature_key_pair(&signature_public_key)
        .await
        .unwrap();
    assert_eq!(Some(signature_key_pair.clone()), signature_pair_read);
    storage
        .delete_signature_key_pair(&signature_public_key)
        .await
        .unwrap();
    let signature_pair_after_delete: Option<TestSignatureKeyPair> = storage
        .signature_key_pair(&signature_public_key)
        .await
        .unwrap();
    assert!(signature_pair_after_delete.is_none());

    storage
        .write_encryption_key_pair(&encryption_key, &encryption_pair)
        .await
        .unwrap();
    let encryption_pair_read: Option<TestHpkeKeyPair> =
        storage.encryption_key_pair(&encryption_key).await.unwrap();
    assert_eq!(Some(encryption_pair.clone()), encryption_pair_read);
    storage
        .delete_encryption_key_pair(&encryption_key)
        .await
        .unwrap();
    let encryption_pair_after_delete: Option<TestHpkeKeyPair> =
        storage.encryption_key_pair(&encryption_key).await.unwrap();
    assert!(encryption_pair_after_delete.is_none());

    storage
        .write_encryption_epoch_key_pairs(&group_id, &epoch, leaf_index, &epoch_pairs)
        .await
        .unwrap();
    let epoch_pairs_read: Vec<TestHpkeKeyPair> = storage
        .encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
        .await
        .unwrap();
    assert_eq!(epoch_pairs.clone(), epoch_pairs_read);
    storage
        .delete_encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
        .await
        .unwrap();
    let epoch_pairs_after_delete: Vec<TestHpkeKeyPair> = storage
        .encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
        .await
        .unwrap();
    assert!(epoch_pairs_after_delete.is_empty());

    storage
        .write_key_package(&hash_ref, &key_package)
        .await
        .unwrap();
    let key_package_read: Option<TestKeyPackage> = storage.key_package(&hash_ref).await.unwrap();
    assert_eq!(Some(key_package.clone()), key_package_read);
    storage.delete_key_package(&hash_ref).await.unwrap();
    let key_package_after_delete: Option<TestKeyPackage> =
        storage.key_package(&hash_ref).await.unwrap();
    assert!(key_package_after_delete.is_none());

    storage.write_psk(&psk_id, &psk_bundle).await.unwrap();
    let psk_bundle_read: Option<TestPskBundle> = storage.psk(&psk_id).await.unwrap();
    assert_eq!(Some(psk_bundle.clone()), psk_bundle_read);
    storage.delete_psk(&psk_id).await.unwrap();
    let psk_bundle_after_delete: Option<TestPskBundle> = storage.psk(&psk_id).await.unwrap();
    assert!(psk_bundle_after_delete.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_all_epoch_key_pairs_of_one_group() {
    let group_id = TestGroupId(b"group".to_vec());
    let other_group_id = TestGroupId(b"group-other".to_vec());
    let epochs = [b"epoch-1".to_vec(), b"epoch-2".to_vec()];
    let leaf_indices = [0, 5];
    let key_pairs = vec![TestHpkeKeyPair(b"epoch-pair".to_vec())];

    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut storage = SqliteStorageProvider::<JsonCodec>::new(&mut connection);
    storage.run_migrations().await.unwrap();

    for group_id in [&group_id, &other_group_id] {
        for epoch in &epochs {
            for leaf_index in leaf_indices {
                storage
                    .write_encryption_epoch_key_pairs(
                        group_id,
                        &TestEpochKey(epoch.clone()),
                        leaf_index,
                        &key_pairs,
                    )
                    .await
                    .unwrap();
            }
        }
    }

    storage
        .delete_all_encryption_epoch_key_pairs(&group_id)
        .await
        .unwrap();

    for epoch in &epochs {
        for leaf_index in leaf_indices {
            let epoch = TestEpochKey(epoch.clone());
            let deleted: Vec<TestHpkeKeyPair> = storage
                .encryption_epoch_key_pairs(&group_id, &epoch, leaf_index)
                .await
                .unwrap();
            assert!(deleted.is_empty());
            let kept: Vec<TestHpkeKeyPair> = storage
                .encryption_epoch_key_pairs(&other_group_id, &epoch, leaf_index)
                .await
                .unwrap();
            assert_eq!(key_pairs, kept);
        }
    }
}

fn assert_send<F: std::future::Future + Send>(future: F) -> F {
    future
}

#[tokio::test(flavor = "multi_thread")]
async fn overlapping_calls_on_one_provider() {
    let group_id = TestGroupId(b"overlapping-group".to_vec());
    let tree = TestBlob(b"tree".to_vec());
    let group_context = TestBlob(b"context".to_vec());

    let mut connection = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    let mut storage = SqliteStorageProvider::<JsonCodec>::new(&mut connection);
    storage.run_migrations().await.unwrap();

    let (tree_written, context_written) = tokio::join!(
        assert_send(storage.write_tree(&group_id, &tree)),
        assert_send(storage.write_context(&group_id, &group_context)),
    );
    tree_written.unwrap();
    context_written.unwrap();

    let (tree_read, context_read) = tokio::join!(
        storage.tree::<_, TestBlob>(&group_id),
        storage.group_context::<_, TestBlob>(&group_id),
    );
    assert_eq!(Some(tree), tree_read.unwrap());
    assert_eq!(Some(group_context), context_read.unwrap());
}
