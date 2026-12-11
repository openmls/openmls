use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::storage::{traits, Entity, Key, StorageProvider, CURRENT_VERSION};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

#[derive(Default)]
struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

type Storage = SqliteStorageProvider<JsonCodec, Connection>;

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
struct TestGroupId(Vec<u8>);
impl traits::GroupId<CURRENT_VERSION> for TestGroupId {}
impl Key<CURRENT_VERSION> for TestGroupId {}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
struct TestEpochKey(u64);
impl traits::EpochKey<CURRENT_VERSION> for TestEpochKey {}
impl Key<CURRENT_VERSION> for TestEpochKey {}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
struct TestHpkeKeyPair(Vec<u8>);
impl traits::HpkeKeyPair<CURRENT_VERSION> for TestHpkeKeyPair {}
impl Entity<CURRENT_VERSION> for TestHpkeKeyPair {}

const EPOCHS: [u64; 3] = [1, 2, 7];
const LEAF_INDICES: [u32; 2] = [0, 5];

fn write_key_pairs(storage: &Storage, group_id: &TestGroupId) {
    for epoch in EPOCHS {
        for leaf_index in LEAF_INDICES {
            storage
                .write_encryption_epoch_key_pairs(
                    group_id,
                    &TestEpochKey(epoch),
                    leaf_index,
                    &[TestHpkeKeyPair(vec![1, 2, 3])],
                )
                .unwrap();
        }
    }
}

fn stored_key_pair_count(storage: &Storage, group_id: &TestGroupId) -> usize {
    let mut count = 0;
    for epoch in EPOCHS {
        for leaf_index in LEAF_INDICES {
            let key_pairs: Vec<TestHpkeKeyPair> = storage
                .encryption_epoch_key_pairs(group_id, &TestEpochKey(epoch), leaf_index)
                .unwrap();
            count += key_pairs.len();
        }
    }
    count
}

#[test]
fn delete_all_epoch_key_pairs_of_one_group() {
    let connection = Connection::open_in_memory().unwrap();
    let mut storage = Storage::new(connection);
    storage.run_migrations().unwrap();
    let group_id = TestGroupId(b"group".to_vec());
    let other_group_id = TestGroupId(b"group-other".to_vec());
    write_key_pairs(&storage, &group_id);
    write_key_pairs(&storage, &other_group_id);

    storage
        .delete_all_encryption_epoch_key_pairs(&group_id)
        .unwrap();

    assert_eq!(stored_key_pair_count(&storage, &group_id), 0);
    assert_eq!(
        stored_key_pair_count(&storage, &other_group_id),
        EPOCHS.len() * LEAF_INDICES.len()
    );
}
