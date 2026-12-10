//! # Preshared keys.

use std::borrow::Borrow;

use openmls_traits::storage::StorageProvider as StorageProviderTrait;
use serde::{Deserialize, Serialize};
use tls_codec::{Serialize as TlsSerializeTrait, VLBytes};

use super::*;
#[cfg(feature = "extensions-draft")]
use crate::component::ComponentId;
use crate::{
    group::{GroupEpoch, GroupId},
    schedule::psk::store::ResumptionPskStore,
    storage::{OpenMlsProvider, StorageProvider},
};

/// Resumption PSK usage.
///
/// ```c
/// // draft-ietf-mls-protocol-19
/// enum {
///   reserved(0),
///   application(1),
///   reinit(2),
///   branch(3),
///   (255)
/// } ResumptionPSKUsage;
/// ```
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Deserialize,
    Serialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
)]
#[repr(u8)]
pub enum ResumptionPskUsage {
    /// Application.
    Application = 1,
    /// Resumption PSK used for group reinitialization.
    ///
    /// Note: "Resumption PSKs with usage `reinit` MUST NOT be used in other contexts (than reinitialization)."
    Reinit = 2,
    /// Resumption PSK used for subgroup branching.
    ///
    /// Note: "Resumption PSKs with usage `branch` MUST NOT be used in other contexts (than subgroup branching)."
    Branch = 3,
}

/// External PSK.
#[derive(
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Clone,
    Hash,
    Deserialize,
    Serialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
)]
pub struct ExternalPsk {
    psk_id: VLBytes,
}

impl ExternalPsk {
    /// Create a new `ExternalPsk` from a PSK ID
    pub fn new(psk_id: Vec<u8>) -> Self {
        Self {
            psk_id: psk_id.into(),
        }
    }

    /// Return the PSK ID
    pub fn psk_id(&self) -> &[u8] {
        self.psk_id.as_slice()
    }
}

/// Contains the secret part of the PSK as well as the
/// public part that is used as a marker for injection into the key schedule.
#[derive(Serialize, Deserialize, TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize)]
pub(crate) struct PskBundle {
    secret: Secret,
}

/// Resumption PSK.
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    Serialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
    Hash,
)]
pub struct ResumptionPsk {
    pub(crate) usage: ResumptionPskUsage,
    pub(crate) psk_group_id: GroupId,
    pub(crate) psk_epoch: GroupEpoch,
}

impl ResumptionPsk {
    /// Create a new `ResumptionPsk`
    pub fn new(usage: ResumptionPskUsage, psk_group_id: GroupId, psk_epoch: GroupEpoch) -> Self {
        Self {
            usage,
            psk_group_id,
            psk_epoch,
        }
    }

    /// Return the usage
    pub fn usage(&self) -> ResumptionPskUsage {
        self.usage
    }

    /// Return the `GroupId`
    pub fn psk_group_id(&self) -> &GroupId {
        &self.psk_group_id
    }

    /// Return the `GroupEpoch`
    pub fn psk_epoch(&self) -> GroupEpoch {
        self.psk_epoch
    }
}

/// Application PSK according to the [draft-ietf-mls-extensions]
///
/// [draft-ietf-mls-protocol]: https://datatracker.ietf.org/doc/html/draft-ietf-mls-extensions-09#name-pre-shared-keys-psks
#[cfg(feature = "extensions-draft")]
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    Serialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
    Hash,
)]
pub struct ApplicationPsk {
    pub(crate) component_id: ComponentId,
    pub(crate) psk_id: VLBytes,
}

#[cfg(feature = "extensions-draft")]
impl ApplicationPsk {
    /// Create a new `ApplicationPsk`
    pub fn new(component_id: ComponentId, psk_id: VLBytes) -> Self {
        Self {
            component_id,
            psk_id,
        }
    }

    /// Return the `ComponentId`
    pub fn component_id(&self) -> ComponentId {
        self.component_id
    }

    /// Return the `psk_id`
    pub fn psk_id(&self) -> &[u8] {
        self.psk_id.as_slice()
    }
}

/// The different PSK types.
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    Serialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
    Hash,
)]
#[repr(u8)]
pub enum Psk {
    /// An external PSK provided by the application.
    #[tls_codec(discriminant = 1)]
    External(ExternalPsk),
    /// A resumption PSK derived from the MLS key schedule.
    #[tls_codec(discriminant = 2)]
    Resumption(ResumptionPsk),
    #[cfg(feature = "extensions-draft")]
    /// An application component PSK.
    #[tls_codec(discriminant = 3)]
    Application(ApplicationPsk),
}

/// ```c
/// // RFC 9420 and draft-ietf-mls-extensions-09
/// enum {
///   reserved(0),
///   external(1),
///   resumption(2),
///   // draft-ietf-mls-extensions-09
///   application(3),
///   (255)
/// } PSKType;
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PskType {
    /// An external PSK.
    External = 1,
    /// A resumption PSK.
    Resumption = 2,
    #[cfg(feature = "extensions-draft")]
    /// An application component PSK.
    Application = 3,
}

/// A `PreSharedKeyID` is used to uniquely identify the PSKs that get injected
/// in the key schedule.
///
/// ```c
/// // draft-ietf-mls-protocol-19
/// struct {
///   PSKType psktype;
///   select (PreSharedKeyID.psktype) {
///     case external:
///       opaque psk_id<V>;
///
///     case resumption:
///       ResumptionPSKUsage usage;
///       opaque psk_group_id<V>;
///       uint64 psk_epoch;
///   };
///   opaque psk_nonce<V>;
/// } PreSharedKeyID;
/// ```
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    Serialize,
    TlsDeserialize,
    TlsDeserializeBytes,
    TlsSerialize,
    TlsSize,
    Hash,
)]
pub struct PreSharedKeyId {
    pub(crate) psk: Psk,
    pub(crate) psk_nonce: VLBytes,
}

impl PreSharedKeyId {
    /// Construct a `PreSharedKeyID` with a random nonce.
    pub fn new(
        ciphersuite: Ciphersuite,
        crypto: &impl OpenMlsCrypto,
        psk: Psk,
    ) -> Result<Self, CryptoError> {
        let psk_nonce = crypto
            .random_vec(ciphersuite.hash_length())
            .map_err(|_| CryptoError::InsufficientRandomness)?
            .into();

        Ok(Self { psk, psk_nonce })
    }

    /// Construct an external `PreSharedKeyID`.
    pub fn external(psk_id: Vec<u8>, psk_nonce: Vec<u8>) -> Self {
        let psk = Psk::External(ExternalPsk::new(psk_id));

        Self {
            psk,
            psk_nonce: psk_nonce.into(),
        }
    }

    /// Construct a resumption `PreSharedKeyID`.
    pub fn resumption(
        usage: ResumptionPskUsage,
        psk_group_id: GroupId,
        psk_epoch: GroupEpoch,
        psk_nonce: Vec<u8>,
    ) -> Self {
        let psk = Psk::Resumption(ResumptionPsk::new(usage, psk_group_id, psk_epoch));

        Self {
            psk,
            psk_nonce: psk_nonce.into(),
        }
    }

    /// Construct an application `PreSharedKeyID`.
    #[cfg(feature = "extensions-draft")]
    pub fn application(component_id: ComponentId, psk_id: Vec<u8>, psk_nonce: Vec<u8>) -> Self {
        let psk = Psk::Application(ApplicationPsk::new(component_id, psk_id.into()));

        Self {
            psk,
            psk_nonce: psk_nonce.into(),
        }
    }

    /// Return the PSK.
    pub fn psk(&self) -> &Psk {
        &self.psk
    }

    /// Return the PSK nonce.
    pub fn psk_nonce(&self) -> &[u8] {
        self.psk_nonce.as_slice()
    }

    // ----- Key Store -----------------------------------------------------------------------------

    /// Save this `PreSharedKeyId` in the keystore.
    ///
    /// Note: The nonce is not saved as it must be unique for each time it's being applied.
    #[openmls_traits::maybe_async]
    pub async fn store<Provider: OpenMlsProvider>(
        &self,
        provider: &Provider,
        psk: &[u8],
    ) -> Result<(), PskError> {
        let psk_bundle = {
            let secret = Secret::from_slice(psk);

            PskBundle { secret }
        };

        provider
            .storage()
            .write_psk(&self.psk, &psk_bundle)
            .await
            .map_err(|_| PskError::Storage)
    }

    // ----- Validation ----------------------------------------------------------------------------

    /// Checks that the nonce is of length `KDF.Nh`
    ///
    /// ValSem401: The nonce of a PreSharedKeyID must have length KDF.Nh
    /// https://validation.openmls.tech/#valn0803
    pub(crate) fn validate_nonce(&self, ciphersuite: Ciphersuite) -> Result<(), PskError> {
        let expected_nonce_length = ciphersuite.hash_length();
        let got_nonce_length = self.psk_nonce().len();

        if expected_nonce_length != got_nonce_length {
            return Err(PskError::NonceLengthMismatch {
                expected: expected_nonce_length,
                got: got_nonce_length,
            });
        }
        Ok(())
    }

    /// Validates the list of PSKs in a Welcome message:
    ///
    /// * ValSem401 (https://validation.openmls.tech/#valn0803)
    /// * https://validation.openmls.tech/#valn1401 (2/2)
    pub(crate) fn validate_in_welcome(
        psk_ids: &[PreSharedKeyId],
        ciphersuite: Ciphersuite,
    ) -> Result<(), PskError> {
        let mut contained_resumption_usage: Option<ResumptionPskUsage> = None;
        for id in psk_ids {
            // ValSem401
            // https://validation.openmls.tech/#valn0803
            id.validate_nonce(ciphersuite)?;

            // https://validation.openmls.tech/#valn1401 (2/2)
            // If a PreSharedKeyID has type resumption with usage reinit or branch, verify that it is the only such PSK.
            match id.psk() {
                Psk::Resumption(resumption_psk) => match resumption_psk.usage {
                    ResumptionPskUsage::Application => {
                        return Err(PskError::UsageMismatch {
                            allowed: vec![ResumptionPskUsage::Reinit, ResumptionPskUsage::Branch],
                            got: resumption_psk.usage,
                        });
                    }
                    ResumptionPskUsage::Reinit | ResumptionPskUsage::Branch => {
                        if let Some(previous_usage) = contained_resumption_usage {
                            if previous_usage == resumption_psk.usage {
                                return Err(PskError::UsageDuplicate {
                                    usage: previous_usage,
                                });
                            } else {
                                return Err(PskError::UsageConflict {
                                    first: previous_usage,
                                    second: resumption_psk.usage,
                                });
                            }
                        } else {
                            contained_resumption_usage = Some(resumption_psk.usage);
                        };
                    }
                },
                Psk::External(_) => {}
                #[cfg(feature = "extensions-draft")]
                Psk::Application(_) => {}
            };
        }
        Ok(())
    }
}

#[cfg(test)]
impl PreSharedKeyId {
    pub(crate) fn new_with_nonce(psk: Psk, psk_nonce: Vec<u8>) -> Self {
        Self {
            psk,
            psk_nonce: psk_nonce.into(),
        }
    }
}

/// `PskLabel` is used in the final concatentation of PSKs before they are
/// injected in the key schedule.
///
/// ```c
/// // draft-ietf-mls-protocol-19
/// struct {
///     PreSharedKeyID id;
///     uint16 index;
///     uint16 count;
/// } PSKLabel;
/// ```
#[derive(TlsSerialize, TlsSize)]
pub(crate) struct PskLabel<'a> {
    pub(crate) id: &'a PreSharedKeyId,
    pub(crate) index: u16,
    pub(crate) count: u16,
}

impl<'a> PskLabel<'a> {
    /// Create a new `PskLabel`
    fn new(id: &'a PreSharedKeyId, index: u16, count: u16) -> Self {
        Self { id, index, count }
    }
}

/// This contains the `psk-secret` calculated from the PSKs contained in a
/// Commit or a PreSharedKey proposal.
#[derive(Clone)]
pub struct PskSecret {
    secret: Secret,
}

impl PskSecret {
    /// Create a new `PskSecret` from PSK IDs and PSKs
    ///
    /// ```text
    /// psk_extracted_[i] = KDF.Extract(0, psk_[i])
    /// psk_input_[i] = ExpandWithLabel(psk_extracted_[i], "derived psk", PSKLabel, KDF.Nh)
    ///
    /// psk_secret_[0] = 0
    /// psk_secret_[i] = KDF.Extract(psk_input[i-1], psk_secret_[i-1])
    /// psk_secret     = psk_secret[n]
    /// ```
    pub(crate) fn new(
        crypto: &impl OpenMlsCrypto,
        ciphersuite: Ciphersuite,
        psks: Vec<(impl Borrow<PreSharedKeyId>, Secret)>,
    ) -> Result<Self, PskError> {
        // Check that we don't have too many PSKs
        let num_psks = u16::try_from(psks.len()).map_err(|_| PskError::TooManyKeys)?;

        // Following comments are from `draft-ietf-mls-protocol-19`.
        //
        // psk_secret_[0] = 0
        let mut psk_secret = Secret::zero(ciphersuite);

        for (index, (psk_id, psk)) in psks.into_iter().enumerate() {
            // psk_extracted_[i] = KDF.Extract(0, psk_[i])
            let psk_extracted = {
                let zero_secret = Secret::zero(ciphersuite);
                zero_secret
                    .hkdf_extract(crypto, ciphersuite, &psk)
                    .map_err(LibraryError::unexpected_crypto_error)?
            };

            // psk_input_[i] = ExpandWithLabel( psk_extracted_[i], "derived psk", PSKLabel, KDF.Nh)
            let psk_input = {
                let psk_label = PskLabel::new(psk_id.borrow(), index as u16, num_psks)
                    .tls_serialize_detached()
                    .map_err(LibraryError::missing_bound_check)?;

                psk_extracted
                    .kdf_expand_label(
                        crypto,
                        ciphersuite,
                        "derived psk",
                        &psk_label,
                        ciphersuite.hash_length(),
                    )
                    .map_err(LibraryError::unexpected_crypto_error)?
            };

            // psk_secret_[i] = KDF.Extract(psk_input_[i-1], psk_secret_[i-1])
            psk_secret = psk_input
                .hkdf_extract(crypto, ciphersuite, &psk_secret)
                .map_err(LibraryError::unexpected_crypto_error)?;
        }

        Ok(Self { secret: psk_secret })
    }

    /// Return the inner secret
    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }

    #[cfg(any(feature = "test-utils", feature = "crypto-debug", test))]
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.secret.as_slice()
    }
}

#[cfg(any(feature = "test-utils", test))]
impl From<Secret> for PskSecret {
    fn from(secret: Secret) -> Self {
        Self { secret }
    }
}

/// Load PSKs from storage and arguments
///
/// # Arguments
///
/// * `storage` - Storage provider to fetch `External` PSKs from
/// * `resumption_psk_store` - past application resumption PSKs of this group
/// * `group_id` - application resumption PSKs must match this `psk_group_id`.
///   If `None`, no resumption PSKs of usage `application` are allowed.
/// * `foreign_resumption_psk` - resumption PSK of usage `reinit` or `branch` from predecessor/parent group
/// * `psk_ids` - IDs to load
#[openmls_traits::maybe_async]
pub(crate) async fn load_psks<'p, Storage: StorageProvider>(
    storage: &Storage,
    resumption_psk_store: &ResumptionPskStore,
    group_id: Option<&GroupId>,
    foreign_resumption_psk: Option<(&PreSharedKeyId, ResumptionPskSecret)>,
    psk_ids: &'p [PreSharedKeyId],
) -> Result<Vec<(&'p PreSharedKeyId, Secret)>, PskError> {
    let mut psk_bundles = Vec::new();
    let mut foreign_resumption_psk = foreign_resumption_psk;

    for psk_id in psk_ids.iter() {
        log_crypto!(trace, "PSK store {:?}", resumption_psk_store);

        match &psk_id.psk {
            Psk::Resumption(resumption) => {
                let psk_secret = match resumption.usage() {
                    // Application PSKs are looked up by their own epoch.
                    ResumptionPskUsage::Application => {
                        let Some(group_id) = group_id else {
                            // If the group ID is not yet known (i.e. when processing a Welcome),
                            // usage Application cannot be used.
                            return Err(PskError::NotAllowed);
                        };
                        if &resumption.psk_group_id != group_id {
                            // The Application resumption PSK does not refer to this group.
                            return Err(PskError::DifferentGroupId {
                                expected: group_id.clone(),
                                got: resumption.psk_group_id.clone(),
                            });
                        }
                        if let Some(psk_bundle) = resumption_psk_store.get(resumption.psk_epoch()) {
                            (psk_id, psk_bundle.secret.clone())
                        } else {
                            // The Application resumption PSK either points to a future epoch or is already evicted.
                            return Err(PskError::KeyNotFound);
                        }
                    }
                    // The branch and reinit PSK is not in this group's resumption store: it
                    // comes from the parent or predecessor group.
                    ResumptionPskUsage::Branch | ResumptionPskUsage::Reinit => {
                        match foreign_resumption_psk.take() {
                            Some((foreign_psk_id, foreign_psk_secret))
                                if foreign_psk_id == psk_id =>
                            {
                                (psk_id, foreign_psk_secret.secret)
                            }
                            _ => return Err(PskError::KeyNotFound),
                        }
                    }
                };
                psk_bundles.push(psk_secret);
            }
            Psk::External(_) => {
                let psk_bundle: Option<PskBundle> = storage
                    .psk(psk_id.psk())
                    .await
                    .map_err(|_| PskError::KeyNotFound)?;
                if let Some(psk_bundle) = psk_bundle {
                    psk_bundles.push((psk_id, psk_bundle.secret));
                } else {
                    return Err(PskError::KeyNotFound);
                }
            }
            #[cfg(feature = "extensions-draft")]
            Psk::Application(_) => {
                let psk_bundle: Option<PskBundle> = storage
                    .psk(psk_id.psk())
                    .await
                    .map_err(|_| PskError::KeyNotFound)?;
                if let Some(psk_bundle) = psk_bundle {
                    psk_bundles.push((psk_id, psk_bundle.secret));
                } else {
                    return Err(PskError::KeyNotFound);
                }
            }
        }
    }

    Ok(psk_bundles)
}

/// This module contains a store that can hold a rollover list of resumption PSKs.
pub mod store {
    use serde::{Deserialize, Serialize};

    use crate::{group::GroupEpoch, schedule::ResumptionPskSecret};

    /// Resumption PSK store.
    ///
    /// This is where the resumption PSKs are kept in a rollover list.
    //
    // `max_number_of_secrets` and `cursor` are serialized through the
    // `usize_as_u64` adapter so bytes are portable between 32-bit
    // (`wasm32`) and 64-bit hosts. Neither value feeds into key derivation —
    // `cursor` is a ring-buffer index and `max_number_of_secrets` is the
    // cap — so the only correctness requirement is that they round-trip.
    #[derive(Debug, Serialize, Deserialize)]
    #[cfg_attr(any(test, feature = "test-utils"), derive(Clone, PartialEq))]
    pub(crate) struct ResumptionPskStore {
        #[serde(with = "crate::utils::usize_as_u64")]
        max_number_of_secrets: usize,
        resumption_psk: Vec<(GroupEpoch, ResumptionPskSecret)>,
        #[serde(with = "crate::utils::usize_as_u64")]
        cursor: usize,
    }

    impl ResumptionPskStore {
        /// Creates a new store with a given maximum size of `number_of_secrets`.
        pub(crate) fn new(max_number_of_secrets: usize) -> Self {
            Self {
                max_number_of_secrets,
                resumption_psk: vec![],
                cursor: 0,
            }
        }

        /// Adds a new entry to the store.
        pub(crate) fn add(&mut self, epoch: GroupEpoch, resumption_psk: ResumptionPskSecret) {
            if self.max_number_of_secrets == 0 {
                return;
            }
            let item = (epoch, resumption_psk);
            if self.resumption_psk.len() < self.max_number_of_secrets {
                self.resumption_psk.push(item);
                self.cursor += 1;
            } else {
                self.cursor %= self.resumption_psk.len();
                self.resumption_psk[self.cursor] = item;
                self.cursor += 1;
            }
        }

        /// Searches an entry for a given epoch number and if found, returns the
        /// corresponding resumption psk.
        pub(crate) fn get(&self, epoch: GroupEpoch) -> Option<&ResumptionPskSecret> {
            self.resumption_psk
                .iter()
                .find(|&(e, _s)| e == &epoch)
                .map(|(_e, s)| s)
        }
    }

    #[cfg(test)]
    impl ResumptionPskStore {
        pub(crate) fn cursor(&self) -> usize {
            self.cursor
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::ciphersuite::Secret;

        fn secret_for(epoch: u64) -> ResumptionPskSecret {
            ResumptionPskSecret {
                secret: Secret::from_slice(&epoch.to_be_bytes()),
            }
        }

        // Regression test for #2227: for a store of capacity N, the first
        // N-1 overflow calls each evicted the wrong (too-new) entry while
        // the true-oldest entry survived; only the N-th overflow call
        // evicted the true oldest, after which rotation happened to be
        // correct. Verify strict oldest-first eviction from the very first
        // overflow, for a range of capacities.
        #[test]
        fn overflow_evicts_oldest_first_from_the_start() {
            for capacity in 1..=5 {
                let mut store = ResumptionPskStore::new(capacity);

                // Fill to capacity with epochs 0..capacity.
                for epoch in 0..capacity as u64 {
                    store.add(epoch.into(), secret_for(epoch));
                }

                // Each subsequent overflow must evict exactly the oldest
                // still-held entry and nothing else.
                for k in 0..capacity as u64 {
                    let new_epoch = capacity as u64 + k;
                    let oldest_epoch = k;

                    store.add(new_epoch.into(), secret_for(new_epoch));

                    assert!(
                        store.get(oldest_epoch.into()).is_none(),
                        "capacity {capacity}: oldest entry (epoch {oldest_epoch}) should have been evicted after adding epoch {new_epoch}"
                    );
                    assert!(
                        store.get(new_epoch.into()).is_some(),
                        "capacity {capacity}: newly added entry (epoch {new_epoch}) should be present"
                    );
                    // Every entry strictly newer than the one just evicted,
                    // and older than the one just inserted, must still be
                    // present -- i.e. this overflow evicted only the oldest.
                    for still_held in (oldest_epoch + 1)..new_epoch {
                        assert!(
                            store.get(still_held.into()).is_some(),
                            "capacity {capacity}: epoch {still_held} should still be present after adding epoch {new_epoch}"
                        );
                    }
                }
            }
        }
    }
}
