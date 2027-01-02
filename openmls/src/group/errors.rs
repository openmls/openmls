//! # MLS group errors
//!
//! This module contains errors that originate at lower levels and are partially re-exported in errors thrown by functions of the `MlsGroup` API.

use openmls_traits::types::Ciphersuite;
use thiserror::Error;

#[cfg(feature = "extensions-draft")]
use super::public_group::errors::ApplyAppDataUpdateError;

pub use super::mls_group::errors::*;
use super::public_group::errors::CreationFromExternalError;
#[cfg(feature = "virtual-clients-draft")]
use crate::schedule::psk::ResumptionPsk;
use crate::{
    ciphersuite::signable::SignatureError,
    error::LibraryError,
    extensions::errors::{ExtensionError, InvalidExtensionError},
    framing::errors::MessageDecryptionError,
    group::commit_builder::external_commits::ExternalCommitBuilderError,
    key_packages::errors::{KeyPackageExtensionSupportError, KeyPackageVerifyError},
    messages::{group_info::GroupInfoError, GroupSecretsError},
    prelude::ExtensionType,
    schedule::{
        errors::{KeyScheduleError, PskError},
        PreSharedKeyId,
    },
    treesync::errors::*,
};

#[cfg(doc)]
use crate::{group::GroupId, treesync::LeafNodeParameters};

/// Welcome error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum WelcomeError<StorageError> {
    /// See [`GroupSecretsError`] for more details.
    #[error(transparent)]
    GroupSecrets(#[from] GroupSecretsError),
    /// Private part of `init_key` not found in key store.
    #[error("Private part of `init_key` not found in key store.")]
    PrivateInitKeyNotFound,
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Ciphersuites in Welcome and key package bundle don't match.
    #[error("Ciphersuites in Welcome and key package bundle don't match.")]
    CiphersuiteMismatch,
    /// See [`GroupInfoError`] for more details.
    #[error(transparent)]
    GroupInfo(#[from] GroupInfoError),
    /// No joiner secret found in the Welcome message.
    #[error("No joiner secret found in the Welcome message.")]
    JoinerSecretNotFound,
    /// No ratchet tree available to build initial tree after receiving a Welcome message.
    #[error("No ratchet tree available to build initial tree after receiving a Welcome message.")]
    MissingRatchetTree,
    /// The computed confirmation tag does not match the expected one.
    #[error("The computed confirmation tag does not match the expected one.")]
    ConfirmationTagMismatch,
    /// The signature on the GroupInfo is not valid.
    #[error("The signature on the GroupInfo is not valid.")]
    InvalidGroupInfoSignature,
    /// We don't support the version of the group we are trying to join.
    #[error("We don't support the version of the group we are trying to join.")]
    UnsupportedMlsVersion,
    /// We don't support all capabilities of the group.
    #[error("We don't support all capabilities of the group.")]
    UnsupportedCapability,
    /// The crypto provider doesn't support the ciphersuite of the group we are trying to join.
    #[error("Ciphersuite {0:?} of the group we are trying to join is not supported by the crypto provider.")]
    UnsupportedCiphersuite(Ciphersuite),
    /// Sender not found in tree.
    #[error("Sender not found in tree.")]
    UnknownSender,
    /// The provided message is not a Welcome message.
    #[error("Not a Welcome message.")]
    NotAWelcomeMessage,
    /// Malformed Welcome message.
    #[error("Malformed Welcome message.")]
    MalformedWelcomeMessage,
    /// Could not decrypt the Welcome message.
    #[error("Could not decrypt the Welcome message.")]
    UnableToDecrypt,
    /// Unsupported extensions found in the GroupContext or KeyPackage of another member.
    #[error("Unsupported extensions found in the GroupContext or KeyPackage of another member.")]
    UnsupportedExtensions,
    /// See [`PskError`] for more details.
    #[error(transparent)]
    Psk(#[from] PskError),
    /// No matching encryption key was found in the key store.
    #[error("No matching encryption key was found in the key store.")]
    NoMatchingEncryptionKey,
    /// No matching key package was found in the key store.
    #[error("No matching key package was found in the key store.")]
    NoMatchingKeyPackage,
    /// This error indicates the public tree is invalid. See [`PublicTreeError`] for more details.
    #[error(transparent)]
    PublicTreeError(#[from] PublicTreeError),
    /// This error indicates the public tree is invalid. See
    /// [`CreationFromExternalError`] for more details.
    #[error(transparent)]
    PublicGroupError(#[from] CreationFromExternalError<StorageError>),
    /// This error indicates the leaf node is invalid. See [`LeafNodeValidationError`] for more details.
    #[error(transparent)]
    LeafNodeValidation(#[from] LeafNodeValidationError),
    /// This error indicates that an error occurred while reading or writing from/to storage.
    #[error("An error occurred when querying storage")]
    StorageError(StorageError),
    /// A group with this [`GroupId`] already exists.
    #[error("A group with this [`GroupId`] already exists.")]
    GroupAlreadyExists,
    /// A virtual-clients error occurred while deriving or validating the
    /// virtual client's join material.
    #[cfg(feature = "virtual-clients-draft")]
    #[error(transparent)]
    VirtualClientsError(#[from] crate::components::vc_derivation_info::VirtualClientsError),
    /// The joined group is an emulation group, and registering the derivation
    /// epoch of the Welcome's output epoch failed.
    #[cfg(feature = "virtual-clients-draft")]
    #[error(transparent)]
    RegisterVcDerivationEpoch(#[from] crate::group::RegisterVcDerivationEpochError<StorageError>),
    /// This error indicates that computing the key schedule failed
    #[error(transparent)]
    KeySchedule(#[from] KeyScheduleError),
    /// The subgroup's protocol version or ciphersuite does not match the parent
    /// group (RFC 9420 §11.3).
    #[error("The subgroup's protocol version or ciphersuite does not match the parent group.")]
    SubgroupParameterMismatch,
    /// The subgroup is not at epoch 1, as required for a branched subgroup
    /// (RFC 9420 §11.3).
    #[error("The subgroup is not at epoch 1.")]
    SubgroupEpochInvalid,
    /// A member of the subgroup does not match any member of the parent group
    /// (RFC 9420 §11.3).
    #[error("A member of the subgroup does not match any member of the parent group.")]
    SubgroupLeafMismatch,
    /// The parent group or epoch referenced by the subgroup's branch PSK does not
    /// match the provided parent group information (RFC 9420 §11.3).
    #[error("The subgroup's branch PSK does not reference the provided parent group/epoch.")]
    SubgroupParentMismatch,
    /// The successor group's parameters (group id, protocol version, ciphersuite
    /// or extensions) do not match the ReInit proposal (RFC 9420 §11.2).
    #[error("The successor group's parameters do not match the ReInit proposal.")]
    ReInitParameterMismatch,
    /// The successor group is not at epoch 1, as required for reinitialization
    /// (RFC 9420 §11.2).
    #[error("The successor group is not at epoch 1.")]
    ReInitEpochInvalid,
    /// Members of the successor group do not match those of the old
    /// group (RFC 9420 §11.2).
    #[error("Members of the successor group do not match those of the old group.")]
    ReInitLeafMismatch,
    /// The old group or epoch referenced by the reinit PSK does not
    /// match the provided predecessor reinit group information (RFC 9420 §11.2).
    #[error("The group's reinit PSK does not reference the provided predecessor group/epoch.")]
    ReInitPredecessorMismatch,
}

/// External Commit error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum ExternalCommitError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// No ratchet tree available to build initial tree.
    #[error("No ratchet tree available to build initial tree.")]
    MissingRatchetTree,
    /// No external_pub extension available to join group by external commit.
    #[error("No external_pub extension available to join group by external commit.")]
    MissingExternalPub,
    /// We don't support the ciphersuite of the group we are trying to join.
    #[error("Ciphersuite {0:?} of the group we are trying to join is not supported by the crypto provider.")]
    UnsupportedCiphersuite(Ciphersuite),
    /// Sender not found in tree.
    #[error("Sender not found in tree.")]
    UnknownSender,
    /// The signature over the given group info is invalid.
    #[error("The signature over the given group info is invalid.")]
    InvalidGroupInfoSignature,
    /// Error creating external commit.
    #[error("Error creating external commit.")]
    CommitError(#[from] CreateCommitError),
    /// This error indicates the public tree is invalid. See
    /// [`CreationFromExternalError`] for more details.
    #[error(transparent)]
    PublicGroupError(#[from] CreationFromExternalError<StorageError>),
    /// Credential is missing from external commit.
    #[error("Credential is missing from external commit.")]
    MissingCredential,
    /// An erorr occurred when writing group to storage
    #[error("An error occurred when writing group to storage.")]
    StorageError(StorageError),
}

impl<StorageError> From<ExternalCommitBuilderError<StorageError>>
    for ExternalCommitError<StorageError>
{
    fn from(error: ExternalCommitBuilderError<StorageError>) -> Self {
        match error {
            ExternalCommitBuilderError::LibraryError(library_error) => {
                ExternalCommitError::LibraryError(library_error)
            }
            ExternalCommitBuilderError::MissingRatchetTree => {
                ExternalCommitError::MissingRatchetTree
            }
            ExternalCommitBuilderError::MissingExternalPub => {
                ExternalCommitError::MissingExternalPub
            }
            ExternalCommitBuilderError::UnsupportedCiphersuite(ciphersuite) => {
                ExternalCommitError::UnsupportedCiphersuite(ciphersuite)
            }
            ExternalCommitBuilderError::PublicGroupError(creation_from_external_error) => {
                ExternalCommitError::PublicGroupError(creation_from_external_error)
            }
            ExternalCommitBuilderError::StorageError(error) => {
                ExternalCommitError::StorageError(error)
            }
            // These should not happen since `join_by_external_commit` doesn't
            // take proposals as input.
            ExternalCommitBuilderError::InvalidProposal(e) => {
                log::error!("Error validating proposal in external commit: {e}");
                ExternalCommitError::LibraryError(LibraryError::custom(
                    "Error creating external commit",
                ))
            }
            // `join_by_external_commit` doesn't set Safe AAD items.
            #[cfg(feature = "extensions-draft")]
            ExternalCommitBuilderError::UnexpectedSafeAad => ExternalCommitError::LibraryError(
                LibraryError::custom("Unexpected Safe AAD in external commit"),
            ),
        }
    }
}

/// Error joining a higher-level group as a virtual client's sibling emulator
/// by processing another sibling's external commit
/// ([`VcExternalCommitJoinBuilder`]).
///
/// [`VcExternalCommitJoinBuilder`]: crate::group::VcExternalCommitJoinBuilder
#[cfg(feature = "virtual-clients-draft")]
#[derive(Error, Debug)]
pub enum VcExternalCommitJoinError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// No ratchet tree available to build the prior-epoch public group.
    #[error("No ratchet tree available to build the prior-epoch public group.")]
    MissingRatchetTree,
    /// The prior-epoch public tree is invalid. See [`CreationFromExternalError`].
    #[error(transparent)]
    PublicGroupError(#[from] CreationFromExternalError<StorageError>),
    /// The external commit could not be parsed or verified.
    #[error(transparent)]
    ProcessMessageError(#[from] ProcessMessageError<StorageError>),
    /// Staging the external commit failed.
    #[error(transparent)]
    StageCommitError(#[from] StageCommitError),
    /// Merging the external commit failed.
    #[error(transparent)]
    MergeCommitError(#[from] MergeCommitError<StorageError>),
    /// The message is not an external commit (`Sender::NewMemberCommit` with a
    /// Commit body).
    #[error("The message is not an external commit.")]
    NotAnExternalCommit,
    /// The external commit's leaf carries no virtual-clients derivation info,
    /// so a sibling cannot reconstruct the joining state from it.
    #[error("The external commit carries no virtual-clients derivation info.")]
    MissingDerivationInfo,
    /// The derivation info references a different derivation epoch than the one
    /// supplied.
    #[error("The external commit references a different derivation epoch.")]
    EpochIdMismatch,
    /// A virtual-clients processing error occurred.
    #[error(transparent)]
    VirtualClientsError(#[from] crate::components::vc_derivation_info::VirtualClientsError),
    /// An error occurred when writing the group to storage.
    #[error("An error occurred when writing the group to storage.")]
    StorageError(StorageError),
}

/// Error bootstrapping a virtual client's sibling emulator into a higher-level
/// group the virtual client created, by processing the creator's initial group
/// creation material ([`MlsGroup::vc_join_at_creation`]).
///
/// [`MlsGroup::vc_join_at_creation`]: crate::group::MlsGroup::vc_join_at_creation
#[cfg(feature = "virtual-clients-draft")]
#[derive(Error, Debug)]
pub enum VcGroupCreationJoinError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// No ratchet tree available to build the created group's public tree.
    #[error("No ratchet tree available to build the created group's public tree.")]
    MissingRatchetTree,
    /// The created group's public tree is invalid. See
    /// [`CreationFromExternalError`].
    #[error(transparent)]
    PublicGroupError(#[from] CreationFromExternalError<StorageError>),
    /// The ratchet tree does not consist of exactly the creator's leaf.
    #[error("The ratchet tree does not consist of exactly the creator's leaf.")]
    NotASingleLeafTree,
    /// The creator leaf carries no virtual-clients derivation info.
    #[error("The creator leaf carries no virtual-clients derivation info.")]
    MissingDerivationInfo,
    /// The derivation info references a different derivation epoch than the one
    /// supplied.
    #[error("The creator leaf references a different derivation epoch.")]
    EpochIdMismatch,
    /// The creator leaf is not `key_package`-sourced, so it is not a virtual
    /// client's group-creation leaf.
    #[error("The creator leaf is not key_package-sourced.")]
    CreatorLeafNotKeyPackageSourced,
    /// The leaf key material derived from the operation secret does not match
    /// the creator leaf, so this is not a genuine sibling-created group.
    #[error("The derived leaf key material does not match the creator leaf.")]
    LeafKeyMismatch,
    /// The GroupInfo could not be verified against the reconstructed epoch
    /// state, so the reconstruction did not reproduce the creator's secrets.
    #[error("The GroupInfo could not be verified against the reconstructed epoch state.")]
    ConfirmationTagMismatch,
    /// A virtual-clients processing error occurred.
    #[error(transparent)]
    VirtualClientsError(#[from] crate::components::vc_derivation_info::VirtualClientsError),
    /// An error occurred when writing the group to storage.
    #[error("An error occurred when writing the group to storage.")]
    StorageError(StorageError),
}

impl<StorageError> From<ExternalCommitBuilderFinalizeError<StorageError>>
    for ExternalCommitError<StorageError>
{
    fn from(error: ExternalCommitBuilderFinalizeError<StorageError>) -> Self {
        match error {
            ExternalCommitBuilderFinalizeError::LibraryError(library_error) => {
                ExternalCommitError::LibraryError(library_error)
            }
            ExternalCommitBuilderFinalizeError::StorageError(error) => {
                ExternalCommitError::StorageError(error)
            }
            ExternalCommitBuilderFinalizeError::MergeCommitError(e) => {
                log::error!("Error merging external commit: {e}");
                // This shouldn't happen, since we merge our own external
                // commit.
                ExternalCommitError::LibraryError(LibraryError::custom(
                    "Error merging external commit",
                ))
            }
        }
    }
}

/// Stage Commit error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum StageCommitError {
    /// Virtual clients error.
    #[cfg(feature = "virtual-clients-draft")]
    #[error(transparent)]
    VirtualClientsError(#[from] crate::components::vc_derivation_info::VirtualClientsError),
    /// The commit's virtual-clients Safe AAD item, or the Safe AAD carrying it,
    /// did not parse. The item decides whether the commit's output epoch is a
    /// derivation epoch, so an emulation group cannot fall back to a guess.
    /// Groups that are not emulation groups never read the item.
    #[cfg(feature = "virtual-clients-draft")]
    #[error("The commit's virtual-clients Safe AAD item did not parse: {0}")]
    MalformedVcCommitData(String),
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// The epoch of the group context and PublicMessage didn't match.
    #[error("The epoch of the group context and PublicMessage didn't match.")]
    EpochMismatch,
    /// The Commit was created by this client but does not match the pending commit.
    #[error("The Commit was created by this client but does not match the pending commit.")]
    OwnCommitMismatch,
    /// stage_commit was called with an PublicMessage that is not a Commit.
    #[error("stage_commit was called with an PublicMessage that is not a Commit.")]
    WrongPlaintextContentType,
    /// Unable to verify the leaf node signature.
    #[error("Unable to verify the leaf node signature.")]
    PathLeafNodeVerificationFailure,
    /// Unable to determine commit path.
    #[error("Unable to determine commit path.")]
    RequiredPathNotFound,
    /// The confirmation Tag is missing.
    #[error("The confirmation Tag is missing.")]
    ConfirmationTagMissing,
    /// The confirmation tag is invalid.
    #[error("The confirmation tag is invalid.")]
    ConfirmationTagMismatch,
    /// The committer can't remove themselves.
    #[error("The committer can't remove themselves.")]
    AttemptedSelfRemoval,
    /// The proposal queue is missing a proposal for the commit.
    #[error("The proposal queue is missing a proposal for the commit.")]
    MissingProposal,
    /// Missing own key to apply proposal.
    #[error("Missing own key to apply proposal.")]
    OwnKeyNotFound,
    /// External Committer used the wrong index.
    #[error("External Committer used the wrong index.")]
    InconsistentSenderIndex,
    /// The sender is of type external, which is not valid.
    #[error("The sender is of type external, which is not valid.")]
    SenderTypeExternal,
    /// The sender is of type `NewMemberProposal`, which is not valid.
    #[error("The sender is of type NewMemberProposal, which is not valid.")]
    SenderTypeNewMemberProposal,
    /// Too many new members: the tree is full.
    #[error("Too many new members: the tree is full.")]
    TooManyNewMembers,
    /// See [`ProposalValidationError`] for more details.
    #[error(transparent)]
    ProposalValidationError(#[from] ProposalValidationError),
    /// See [`PskError`] for more details.
    #[error(transparent)]
    PskError(#[from] PskError),
    /// See [`ExternalCommitValidationError`] for more details.
    #[error(transparent)]
    ExternalCommitValidation(#[from] ExternalCommitValidationError),
    /// See [`ApplyUpdatePathError`] for more details.
    #[error(transparent)]
    UpdatePathError(#[from] ApplyUpdatePathError),
    /// Missing decryption key.
    #[error("Missing decryption key.")]
    MissingDecryptionKey,
    /// See [`UpdatePathError`] for more details.
    #[error(transparent)]
    VerifiedUpdatePathError(#[from] UpdatePathError),
    /// See [`GroupContextExtensionsProposalValidationError`] for more details.
    #[error(transparent)]
    GroupContextExtensionsProposalValidationError(
        #[from] GroupContextExtensionsProposalValidationError,
    ),
    #[cfg(feature = "extensions-draft")]
    /// See [`AppDataUpdateValidationError`] for more details.
    #[error(transparent)]
    AppDataUpdateValidationError(#[from] AppDataUpdateValidationError),
    /// See [`LeafNodeValidationError`] for more details.
    #[error(transparent)]
    LeafNodeValidation(#[from] LeafNodeValidationError),
    /// See [`ApplyAppDataUpdateError`] for more details.
    #[cfg(feature = "extensions-draft")]
    #[error(transparent)]
    ApplyAppDataUpdateError(#[from] ApplyAppDataUpdateError),
    /// Duplicate PSK Proposal.
    #[error("Duplicate PSK proposal with PSK ID {0:?}.")]
    DuplicatePskId(PreSharedKeyId),
    /// The commit's reinit PSK refers to a different old group or epoch than
    /// the [`ReInitInfo`](crate::group::ReInitInfo) set with
    /// [`MlsGroup::set_reinit_info`](crate::group::MlsGroup::set_reinit_info).
    #[cfg(feature = "virtual-clients-draft")]
    #[error("The commit's reinit PSK {got:?} differs from the ReInitInfo's {expected:?}.")]
    ReInitPskMismatch {
        /// The reinit PSK the ReInitInfo describes.
        expected: ResumptionPsk,
        /// The reinit PSK the commit carries.
        got: ResumptionPsk,
    },
    /// A [`ReInitInfo`](crate::group::ReInitInfo) was set with
    /// [`MlsGroup::set_reinit_info`](crate::group::MlsGroup::set_reinit_info),
    /// but the commit carries no PSK of usage `Reinit`.
    #[cfg(feature = "virtual-clients-draft")]
    #[error("The commit carries no reinit PSK, but a ReInitInfo is set.")]
    ReInitPskMissing,
    /// A sibling's commit through the shared leaf carries a PSK of usage
    /// `Reinit`, but no [`ReInitInfo`](crate::group::ReInitInfo) was set with
    /// [`MlsGroup::set_reinit_info`](crate::group::MlsGroup::set_reinit_info).
    #[cfg(feature = "virtual-clients-draft")]
    #[error("The sibling's commit carries a reinit PSK, but no ReInitInfo is set.")]
    ReInitInfoMissing,
}

/// Create commit error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum CreateCommitError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Virtual-clients error.
    #[cfg(feature = "virtual-clients-draft")]
    #[error(transparent)]
    VirtualClientsError(#[from] crate::components::vc_derivation_info::VirtualClientsError),
    /// See [`VcCommitDataError`](crate::components::vc_commit_data::VcCommitDataError)
    /// for more details.
    #[cfg(feature = "virtual-clients-draft")]
    #[error(transparent)]
    VcCommitData(#[from] crate::components::vc_commit_data::VcCommitDataError),
    /// A new derivation epoch was requested, but the group's GroupContext does
    /// not require Safe AAD framing, so the commit cannot carry the marker.
    #[cfg(feature = "virtual-clients-draft")]
    #[error("A new derivation epoch requires the group to use Safe AAD framing.")]
    NewDerivationEpochWithoutSafeAad,
    /// A new derivation epoch was requested in a group that is not configured
    /// as an emulation group. The sender would broadcast the marker without
    /// registering the epoch itself, desynchronizing the emulator clients.
    #[cfg(feature = "virtual-clients-draft")]
    #[error("A new derivation epoch can only be requested in an emulation group.")]
    NewDerivationEpochOutsideEmulationGroup,
    /// Missing own key to apply proposal.
    #[error("Missing own key to apply proposal.")]
    OwnKeyNotFound,
    /// The Commit tried to remove self from the group. This is not possible.
    #[error("The Commit tried to remove self from the group. This is not possible.")]
    CannotRemoveSelf,
    /// The proposal queue is missing a proposal for the commit.
    #[error("The proposal queue is missing a proposal for the commit.")]
    MissingProposal,
    /// A proposal has the wrong sender type.
    #[error("A proposal has the wrong sender type.")]
    WrongProposalSenderType,
    /// See [`PskError`] for more details.
    #[error(transparent)]
    PskError(#[from] PskError),
    /// See [`ProposalValidationError`] for more details.
    #[error(transparent)]
    ProposalValidationError(#[from] ProposalValidationError),
    /// See [`SignatureError`] for more details.
    #[error(transparent)]
    SignatureError(#[from] SignatureError),
    /// Credential is missing from external commit.
    #[error("Credential is missing from external commit.")]
    MissingCredential,
    /// This error indicates the public tree is invalid. See [`PublicTreeError`] for more details.
    #[error(transparent)]
    PublicTreeError(#[from] PublicTreeError),
    /// See [`InvalidExtensionError`] for more details.
    #[error(transparent)]
    InvalidExtensionError(#[from] InvalidExtensionError),
    #[cfg(feature = "extensions-draft")]
    /// See [`AppDataUpdateValidationError`] for more details.
    #[error(transparent)]
    AppDataUpdateValidationError(#[from] AppDataUpdateValidationError),
    /// See [`GroupContextExtensionsProposalValidationError`] for more details.
    #[error(transparent)]
    GroupContextExtensionsProposalValidationError(
        #[from] GroupContextExtensionsProposalValidationError,
    ),
    /// See [`ApplyOwnUpdatePathError`] for more details.
    #[error(transparent)]
    ApplyOwnUpdatePath(#[from] ApplyOwnUpdatePathError),
    /// Invalid [`LeafNodeParameters`]. `[CredentialWithKey]` can't be set with new signer.
    #[error("Invalid LeafNodeParameters. CredentialWithKey can't be set with new signer.")]
    InvalidLeafNodeParameters,
    /// The new signer's signature scheme does not match the group's ciphersuite.
    #[error("The new signer's signature scheme does not match the group's ciphersuite.")]
    InvalidSignerCiphersuite,
    /// A new signer cannot be used with an external commit.
    #[error("A new signer cannot be used with an external commit. The credential and signer are the ones passed to the external commit builder.")]
    ExternalCommitWithNewSigner,
    /// The credential in the [`LeafNodeParameters`] differs from the external commit credential.
    #[error("The credential in the LeafNodeParameters differs from the one passed to the external commit builder.")]
    ExternalCommitCredentialMismatch,
    /// Invalid external commit.
    #[error("Invalid external commit.")]
    InvalidExternalCommit(#[from] ExternalCommitValidationError),
    /// See [`ApplyAppDataUpdateError`] for more details.
    #[cfg(feature = "extensions-draft")]
    #[error(transparent)]
    ApplyAppDataUpdateError(#[from] ApplyAppDataUpdateError),
    /// See [`LeafNodeValidationError`] for more details.
    #[error(transparent)]
    LeafNodeValidation(#[from] LeafNodeValidationError),
    /// See [`MlsGroupStateError`] for more details.
    #[error(transparent)]
    GroupStateError(#[from] MlsGroupStateError),
    /// A reinit commit was built for a group that is not at epoch 0.
    #[error("A reinit commit can only be built at epoch 0 of the successor group.")]
    ReInitEpochInvalid,
    /// A reinit commit was built for a group whose protocol version, ciphersuite,
    /// group_id or group_context extensions differ from the ReInit proposal's,
    /// or with proposals that change the group_context extensions to differ
    /// from the ReInit proposal's.
    #[error("The group context differs from the ReInit proposal.")]
    ReInitParameterMismatch,
    /// [`CommitBuilder::reinit`](crate::group::CommitBuilder::reinit) was
    /// called more than once on the same commit builder.
    #[error("CommitBuilder::reinit was already called on this commit builder.")]
    ReInitAlreadyAdded,
}

/// Error setting a [`ReInitInfo`](crate::group::ReInitInfo) with
/// [`MlsGroup::set_reinit_info`](crate::group::MlsGroup::set_reinit_info).
#[cfg(feature = "virtual-clients-draft")]
#[derive(Error, Debug, PartialEq, Clone)]
pub enum SetReInitInfoError<StorageError> {
    /// The group is not at epoch 0.
    #[error("The ReInitInfo can only be set at epoch 0 of the successor group.")]
    EpochInvalid,
    /// The group's protocol version, ciphersuite, group_id or group_context
    /// extensions differ from the ReInit proposal's.
    #[error("The group's parameters differ from the ReInit proposal.")]
    ParameterMismatch,
    /// Writing the reinit PSK to storage failed.
    #[error("Error writing the reinit PSK to storage: {0}")]
    StorageError(StorageError),
}

/// Stage commit error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum CommitBuilderStageError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Error interacting with storage.
    #[error("Error interacting with storage.")]
    KeyStoreError(StorageError),
}

/// Stage commit error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum ExternalCommitBuilderFinalizeError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Error interacting with storage.
    #[error("Error interacting with storage.")]
    StorageError(StorageError),
    /// Error merging external commit.
    #[error("Error merging external commit.")]
    MergeCommitError(#[from] MergePendingCommitError<StorageError>),
}

/// Validation error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum ValidationError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Message group ID differs from the group's group ID.
    #[error("Message group ID differs from the group's group ID.")]
    WrongGroupId,
    /// Message epoch differs from the group's epoch.
    #[error("Message epoch differs from the group's epoch.")]
    WrongEpoch,
    /// The PublicMessage is not a Commit despite the sender begin of type [NewMemberCommit](crate::prelude::Sender::NewMemberCommit).
    #[error("The PublicMessage is not a Commit despite the sender begin of type NewMemberCommit.")]
    NotACommit,
    /// The PublicMessage is not an External Add Proposal despite the sender begin of type [NewMemberProposal](crate::prelude::Sender::NewMemberProposal).
    #[error("The PublicMessage is not an external Add proposal despite the sender begin of type NewMemberProposal.")]
    NotAnExternalAddProposal,
    /// The Commit doesn't have a path despite the sender being of type NewMemberCommit.
    #[error("The Commit doesn't have a path despite the sender being of type NewMemberCommit.")]
    NoPath,
    /// The PublicMessage contains an application message but was not encrypted.
    #[error("The PublicMessage contains an application message but was not encrypted.")]
    UnencryptedApplicationMessage,
    /// Sender is not part of the group.
    #[error("Sender is not part of the group.")]
    UnknownMember,
    /// Membership tag is missing.
    #[error("Membership tag is missing.")]
    MissingMembershipTag,
    /// Membership tag is invalid.
    #[error("Membership tag is invalid.")]
    InvalidMembershipTag,
    /// The confirmation tag is missing.
    #[error("The confirmation tag is missing.")]
    MissingConfirmationTag,
    /// Wrong wire format.
    #[error("Wrong wire format.")]
    WrongWireFormat,
    /// Verifying the signature failed.
    #[error("Verifying the signature failed.")]
    InvalidSignature,
    /// An application message was sent from an external sender.
    #[error("An application message was sent from an external sender.")]
    NonMemberApplicationMessage,
    /// Could not decrypt the message
    #[error(transparent)]
    UnableToDecrypt(#[from] MessageDecryptionError),
    /// The message is from an epoch too far in the past.
    #[error("The message is from an epoch too far in the past.")]
    NoPastEpochData,
    /// The provided external sender is not authorized to send external proposals
    #[error("The provided external sender is not authorized to send external proposals")]
    UnauthorizedExternalSender,
    /// The group doesn't contain external senders extension.
    #[error("The group doesn't contain external senders extension")]
    NoExternalSendersExtension,
    /// The KeyPackage could not be validated.
    #[error(transparent)]
    KeyPackageVerifyError(#[from] KeyPackageVerifyError),
    /// The UpdatePath could not be validated.
    #[error(transparent)]
    UpdatePathError(#[from] UpdatePathError),
    /// Invalid LeafNode signature.
    #[error("Invalid LeafNode signature.")]
    InvalidLeafNodeSignature,
    /// Invalid LeafNode source type
    #[error("Invalid LeafNode source type")]
    InvalidLeafNodeSourceType,
    /// Invalid sender type.
    #[error("Invalid sender type")]
    InvalidSenderType,
    /// The Commit includes update proposals from the committer.
    #[error("The Commit includes update proposals from the committer.")]
    CommitterIncludedOwnUpdate,
    /// The ciphersuite in the KeyPackage of the Add proposal does not match the group context.
    #[error(
        "The ciphersuite in the KeyPackage of the Add proposal does not match the group context."
    )]
    InvalidAddProposalCiphersuite,
    /// See [`ExternalCommitValidationError`] for more details.
    #[error(transparent)]
    ExternalCommitValidation(#[from] ExternalCommitValidationError),
    /// See [`InvalidExtensionError`]
    #[error("Invalid extension")]
    InvalidExtension(#[from] InvalidExtensionError),
}

/// Proposal validation error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum ProposalValidationError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// The sender could not be matched to a member of the group.
    #[error("The sender could not be matched to a member of the group.")]
    UnknownMember,
    /// Duplicate signature key in proposals and group.
    #[error("Duplicate signature key in proposals and group.")]
    DuplicateSignatureKey,
    /// Duplicate encryption key in proposals and group.
    #[error("Duplicate encryption key in proposals and group.")]
    DuplicateEncryptionKey,
    /// Duplicate init key in proposals.
    #[error("Duplicate init key in proposals.")]
    DuplicateInitKey,
    /// The HPKE init and encryption keys are the same.
    #[error("The HPKE init and encryption keys are the same.")]
    InitEncryptionKeyCollision,
    /// Duplicate remove proposals for the same member.
    #[error("Duplicate remove proposals for the same member.")]
    DuplicateMemberRemoval,
    /// The remove proposal referenced a non-existing member.
    #[error("The remove proposal referenced a non-existing member.")]
    UnknownMemberRemoval,
    /// Found an update from a non-member.
    #[error("Found an update from a non-member.")]
    UpdateFromNonMember,
    /// The Commit includes update proposals from the committer.
    #[error("The Commit includes update proposals from the committer.")]
    CommitterIncludedOwnUpdate,
    /// The capabilities of the add proposal are insufficient for this group.
    #[error("The capabilities of the add proposal are insufficient for this group.")]
    InsufficientCapabilities,
    /// The add proposal's ciphersuite or protocol version do not match the ones in the group context.
    #[error(
        "The add proposal's ciphersuite or protocol version do not match the ones in the group context."
    )]
    InvalidAddProposalCiphersuiteOrVersion,
    /// See [`PskError`] for more details.
    #[error(transparent)]
    Psk(#[from] PskError),
    /// The proposal type is not supported by all group members.
    #[error("The proposal type is not supported by all group members.")]
    UnsupportedProposalType,
    /// See [`LeafNodeValidationError`] for more details.
    #[error(transparent)]
    LeafNodeValidation(#[from] LeafNodeValidationError),
    /// Regular Commits may not contain ExternalInit proposals, but one was found
    #[error("Found ExternalInit proposal in regular commit")]
    ExternalInitProposalInRegularCommit,
    /// A Commit that references a ReInit proposal must contain no other
    /// proposals, but at least one other proposal was found (RFC 9420 §12.2).
    #[error("Found a ReInit proposal alongside other proposals in a commit")]
    ReInitProposalNotAlone,
    /// A ReInit proposal's protocol version is lower than the current group's
    /// (RFC 9420 §12.1.5).
    #[error("ReInit proposal downgrades the protocol version")]
    ReInitDowngrade,
    /// A ReInit proposal contains an unsupported protocol version.
    #[error("ReInit proposal contains an unsupported protocol version")]
    ReInitUnsupportedVersion,
}

/// External Commit validaton error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum ExternalCommitValidationError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// No ExternalInit proposal found.
    #[error("No ExternalInit proposal found.")]
    NoExternalInitProposals,
    /// Multiple ExternalInit proposal found.
    #[error("Multiple ExternalInit proposal found.")]
    MultipleExternalInitProposals,
    /// Found inline Add or Update proposals.
    #[error("Found inline Add or Update proposals.")]
    InvalidInlineProposals,
    /// Found multiple inline Remove proposals.
    #[error("Found multiple inline Remove proposals.")]
    MultipleRemoveProposals,
    /// Remove proposal targets the wrong group member.
    #[error("Remove proposal targets the wrong group member.")]
    InvalidRemoveProposal,
    /// External Commit has to contain a path.
    #[error("External Commit has to contain a path.")]
    NoPath,
    /// External commit contains referenced proposal
    #[error("Found a referenced proposal in an External Commit.")]
    ReferencedProposal,
    /// External committer's leaf node does not support all group context extensions.
    #[error("External committer's leaf node does not support all group context extensions.")]
    UnsupportedGroupContextExtensions,
}

/// Create add proposal error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum CreateAddProposalError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// See [`LeafNodeValidationError`] for more details.
    #[error(transparent)]
    LeafNodeValidation(#[from] LeafNodeValidationError),
}

// === Crate errors ===

/// Proposal queue error
#[derive(Error, Debug, PartialEq, Clone)]
pub(crate) enum ProposalQueueError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Not all proposals in the Commit were found locally.
    #[error("Not all proposals in the Commit were found locally.")]
    ProposalNotFound,
    /// Update proposal from external sender.
    #[error("Update proposal from external sender.")]
    UpdateFromExternalSender,
    /// SelfRemove proposal from a non-Member.
    #[error("SelfRemove proposal from a non-Member.")]
    SelfRemoveFromNonMember,
}

/// Errors that can arise when creating a [`ProposalQueue`] from committed
/// proposals.
#[derive(Error, Debug, PartialEq, Clone)]
pub(crate) enum FromCommittedProposalsError {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Not all proposals in the Commit were found locally.
    #[error("Not all proposals in the Commit were found locally.")]
    ProposalNotFound,
    /// The sender of a Commit tried to remove themselves.
    #[error("The sender of a Commit tried to remove themselves.")]
    SelfRemoval,
    /// Commit contains two PSK proposals with the same PSK ID.
    #[error("Commit contains two PSK proposals the PSK ID {0:?}.")]
    DuplicatePskId(PreSharedKeyId),
}

/// Create group context ext proposal error
#[derive(Error, Debug, PartialEq, Clone)]
pub enum CreateGroupContextExtProposalError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// See [`KeyPackageExtensionSupportError`] for more details.
    #[error(transparent)]
    KeyPackageExtensionSupport(#[from] KeyPackageExtensionSupportError),
    /// See [`ExtensionError`] for more details.
    #[error(transparent)]
    Extension(#[from] ExtensionError),
    /// See [`LeafNodeValidationError`] for more details.
    #[error(transparent)]
    LeafNodeValidation(#[from] LeafNodeValidationError),
    /// See [`MlsGroupStateError`] for more details.
    #[error(transparent)]
    MlsGroupStateError(#[from] MlsGroupStateError),
    /// See [`CreateCommitError`] for more details.
    #[error(transparent)]
    CreateCommitError(#[from] CreateCommitError),
    /// See [`CommitBuilderStageError`] for more details.
    #[error(transparent)]
    CommitBuilderStageError(#[from] CommitBuilderStageError<StorageError>),
    /// Error writing updated group to storage.
    #[error("Error writing updated group data to storage.")]
    StorageError(StorageError),
    /// Error validating the extensions
    #[error(transparent)]
    InvalidExtensionError(#[from] InvalidExtensionError),
}

/// Error merging a commit.
#[derive(Error, Debug, PartialEq, Clone)]
pub enum MergeCommitError<StorageError> {
    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),
    /// Error writing updated group to storage.
    #[error("Error writing updated group data to storage.")]
    StorageError(StorageError),
    /// The commit creates a virtual-clients derivation epoch for this emulation
    /// group, and registering it failed.
    #[cfg(feature = "virtual-clients-draft")]
    #[error(transparent)]
    RegisterVcDerivationEpoch(#[from] crate::group::RegisterVcDerivationEpochError<StorageError>),
}

#[cfg(feature = "extensions-draft")]
/// Error validating an AppDataUpdate proposal.
#[derive(Error, Debug, PartialEq, Clone)]
pub enum AppDataUpdateValidationError {
    /// [`AppDataUpdateProposal`](crate::messages::proposals::AppDataUpdateProposal)s
    /// occur before
    /// [`GroupContextExtensionsProposal`](crate::messages::proposals::GroupContextExtensionProposal)s.
    #[error("AppDataUpdate proposals occur before GroupContextExtensions proposals.")]
    IncorrectOrder,
    /// Attempted to update the [`AppDataDictionary`](crate::extensions::AppDataDictionary)
    /// in the
    /// [`GroupContextExtensionsProposal`](crate::messages::proposals::GroupContextExtensionProposal) directly.
    #[error("Attempted to update the AppDataDictionary in the GroupContextExtensions proposal directly.")]
    CannotUpdateDictionaryDirectly,
    /// More than one [`AppDataUpdate]` proposal per [`ComponentId`] had a Remove operation.
    ///
    /// [`ComponentId`]: crate::component::ComponentId
    #[error("More than one AppDataUpdate proposal per ComponentId had a Remove operation.")]
    MoreThanOneRemovePerComponentId,
    /// Proposals for a [`ComponentId`] had both Remove and Update operations.
    ///
    /// [`ComponentId`]: crate::component::ComponentId
    #[error("Proposals for a ComponentId had both Remove and Update operations.")]
    CombinedRemoveAndUpdateOperations,
    /// Proposals for a [`ComponentId`] had a Remove for a nonexistent component.
    ///
    /// [`ComponentId`]: crate::component::ComponentId
    #[error("Proposals for a ComponentId had a Remove for a nonexistent component.")]
    CannotRemoveNonexistentComponent,
}

/// Error validation a GroupContextExtensions proposal.
#[derive(Error, Debug, PartialEq, Clone)]
pub enum GroupContextExtensionsProposalValidationError {
    /// Commit has more than one GroupContextExtensions proposal.
    #[error("Commit has more than one GroupContextExtensions proposal.")]
    TooManyGCEProposals,

    /// See [`LibraryError`] for more details.
    #[error(transparent)]
    LibraryError(#[from] LibraryError),

    /// The new extension types in required capabilties contails extensions that are not supported by all group members.
    #[error(
        "The new required capabilties contain extension types that are not supported by all group members."
    )]
    ExtensionNotSupportedByAllMembers,
    /// Proposal changes the immutable metadata extension, which is not allowed.
    #[error("Proposal changes the immutable metadata extension, which is not allowed.")]
    ChangedImmutableMetadata,

    /// The new extension types in required capabilties contails extensions that are not supported by all group members.
    #[error(
        "The new required capabilties contain extension types that are not supported by all group members."
    )]
    RequiredExtensionNotSupportedByAllMembers,

    /// An extension in the group context extensions is not listed in the required capabilties'
    /// extension types.
    #[error(
        "An extension in the group context extensions is not listed in the required capabilties' extension types."
    )]
    ExtensionNotInRequiredCapabilities,

    /// An extension with a type that is not valid in the group context
    #[error("Expected valid `Extension` for `GroupContextExtension`, got `{wrong:?}`")]
    InvalidExtensionTypeError {
        /// found invalid type
        wrong: ExtensionType,
    },
}
