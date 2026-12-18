//! Reinitialization (RFC 9420 §11.2).
//!
//! Reinitializing a group needs a small, fixed set of values
//! from the old group's final epoch after committing the ReInit proposal.
//! The old group exports these values into a [`ReInitInfo`] via
//! [`MlsGroup::reinit_info`](crate::group::MlsGroup::reinit_info). The owned
//! struct then replaces the old group in every step of the reinit:
//!
//! - The sender creates the new group with
//!   [`MlsGroupBuilder::reinit`](crate::group::MlsGroupBuilder::reinit) and
//!   either [`ReInitGroupBuilder::build_reinit`](crate::group::ReInitGroupBuilder::build_reinit),
//!   or [`ReInitGroupBuilder::build_group`](crate::group::ReInitGroupBuilder::build_group)
//!   followed by a commit built with
//!   [`CommitBuilder::reinit`](crate::group::CommitBuilder::reinit).
//! - The other members join from the Welcome with
//!   [`StagedWelcome::build_from_reinit`](crate::group::StagedWelcome::build_from_reinit).
//! - With `virtual-clients-draft`, a sibling of a virtual client reaches epoch
//!   0 of the new group without a Welcome and processes the first commit after
//!   [`MlsGroup::set_reinit_info`](crate::group::MlsGroup::set_reinit_info).

use crate::{
    credentials::Credential,
    group::{GroupContext, GroupEpoch, GroupId},
    messages::proposals::ReInitProposal,
    schedule::{
        psk::{ResumptionPsk, ResumptionPskUsage},
        ResumptionPskSecret,
    },
};
#[cfg(feature = "virtual-clients-draft")]
use crate::{
    group::{MlsGroup, SetReInitInfoError, StageCommitError},
    messages::{
        proposals::{Proposal, ProposalOrRef},
        Commit,
    },
    schedule::{PreSharedKeyId, Psk},
    storage::StorageProvider,
};
use serde::{Deserialize, Serialize};

/// The information a reinit needs from its old group.
///
/// Export this from the inactive old group with
/// [`MlsGroup::reinit_info`](crate::group::MlsGroup::reinit_info).
///
/// This is an owned snapshot, so it does not borrow the old group and can
/// outlive it.
///
/// This carries the resumption PSK secret, which is sensitive key
/// material and must be handled accordingly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReInitInfo {
    pub(crate) proposal: ReInitProposal,
    pub(crate) old_group_id: GroupId,
    pub(crate) old_group_epoch: GroupEpoch,
    pub(crate) resumption_psk_secret: ResumptionPskSecret,
    pub(crate) member_credentials: Vec<Credential>,
}

impl ReInitInfo {
    /// The committed reinit proposal.
    pub fn proposal(&self) -> &ReInitProposal {
        &self.proposal
    }

    /// The group_id of the old group.
    pub fn old_group_id(&self) -> &GroupId {
        &self.old_group_id
    }

    /// The final epoch of the old group.
    pub fn old_group_epoch(&self) -> GroupEpoch {
        self.old_group_epoch
    }

    /// The old group's resumption PSK secret for [`Self::old_group_epoch`].
    ///
    /// This is sensitive key material.
    pub(crate) fn resumption_psk_secret(&self) -> &ResumptionPskSecret {
        &self.resumption_psk_secret
    }

    /// The credentials of the old group's members, used by the receiver to
    /// check that the new group has the same members.
    pub fn member_credentials(&self) -> &[Credential] {
        &self.member_credentials
    }

    /// Returns the resumption PSK of usage `Reinit` for the old group's final
    /// epoch.
    pub(crate) fn resumption_psk(&self) -> ResumptionPsk {
        ResumptionPsk::new(
            ResumptionPskUsage::Reinit,
            self.old_group_id.clone(),
            self.old_group_epoch,
        )
    }

    /// Returns whether `group_context` has the ReInit proposal's protocol
    /// version, ciphersuite, group_id and group_context extensions.
    pub(crate) fn matches_successor_parameters(&self, group_context: &GroupContext) -> bool {
        group_context.protocol_version() == self.proposal.version()
            && group_context.ciphersuite() == self.proposal.ciphersuite()
            && group_context.group_id() == self.proposal.group_id()
            && group_context.extensions() == self.proposal.extensions()
    }
}

/// The reinit PSK a sibling needs to process the successor group's first commit.
#[cfg(feature = "virtual-clients-draft")]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ReInitPsk {
    psk: ResumptionPsk,
    secret: ResumptionPskSecret,
}

#[cfg(feature = "virtual-clients-draft")]
impl ReInitPsk {
    /// Returns the PSK of usage `Reinit` among `psk_ids` together with its
    /// secret.
    ///
    /// Returns [`StageCommitError::ReInitPskMismatch`] if that PSK refers to a
    /// different old group or epoch, and [`StageCommitError::ReInitPskMissing`]
    /// if `psk_ids` contains no PSK of usage `Reinit`.
    pub(crate) fn find_in<'a>(
        &self,
        psk_ids: impl IntoIterator<Item = &'a PreSharedKeyId>,
    ) -> Result<(&'a PreSharedKeyId, ResumptionPskSecret), StageCommitError> {
        let (psk_id, resumption_psk) = psk_ids
            .into_iter()
            .find_map(|psk_id| Some((psk_id, reinit_usage_psk(psk_id)?)))
            .ok_or(StageCommitError::ReInitPskMissing)?;
        if resumption_psk != &self.psk {
            return Err(StageCommitError::ReInitPskMismatch {
                expected: self.psk.clone(),
                got: resumption_psk.clone(),
            });
        }
        Ok((psk_id, self.secret.clone()))
    }
}

/// Returns the resumption PSK `psk_id` refers to, if its usage is `Reinit`.
#[cfg(feature = "virtual-clients-draft")]
fn reinit_usage_psk(psk_id: &PreSharedKeyId) -> Option<&ResumptionPsk> {
    let Psk::Resumption(resumption_psk) = psk_id.psk() else {
        return None;
    };
    (resumption_psk.usage() == ResumptionPskUsage::Reinit).then_some(resumption_psk)
}

#[cfg(feature = "virtual-clients-draft")]
impl MlsGroup {
    /// Sets the [`ReInitInfo`] a sibling needs to process the group's first
    /// commit.
    ///
    /// Fails if the group isn't at epoch 0, if its parameters differ from the
    /// ReInit proposal's, or if writing to storage fails.
    #[openmls_traits::maybe_async]
    pub async fn set_reinit_info<Storage: StorageProvider>(
        &self,
        storage: &Storage,
        reinit_info: &ReInitInfo,
    ) -> Result<(), SetReInitInfoError<Storage::Error>> {
        if self.epoch().as_u64() != 0 {
            return Err(SetReInitInfoError::EpochInvalid);
        }
        if !reinit_info.matches_successor_parameters(self.context()) {
            return Err(SetReInitInfoError::ParameterMismatch);
        }
        let reinit_psk = ReInitPsk {
            psk: reinit_info.resumption_psk(),
            secret: reinit_info.resumption_psk_secret.clone(),
        };
        storage
            .write_reinit_psk(self.group_id(), &reinit_psk)
            .await
            .map_err(SetReInitInfoError::StorageError)
    }

    /// Loads the reinit PSK stored with [`MlsGroup::set_reinit_info`].
    ///
    /// Returns `None` without reading `storage` if the group is not at epoch
    /// 0.
    #[openmls_traits::maybe_async]
    pub(crate) async fn stored_reinit_psk<Storage: StorageProvider>(
        &self,
        storage: &Storage,
    ) -> Result<Option<ReInitPsk>, Storage::Error> {
        if self.epoch().as_u64() != 0 {
            return Ok(None);
        }
        storage.reinit_psk(self.group_id()).await
    }

    /// Checks the reinit PSK of a commit a sibling built through our shared
    /// leaf against `reinit_psk`.
    ///
    /// Returns [`StageCommitError::ReInitInfoMissing`] if the commit carries a
    /// PSK of usage `Reinit` and `reinit_psk` is `None`, and the errors of
    /// [`ReInitPsk::find_in`] otherwise.
    pub(crate) fn check_sibling_commit_reinit_psk(
        &self,
        reinit_psk: Option<&ReInitPsk>,
        commit: &Commit,
    ) -> Result<(), StageCommitError> {
        let mut psk_ids = commit.proposals.iter().filter_map(|proposal_or_ref| {
            let proposal = match proposal_or_ref {
                ProposalOrRef::Proposal(proposal) => proposal.as_ref(),
                ProposalOrRef::Reference(reference) => self
                    .proposal_store()
                    .proposals()
                    .find(|queued| queued.proposal_reference_ref() == reference.as_ref())?
                    .proposal(),
            };
            let Proposal::PreSharedKey(psk_proposal) = proposal else {
                return None;
            };
            Some(psk_proposal.psk())
        });
        match reinit_psk {
            Some(reinit_psk) => reinit_psk.find_in(psk_ids).map(|_| ()),
            None if psk_ids.any(|psk_id| reinit_usage_psk(psk_id).is_some()) => {
                Err(StageCommitError::ReInitInfoMissing)
            }
            None => Ok(()),
        }
    }
}
