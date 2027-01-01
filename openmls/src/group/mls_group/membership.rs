//! MLS group membership
//!
//! This module contains membership-related operations and exposes [`RemoveOperation`].

#[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
use errors::EmptyInputError;
use openmls_traits::signatures::Signer;
use proposal_store::QueuedRemoveProposal;

#[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
use super::errors::{AddMembersError, RemoveMembersError};
use super::{errors::LeaveGroupError, *};
use crate::{
    binary_tree::array_representation::LeafNodeIndex, storage::OpenMlsProvider, treesync::LeafNode,
};
#[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
use crate::{
    group::{SwapMembersError, WelcomeCommitMessages},
    key_packages::KeyPackage,
    messages::group_info::GroupInfo,
};

impl MlsGroup {
    /// Adds members to the group.
    ///
    /// New members are added by providing a `KeyPackage` for each member.
    ///
    /// This operation results in a Commit with a `path`, i.e. it includes an
    /// update of the committer's leaf [KeyPackage]. To add members without
    /// forcing an update of the committer's leaf [KeyPackage], use
    /// [`Self::add_members_without_update()`].
    ///
    /// If successful, it returns a triple of [`MlsMessageOut`]s, where the first
    /// contains the commit, the second one the [`Welcome`] and the third an optional [GroupInfo] that
    /// will be [Some] if the group has the `use_ratchet_tree_extension` flag set.
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`MlsGroup::commit_builder`], whose
    /// [`CommitMessageBundle::confirmation`] surfaces the handshake confirmation
    /// data.
    ///
    /// [`Welcome`]: crate::messages::Welcome
    /// [`CommitMessageBundle::confirmation`]: crate::group::CommitMessageBundle::confirmation
    // FIXME: #1217
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[allow(clippy::type_complexity)]
    #[openmls_traits::maybe_async]
    pub async fn add_members<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        key_packages: &[KeyPackage],
    ) -> Result<
        (MlsMessageOut, MlsMessageOut, Option<GroupInfo>),
        AddMembersError<Provider::StorageError>,
    > {
        self.add_members_internal(provider, signer, key_packages, true)
            .await
    }

    /// Swap members.
    ///
    /// This function replaces a set of `members` of the group with new members.
    /// The members-to-be-replaced are identified by their index, and the new
    /// members are identified by the provided `key_packages`.
    ///
    /// This function can be used in scenarios where members are no
    /// longer in sync with the rest of the group and need to be re-added.
    /// Note however that this function _does not_ enforce that the
    /// removed `members` and new members in the `key_packages` correspond.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`MlsGroup::commit_builder`], whose
    /// [`CommitMessageBundle::confirmation`](crate::group::CommitMessageBundle::confirmation)
    /// surfaces the handshake confirmation data.
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[openmls_traits::maybe_async]
    pub async fn swap_members<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        members: &[LeafNodeIndex],
        key_packages: &[KeyPackage],
    ) -> Result<WelcomeCommitMessages, SwapMembersError<Provider::StorageError>> {
        self.is_operational()?;

        if members.is_empty() {
            return Err(EmptyInputError::RemoveMembers.into());
        }

        if key_packages.is_empty() {
            return Err(EmptyInputError::AddMembers.into());
        }

        if members.len() != key_packages.len() {
            return Err(SwapMembersError::InvalidInput);
        }

        let bundle = self
            .commit_builder()
            .propose_removals(members.iter().cloned())
            .propose_adds(key_packages.iter().cloned())
            .load_psks(provider.storage())
            .await?
            .build(provider.crypto(), signer, |_| true)?
            .stage_commit(provider)
            .await?;

        self.reset_aad();

        Ok(bundle.try_into()?)
    }

    /// Adds members to the group.
    ///
    /// New members are added by providing a `KeyPackage` for each member.
    ///
    /// This operation results in a Commit that does not necessarily include a
    /// `path`, i.e. an update of the committer's leaf [KeyPackage]. In
    /// particular, it will only include a path if the group's proposal store
    /// includes one or more proposals that require a path (see [Section 17.4 of
    /// RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html#section-17.4) for
    /// a list of proposals and whether they require a path).
    ///
    /// If successful, it returns a triple of [`MlsMessageOut`]s, where the
    /// first contains the commit, the second one the [`Welcome`] and the third
    /// an optional [GroupInfo] that will be [Some] if the group has the
    /// `use_ratchet_tree_extension` flag set.
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`MlsGroup::commit_builder`], whose
    /// [`CommitMessageBundle::confirmation`] surfaces the handshake confirmation
    /// data.
    ///
    /// [`Welcome`]: crate::messages::Welcome
    /// [`CommitMessageBundle::confirmation`]: crate::group::CommitMessageBundle::confirmation
    // FIXME: #1217
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[allow(clippy::type_complexity)]
    #[openmls_traits::maybe_async]
    pub async fn add_members_without_update<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        key_packages: &[KeyPackage],
    ) -> Result<
        (MlsMessageOut, MlsMessageOut, Option<GroupInfo>),
        AddMembersError<Provider::StorageError>,
    > {
        self.add_members_internal(provider, signer, key_packages, false)
            .await
    }

    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[allow(clippy::type_complexity)]
    #[openmls_traits::maybe_async]
    async fn add_members_internal<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        key_packages: &[KeyPackage],
        force_self_update: bool,
    ) -> Result<
        (MlsMessageOut, MlsMessageOut, Option<GroupInfo>),
        AddMembersError<Provider::StorageError>,
    > {
        self.is_operational()?;

        if key_packages.is_empty() {
            return Err(AddMembersError::EmptyInput(EmptyInputError::AddMembers));
        }

        let bundle = self
            .commit_builder()
            .propose_adds(key_packages.iter().cloned())
            .force_self_update(force_self_update)
            .load_psks(provider.storage())
            .await?
            .build(provider.crypto(), signer, |_| true)?
            .stage_commit(provider)
            .await?;

        let welcome: MlsMessageOut = bundle
            .to_welcome_msg()
            .ok_or_else(|| LibraryError::custom("No secrets to generate commit message."))?;
        let (commit, _, group_info) = bundle.into_contents();

        self.reset_aad();

        Ok((commit, welcome, group_info))
    }

    /// Returns a reference to the own [`LeafNode`].
    pub fn own_leaf(&self) -> Option<&LeafNode> {
        self.public_group().leaf(self.own_leaf_index())
    }

    /// Removes members from the group.
    ///
    /// Members are removed by providing the member's leaf index.
    ///
    /// If successful, it returns a tuple of [`MlsMessageOut`] (containing the
    /// commit), an optional [`MlsMessageOut`] (containing the [`Welcome`]) and the current
    /// [GroupInfo].
    /// The [`Welcome`] is [Some] when the queue of pending proposals contained
    /// add proposals
    /// The [GroupInfo] is [Some] if the group has the `use_ratchet_tree_extension` flag set.
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`MlsGroup::commit_builder`], whose
    /// [`CommitMessageBundle::confirmation`] surfaces the handshake confirmation
    /// data.
    ///
    /// [`Welcome`]: crate::messages::Welcome
    /// [`CommitMessageBundle::confirmation`]: crate::group::CommitMessageBundle::confirmation
    // FIXME: #1217
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[allow(clippy::type_complexity)]
    #[openmls_traits::maybe_async]
    pub async fn remove_members<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        members: &[LeafNodeIndex],
    ) -> Result<
        (MlsMessageOut, Option<MlsMessageOut>, Option<GroupInfo>),
        RemoveMembersError<Provider::StorageError>,
    > {
        self.is_operational()?;

        if members.is_empty() {
            return Err(RemoveMembersError::EmptyInput(
                EmptyInputError::RemoveMembers,
            ));
        }

        let bundle = self
            .commit_builder()
            .propose_removals(members.iter().cloned())
            .load_psks(provider.storage())
            .await?
            .build(provider.crypto(), signer, |_| true)?
            .stage_commit(provider)
            .await?;

        let welcome = bundle.to_welcome_msg();
        let (commit, _, group_info) = bundle.into_contents();

        provider
            .storage()
            .write_group_state(self.group_id(), &self.group_state)
            .await
            .map_err(RemoveMembersError::StorageError)?;

        self.reset_aad();
        Ok((commit, welcome, group_info))
    }

    /// Leave the group.
    ///
    /// Creates a Remove Proposal that needs to be covered by a Commit from a different member.
    /// The Remove Proposal is returned as a [`MlsMessageOut`].
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`Self::propose_unconfirmed`] with
    /// [`Propose::Remove`](crate::group::Propose::Remove) of the own leaf index,
    /// which retains the handshake secret and returns the confirmation data.
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[openmls_traits::maybe_async]
    pub async fn leave_group<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
    ) -> Result<MlsMessageOut, LeaveGroupError<Provider::StorageError>> {
        self.is_operational()?;

        let removed = self.own_leaf_index();
        let aad = self.outgoing_authenticated_data()?;
        let framing_parameters = FramingParameters::new(&aad, self.outgoing_wire_format());
        let remove_proposal = self
            .create_remove_proposal(framing_parameters, removed, signer)
            .map_err(|_| LibraryError::custom("Creating a self removal should not fail"))?;

        let ciphersuite = self.ciphersuite();
        let queued_remove_proposal = QueuedProposal::from_authenticated_content_by_ref(
            ciphersuite,
            provider.crypto(),
            remove_proposal.clone(),
        )?;

        provider
            .storage()
            .queue_proposal(
                self.group_id(),
                &queued_remove_proposal.proposal_reference(),
                &queued_remove_proposal,
            )
            .await
            .map_err(LeaveGroupError::StorageError)?;

        self.proposal_store_mut().add(queued_remove_proposal);

        let framing = self
            .content_to_mls_message(
                remove_proposal,
                self.configuration().wire_format_policy().outgoing().into(),
                provider,
            )
            .await?;

        self.reset_aad();
        Ok(framing.message)
    }

    /// Leave the group via a SelfRemove proposal.
    ///
    /// Creates a SelfRemove Proposal that needs to be covered by a Commit from
    /// a different member. The SelfRemove Proposal is returned as a
    /// [`MlsMessageOut`].
    ///
    /// Since SelfRemove proposals are always sent as [`PublicMessage`]s, this
    /// function can only be used if the group's [`WireFormatPolicy`] allows for
    /// it.
    ///
    /// Returns an error if there is a pending commit.
    #[openmls_traits::maybe_async]
    pub async fn leave_group_via_self_remove<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
    ) -> Result<MlsMessageOut, LeaveGroupError<Provider::StorageError>> {
        self.is_operational()?;

        if matches!(
            self.configuration().wire_format_policy().outgoing(),
            OutgoingWireFormatPolicy::AlwaysCiphertext
        ) {
            return Err(LeaveGroupError::CannotSelfRemoveWithPureCiphertext);
        }
        let aad = self.outgoing_authenticated_data()?;
        let self_remove_proposal = self.create_self_remove_proposal(&aad, signer)?;

        let ciphersuite = self.ciphersuite();
        let queued_self_remove_proposal = QueuedProposal::from_authenticated_content_by_ref(
            ciphersuite,
            provider.crypto(),
            self_remove_proposal.clone(),
        )?;

        provider
            .storage()
            .queue_proposal(
                self.group_id(),
                &queued_self_remove_proposal.proposal_reference(),
                &queued_self_remove_proposal,
            )
            .await
            .map_err(LeaveGroupError::StorageError)?;

        self.proposal_store_mut().add(queued_self_remove_proposal);

        self.reset_aad();
        Ok(self
            .content_to_mls_message(
                self_remove_proposal,
                self.configuration().wire_format_policy().outgoing().into(),
                provider,
            )
            .await?
            .message)
    }

    /// Returns a list of [`Member`]s in the group.
    pub fn members(&self) -> impl Iterator<Item = Member> + '_ {
        self.public_group().members()
    }

    /// Returns the [`LeafNodeIndex`] of a member corresponding to the given
    /// credential. Returns `None` if the member can not be found in this group.
    pub fn member_leaf_index(&self, credential: &Credential) -> Option<LeafNodeIndex> {
        self.members()
            .find(|m| &m.credential == credential)
            .map(|m| m.index)
    }

    /// Returns the [`Credential`] of a member corresponding to the given
    /// leaf index. Returns `None` if the member can not be found in this group.
    pub fn member(&self, leaf_index: LeafNodeIndex) -> Option<&Credential> {
        self.public_group()
            // This will return an error if the member can't be found.
            .leaf(leaf_index)
            .map(|leaf| leaf.credential())
    }

    /// Returns the [`Member`] corresponding to the given
    /// leaf index. Returns `None` if the member can not be found in this group.
    pub fn member_at(&self, leaf_index: LeafNodeIndex) -> Option<Member> {
        self.public_group()
            // This will return None if the member can't be found.
            .leaf(leaf_index)
            .map(|leaf_node| {
                Member::new(
                    leaf_index,
                    leaf_node.encryption_key().as_slice().to_vec(),
                    leaf_node.signature_key().as_slice().to_vec(),
                    leaf_node.credential().clone(),
                )
            })
    }
}

/// Helper `enum` that classifies the kind of remove operation. This can be used to
/// better interpret the semantic value of a remove proposal that is covered in a
/// Commit message.
#[derive(Debug)]
pub enum RemoveOperation {
    /// We issued a remove proposal for ourselves in the previous epoch and
    /// the proposal has now been committed.
    WeLeft,
    /// Someone else (indicated by the [`Sender`]) removed us from the group.
    WeWereRemovedBy(Sender),
    /// Another member (indicated by the leaf index) requested to leave
    /// the group by issuing a remove proposal in the previous epoch and the
    /// proposal has now been committed.
    TheyLeft(LeafNodeIndex),
    /// Another member (indicated by the leaf index) was removed by the [`Sender`].
    TheyWereRemovedBy((LeafNodeIndex, Sender)),
    /// We removed another member (indicated by the leaf index).
    WeRemovedThem(LeafNodeIndex),
}

impl RemoveOperation {
    /// Constructs a new [`RemoveOperation`] from a [`QueuedRemoveProposal`] and the
    /// corresponding [`MlsGroup`].
    pub fn new(
        queued_remove_proposal: QueuedRemoveProposal,
        group: &MlsGroup,
    ) -> Result<Self, LibraryError> {
        let own_index = group.own_leaf_index();
        let sender = queued_remove_proposal.sender();
        let removed = queued_remove_proposal.remove_proposal().removed();

        // We start with the cases where the sender is a group member
        if let Sender::Member(leaf_index) = sender {
            // We authored the remove proposal
            if *leaf_index == own_index {
                if removed == own_index {
                    // We left
                    return Ok(Self::WeLeft);
                } else {
                    // We removed another member
                    return Ok(Self::WeRemovedThem(removed));
                }
            }

            // Another member left
            if removed == *leaf_index {
                return Ok(Self::TheyLeft(removed));
            }
        }

        // The sender is not necessarily a group member. This covers all sender
        // types (members, pre-configured senders and new members).

        if removed == own_index {
            // We were removed
            Ok(Self::WeWereRemovedBy(sender.clone()))
        } else {
            // Another member was removed
            Ok(Self::TheyWereRemovedBy((removed, sender.clone())))
        }
    }
}
