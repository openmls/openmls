#[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
use commit_builder::CommitMessageBundle;
use errors::ProposeSelfUpdateError;
#[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
use errors::SelfUpdateError;
use openmls_traits::signatures::Signer;

use crate::{credentials::NewSignerBundle, storage::OpenMlsProvider, treesync::LeafNodeParameters};

use super::*;

impl MlsGroup {
    /// Updates the own leaf node. The application can choose to update the
    /// credential, the capabilities, and the extensions by buliding the
    /// [`LeafNodeParameters`].
    ///
    /// If successful, it returns a tuple of [`MlsMessageOut`] (containing the
    /// commit), an optional [`MlsMessageOut`] (containing the [`Welcome`]) and
    /// the [GroupInfo]. The [`Welcome`] is [Some] when the queue of pending
    /// proposals contained add proposals The [GroupInfo] is [Some] if the group
    /// has the `use_ratchet_tree_extension` flag set.
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`MlsGroup::commit_builder`], whose
    /// [`CommitMessageBundle::confirmation`](crate::group::CommitMessageBundle::confirmation)
    /// surfaces the handshake confirmation data.
    ///
    /// [`Welcome`]: crate::messages::Welcome
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[openmls_traits::maybe_async]
    pub async fn self_update<Provider: OpenMlsProvider>(
        &mut self,
        provider: &Provider,
        signer: &impl Signer,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<CommitMessageBundle, SelfUpdateError<Provider::StorageError>> {
        self.is_operational()?;

        let bundle = self
            .commit_builder()
            .leaf_node_parameters(leaf_node_parameters)
            .consume_proposal_store(true)
            .load_psks(provider.storage())
            .await?
            .build(provider.crypto(), signer, |_| true)?
            .stage_commit(provider)
            .await?;

        self.reset_aad();

        Ok(bundle)
    }

    /// Updates the own leaf node. The application can choose to update the
    /// credential, the capabilities, and the extensions by buliding the
    /// [`LeafNodeParameters`].
    ///
    /// In contrast to `self_update`, this function allows updating the
    /// signature public key in the senders leaf node. Note that `new_signer`
    /// MUST be the private key corresponding to the public key set in the
    /// `leaf_node_parameters`.
    ///
    /// If successful, it returns a tuple of [`MlsMessageOut`] (containing the
    /// commit), an optional [`MlsMessageOut`] (containing the [`Welcome`]) and
    /// the [GroupInfo]. The [`Welcome`] is [Some] when the queue of pending
    /// proposals contained add proposals The [GroupInfo] is [Some] if the group
    /// has the `use_ratchet_tree_extension` flag set.
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`MlsGroup::commit_builder`], whose
    /// [`CommitMessageBundle::confirmation`](crate::group::CommitMessageBundle::confirmation)
    /// surfaces the handshake confirmation data.
    ///
    /// [`Welcome`]: crate::messages::Welcome
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[openmls_traits::maybe_async]
    pub async fn self_update_with_new_signer<Provider: OpenMlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        old_signer: &impl Signer,
        new_signer: NewSignerBundle<'_, S>,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<CommitMessageBundle, SelfUpdateError<Provider::StorageError>> {
        self.is_operational()?;

        let bundle = self
            .commit_builder()
            .leaf_node_parameters(leaf_node_parameters)
            .consume_proposal_store(true)
            .load_psks(provider.storage())
            .await?
            .build_with_new_signer(provider.crypto(), old_signer, new_signer, |_| true)?
            .stage_commit(provider)
            .await?;

        self.reset_aad();

        Ok(bundle)
    }

    /// Creates a proposal to update the own leaf node. Optionally, a
    /// [`LeafNode`] can be provided to update the leaf node. Note that its
    /// private key must be manually added to the key store.
    #[openmls_traits::maybe_async]
    async fn create_self_update_proposal_internal<Provider: OpenMlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        old_signer: &impl Signer,
        new_signer: Option<NewSignerBundle<'_, S>>,
        mut leaf_node_parameters: LeafNodeParameters,
    ) -> Result<AuthenticatedContent, ProposeSelfUpdateError<Provider::StorageError>> {
        self.is_operational()?;

        // The signer signs the proposal's framed content (and, without a new
        // signer, the rekeyed leaf), so its scheme must match the group's
        // ciphersuite.
        if self.ciphersuite().signature_algorithm() != old_signer.signature_scheme() {
            return Err(ProposeSelfUpdateError::InvalidSignerCiphersuite);
        }

        // Here we clone our own leaf to rekey it such that we don't change the
        // tree.
        // The new leaf node will be applied later when the proposal is
        // committed.
        let mut own_leaf = self
            .public_group()
            .leaf(self.own_leaf_index())
            .ok_or_else(|| LibraryError::custom("The tree is broken. Couldn't find own leaf."))?
            .clone();
        let constraints = self.public_group().leaf_node_constraints();

        let encryption_key_pair = if let Some(new_signer) = new_signer {
            if self.ciphersuite().signature_algorithm() != new_signer.signer.signature_scheme() {
                return Err(ProposeSelfUpdateError::InvalidSignerCiphersuite);
            }

            // Reconcile `leaf_node_parameters.credential_with_key` with
            // `new_signer.credential_with_key`. Mirrors the commit-path logic in
            // `CommitBuilder::build_internal`.
            if let Some(ln_cred) = leaf_node_parameters.credential_with_key() {
                if ln_cred != &new_signer.credential_with_key {
                    return Err(ProposeSelfUpdateError::InvalidLeafNodeParameters);
                }
            } else {
                leaf_node_parameters.set_credential_with_key(new_signer.credential_with_key);
            }

            own_leaf
                .update(
                    self.ciphersuite(),
                    provider,
                    new_signer.signer,
                    self.group_id().clone(),
                    self.own_leaf_index(),
                    leaf_node_parameters,
                    &constraints,
                )
                .await?
        } else {
            own_leaf
                .update(
                    self.ciphersuite(),
                    provider,
                    old_signer,
                    self.group_id().clone(),
                    self.own_leaf_index(),
                    leaf_node_parameters,
                    &constraints,
                )
                .await?
        };

        let aad = self.outgoing_authenticated_data()?;
        let framing_parameters = FramingParameters::new(&aad, self.outgoing_wire_format());
        let update_proposal =
            self.create_update_proposal(framing_parameters, own_leaf.clone(), old_signer)?;

        // Store the key pair only now, so that a failure above doesn't leave
        // it in storage.
        encryption_key_pair
            .write(provider.storage())
            .await
            .map_err(ProposeSelfUpdateError::StorageError)?;
        if let Err(e) = provider
            .storage()
            .append_own_leaf_node(self.group_id(), &own_leaf)
            .await
        {
            // Without its leaf node, nothing could find the key pair later.
            provider
                .storage()
                .delete_encryption_key_pair(encryption_key_pair.public_key())
                .await
                .map_err(ProposeSelfUpdateError::StorageError)?;
            return Err(ProposeSelfUpdateError::StorageError(e));
        }
        self.own_leaf_nodes.push(own_leaf);

        Ok(update_proposal)
    }

    #[openmls_traits::maybe_async]
    pub(crate) async fn propose_self_update_internal<Provider: OpenMlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        old_signer: &impl Signer,
        new_signer: Option<NewSignerBundle<'_, S>>,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<(HandshakeFramingOutput, ProposalRef), ProposeSelfUpdateError<Provider::StorageError>>
    {
        let update_proposal = self
            .create_self_update_proposal_internal(
                provider,
                old_signer,
                new_signer,
                leaf_node_parameters,
            )
            .await?;
        let proposal = QueuedProposal::from_authenticated_content_by_ref(
            self.ciphersuite(),
            provider.crypto(),
            update_proposal.clone(),
        )?;
        let proposal_ref = proposal.proposal_reference();
        provider
            .storage()
            .queue_proposal(self.group_id(), &proposal_ref, &proposal)
            .await
            .map_err(ProposeSelfUpdateError::StorageError)?;
        self.proposal_store_mut().add(proposal);

        let framing = self
            .content_to_mls_message(update_proposal, provider)
            .await?;

        self.reset_aad();
        Ok((framing, proposal_ref))
    }

    /// Creates a proposal to update the own leaf node. The application can
    /// choose to update the credential, the capabilities, and the extensions by
    /// building the [`LeafNodeParameters`].
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`Self::propose_unconfirmed`] with
    /// [`Propose::Update`](crate::group::Propose::Update), which retains the
    /// handshake secret and returns the confirmation data.
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[openmls_traits::maybe_async]
    pub async fn propose_self_update<Provider: OpenMlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        signer: &S,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<(MlsMessageOut, ProposalRef), ProposeSelfUpdateError<Provider::StorageError>> {
        let (framing, proposal_ref) = self
            .propose_self_update_internal(
                provider,
                signer,
                None::<NewSignerBundle<'_, S>>,
                leaf_node_parameters,
            )
            .await?;
        Ok((framing.message, proposal_ref))
    }

    /// Creates an Update proposal that rotates the sender's signature key.
    ///
    /// In contrast to [`Self::propose_self_update`], this function allows
    /// updating the signature public key of the sender's leaf node. The
    /// produced MLS message's envelope is authenticated using `old_signer`
    /// (required because the sender's current leaf in the group tree still
    /// carries the old signature key), while the new leaf embedded in the
    /// `UpdateProposal` is self-signed by `new_signer.signer` so that it
    /// validates against its own `signature_key` field at the receiver.
    ///
    /// If `leaf_node_parameters` sets `credential_with_key`, it MUST equal
    /// `new_signer.credential_with_key`. If it is not set the new-signer credential
    /// is folded in automatically.
    ///
    /// Returns an error if there is a pending commit.
    ///
    /// Under the `virtual-clients-draft` feature this function is unavailable.
    /// Use [`Self::propose_self_update_with_new_signer_unconfirmed`], which
    /// retains the handshake secret and returns the confirmation data.
    #[cfg(any(not(feature = "virtual-clients-draft"), feature = "test-utils", test))]
    #[openmls_traits::maybe_async]
    pub async fn propose_self_update_with_new_signer<Provider: OpenMlsProvider, S: Signer>(
        &mut self,
        provider: &Provider,
        old_signer: &impl Signer,
        new_signer: NewSignerBundle<'_, S>,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<(MlsMessageOut, ProposalRef), ProposeSelfUpdateError<Provider::StorageError>> {
        let (framing, proposal_ref) = self
            .propose_self_update_internal(
                provider,
                old_signer,
                Some(new_signer),
                leaf_node_parameters,
            )
            .await?;
        Ok((framing.message, proposal_ref))
    }

    /// Like [`Self::propose_self_update_with_new_signer`], but retains the
    /// handshake secret and returns the [`HandshakeConfirmationData`] alongside
    /// the framed proposal, so a virtual client can confirm the proposal with
    /// [`MlsGroup::confirm_handshake_message`] once the Delivery Service has
    /// accepted it. The confirmation is `None` for a proposal framed as a
    /// plaintext PublicMessage.
    ///
    /// [`MlsGroup::confirm_handshake_message`]: crate::group::MlsGroup::confirm_handshake_message
    #[cfg(feature = "virtual-clients-draft")]
    #[openmls_traits::maybe_async]
    pub async fn propose_self_update_with_new_signer_unconfirmed<
        Provider: OpenMlsProvider,
        S: Signer,
    >(
        &mut self,
        provider: &Provider,
        old_signer: &impl Signer,
        new_signer: NewSignerBundle<'_, S>,
        leaf_node_parameters: LeafNodeParameters,
    ) -> Result<
        (
            MlsMessageOut,
            ProposalRef,
            Option<HandshakeConfirmationData>,
        ),
        ProposeSelfUpdateError<Provider::StorageError>,
    > {
        let (framing, proposal_ref) = self
            .propose_self_update_internal(
                provider,
                old_signer,
                Some(new_signer),
                leaf_node_parameters,
            )
            .await?;
        Ok((framing.message, proposal_ref, framing.confirmation))
    }
}
