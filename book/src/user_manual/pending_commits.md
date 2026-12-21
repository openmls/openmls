# Pending Commits

This document describes the lifecycle of pending commits in OpenMLS:
when a pending commit is created, when it should be merged or cleared,
and what happens when another commit is processed.

The terminology and examples follow the OpenMLS API and are intended to
describe behavior rather than prescribe an application-specific delivery
architecture.

> **Version note.** Some behavior described here depends on the OpenMLS
> release. In particular, `ProcessedMessageContent::OwnPendingCommit`
> (Section 5) requires **OpenMLS 0.9.0 or later**. The `CommitBuilder`
> pending-state check described in Section 1 was added after OpenMLS
> 0.10.0. Method names and feature availability should be checked against
> the version you target.

## 1. Creating a pending commit

A pending commit is created when a local operation creates a `Commit`
without immediately applying that commit to the local group state.

Commit-producing operations include:

- `add_members`
- `add_members_without_update`
- `remove_members`
- `swap_members`
- `self_update`
- `self_update_with_new_signer`
- `commit_to_pending_proposals`
- `update_group_context_extensions`
- The `commit_builder` path, when the resulting commit is staged with
  `stage_commit()`

For example, if the group is currently at epoch 10:

```text
Epoch 10
   |
   | add_members(...)
   v
Pending commit
   |
   v
Group remains at epoch 10
```

The commit represents the transition to the next epoch, but the local
group does not advance until the pending commit is merged.

Only one pending commit can exist at a time. While a pending commit
exists, the high-level operations that create a commit (`add_members`,
`add_members_without_update`, `remove_members`, `swap_members`,
`self_update`, `self_update_with_new_signer`,
`commit_to_pending_proposals`, and
`update_group_context_extensions`) and the `propose_*` operations
return an error wrapping `MlsGroupStateError::PendingCommit`.

In OpenMLS 0.10.0 and earlier, `CommitBuilder::build()` and
`build_with_new_signer()` did not check whether a commit was already
pending. Building and staging another commit could silently replace
the existing pending commit.

After OpenMLS 0.10.0, attempting to build another commit returns:

`CreateCommitError::GroupStateError(MlsGroupStateError::PendingCommit)`

Application messages can still be created while a commit is pending,
provided the group's proposal store contains no pending proposals.

Do not create a second commit while one is pending; merge or clear the
existing one first.

> **Note.** With the `virtual-clients-draft` feature enabled, the
> high-level committing convenience methods (`add_members`,
> `add_members_without_update`, `swap_members`, `remove_members`,
> `self_update`, `self_update_with_new_signer`,
> `commit_to_pending_proposals`, and
> `update_group_context_extensions`) are unavailable. Use
> `commit_builder` instead.

## 2. Merging a pending commit

Call `merge_pending_commit()` when the locally created commit has been
accepted by the application-level delivery mechanism.

```text
Create commit
    |
    v
Pending commit
    |
    | commit accepted
    v
merge_pending_commit()
    |
    v
New group state / new epoch
```

For example:

```text
Before:

Current epoch: 10
Pending commit: Commit for epoch 11

After merge_pending_commit():

Current epoch: 11
Pending commit: none
```

The important distinction is that **creating a commit and merging a
commit are separate operations**.

Creating the commit stages the state transition. Merging it makes that
state the current local group state.

If the group has no pending commit (for example, it is already
`Operational` because the commit was superseded), calling
`merge_pending_commit()` does nothing and returns `Ok(())`. If the
group is `Inactive` because this client was removed, or because a ReInit
commit suspended the group, it returns an error. Do not rely on the
no-op as a safety net; track the state of your own commits explicitly.

## 3. Clearing a pending commit

Call `clear_pending_commit()` when the locally created commit should be
abandoned.

A typical example is a delivery failure or an application-level
rejection:

```text
Create commit
    |
    v
Pending commit
    |
    | rejected / abandoned
    v
clear_pending_commit()
    |
    v
Original group state restored
```

For example:

```text
Before:

Current epoch: 10
Pending commit: Commit for epoch 11

After clear_pending_commit():

Current epoch: 10
Pending commit: none
```

Clearing a pending commit does not advance the group epoch. It generally
restores the local group state to the state it had before the commit
was staged.

See also [Discarding commits](discarding_commits.md) for additional
cleanup that may be needed, for example when handling pre-shared keys
or signature-key updates.

**Only clear a commit that is known not to have been accepted.** If the
commit may already have been delivered to other members (for example, a
publish that timed out but actually succeeded), clearing it can leave
you out of sync with the rest of the group, because they may advance to
epoch 11 while you remain at epoch 10. In that situation the client also
lacks the key material to encrypt or decrypt group messages.

After clearing, the group state is generally restored to its
pre-commit state. Proposals that were already in the proposal store
before the commit was staged remain available and can be included in a
subsequent commit by default. However, application-managed state and
other external side effects may require separate cleanup.

## 4. Another member's commit arrives first

A pending commit does not reserve the next epoch for the local member.

Consider two members, Alice and Bob:

```text
Alice                           Bob

Epoch 10                        Epoch 10
   |                               |
   | create commit                 | create commit
   v                               v
Pending Alice commit          Bob's commit
   |                               |
   |                               |
   |<--------- Bob's commit -------|
   |
   v
process Bob's commit
```

Processing another member's commit takes two steps:

1. `process_message()` validates the commit and returns it as a staged
   commit. At this point the group state has not changed, and Alice's
   pending commit still exists.

2. Merging the staged commit (`merge_staged_commit()`) applies Bob's
   commit and advances the epoch. As part of this transition,
   OpenMLS clears Alice's superseded pending commit. The resulting
   group state is `Operational` if Alice remains a member, or
   `Inactive` if Alice was removed. A commit that contains a ReInit
   proposal also leaves the old group `Inactive` for every member,
   including members who were not removed: `is_active()` is false, and
   `merge_pending_commit()` returns
   `MergePendingCommitError::MlsGroupStateError(MlsGroupStateError::UseAfterEviction)`.

The resulting state is:

```text
Before:

Epoch 10
Pending Alice commit

       |
       | process_message(Bob's commit) -> staged commit
       | merge_staged_commit()
       v

After:

Epoch 11
No pending commit
Bob's commit is the current commit
```

The application must not subsequently call `merge_pending_commit()` for
Alice's old pending commit. That pending commit has already been
superseded.

The clearing of the pending commit is performed by OpenMLS as part of
merging the other member's staged commit; the application does not need
to call `clear_pending_commit()` itself. If your application declines to
merge the staged commit, Alice's pending commit remains in place.

## 5. The local commit is received back

In a delivery-service architecture, the commit created by a member may
be delivered back to that same member.

**Requires OpenMLS 0.9.0 or later.** From 0.9.0, if the received commit
was authored by this client, is sent as a `PublicMessage`, and matches
the group's pending commit, `process_message()` returns
`ProcessedMessageContent::OwnPendingCommit` rather than treating it as
an unrelated remote commit. Callers should then merge the existing
pending commit with `merge_pending_commit()`.

In earlier versions this variant does not exist, and the application
is responsible for recognizing its own echoed messages and merging the
pending commit itself.

**With the default wire format policy (ciphertext), commits are sent as
`PrivateMessage`s, and an echoed own commit is reported as
`ProcessedMessageContent::OwnPrivateMessage`, not `OwnPendingCommit`.**
OpenMLS cannot decrypt a message this client sent itself, so it does not
inspect the content. In this configuration the application must
recognize that the echoed message is its own commit (for example by
tracking what it sent) and then call `merge_pending_commit()`.

The processing flow for a matching `PublicMessage` commit is:

```text
Create local commit
       |
       v
Pending commit
       |
       | send to delivery service
       v
Commit delivered back to creator
       |
       v
process_message() -> OwnPendingCommit
       |
       v
merge_pending_commit()
       |
       v
New group epoch
```

The application should merge the existing pending commit rather than
create or process a second local state transition.

Notes:

- Echoed own messages that are not matching commits (for example,
  application messages sent by this client) are reported through a
  separate variant, `ProcessedMessageContent::OwnPrivateMessage`,
  which was also introduced in 0.9.0. In earlier versions these
  surfaced as a `CannotDecryptOwnMessage` error.

- Applications that may use either wire format should handle both
  `OwnPendingCommit` and `OwnPrivateMessage`.

- From 0.9.0 on, an own `PublicMessage` commit that does **not** match
  the pending commit (for example because the pending commit was
  cleared) is staged as a regular commit if it has no update path. If
  it has an update path, `process_message()` returns an error
  (`StageCommitError::OwnCommitMismatch`), because the path was
  encrypted to other members and cannot be decrypted by its author.

## 6. Proposals are not pending commits

Proposal-producing operations do not create a pending commit.

For example:

```text
propose_add_member(...)
```

creates a proposal:

```text
Proposal
   |
   v
No pending commit
```

A later commit can include that proposal.

Therefore:

```text
Proposal != Pending commit
```

A proposal does not require `merge_pending_commit()` or
`clear_pending_commit()`. However, while a pending commit exists, new
proposals cannot be created either (see Section 1).

## 7. External commits

External commits do not leave a pending commit behind.

`external_commit_builder()` (and the deprecated `join_by_external_commit`)
merge the commit inside `finalize()`. The returned `MlsGroup` is already
in the new epoch and operational, so `merge_pending_commit()` must not be
called and there is nothing to clear with `clear_pending_commit()`.

``` text
external_commit_builder()...finalize()
          |
          v
New group state (already merged)
```

Because the merge happens locally before the commit is sent, a rejected
external commit cannot be rolled back. The recovery path is to discard
the `MlsGroup` and create a new group state from the latest group
information.

## 8. Lifecycle summary

### Local commit accepted

``` text
Create commit
    |
    v
Pending commit
    |
    | accepted
    v
merge_pending_commit()
    |
    v
Epoch advances
```

### Local commit rejected

``` text
Create commit
    |
    v
Pending commit
    |
    | rejected (known not accepted) / abandoned
    v
clear_pending_commit()
    |
    v
Epoch unchanged
```

### Another member commits first

``` text
Create local commit
    |
    v
Pending commit
    |
    | receive another member's commit
    v
process_message() -> staged commit
    |
    | merge_staged_commit()
    v
Pending commit cleared by OpenMLS
    |
    v
Other commit becomes current
    |
    v
Epoch advances
```

### Own commit is received back (OpenMLS 0.9.0+, `PublicMessage` only)

With `PrivateMessage` (the default policy) the echo surfaces as
`OwnPrivateMessage` instead; the application must identify whether it
corresponds to the pending commit before calling
`merge_pending_commit()`.

```text
Create local commit
   |
   v
Pending commit
   |
   | own matching commit received
   v
OwnPendingCommit
   |
   v
merge_pending_commit()
   |
   v
Epoch advances
```

## 9. Key points

- Commit creation stages a local state transition.
- A pending commit does not by itself advance the local group state.
- A pending commit prevents creating another commit or proposal until
  it is merged or cleared.
- Application messages can be created while a commit is pending only
  when the proposal store contains no pending proposals.
- From OpenMLS 0.9.0 on, a member receiving its own matching pending
  commit as a `PublicMessage` is notified through `OwnPendingCommit`.
  The application should then merge the existing pending commit using
  `merge_pending_commit()`.
- For `PrivateMessage` (the default), an echoed message is reported
  as `OwnPrivateMessage`. Since this variant can also represent the
  application's own messages, the application must identify whether
  the echoed message corresponds to its pending commit before calling
  `merge_pending_commit()`.
- An old pending commit must not be merged after it has been
  superseded by another member's commit.
- Proposals do not create pending commits.
- External commits are merged in `finalize()` and do not create a
  pending commit.
