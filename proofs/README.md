# Proofs of the tls_codec impls of OpenMLS

Lean proofs that the tls_codec (de)serializers of `openmls_traits`,
`openmls_basic_credential` and `openmls` satisfy the tls_codec specs (panic
freedom, round trip, ...). The Rust code is extracted with hax (hax -> charon
-> aeneas -> Lean) against the Lean model of tls_codec, the `TlsCodec` Lean
project of the tls_codec fork that the workspace `Cargo.toml` patches tls_codec
to ([cryspen/formats](https://github.com/cryspen/formats), branch
`pr/tls_codec-verification`).

| Scenario (`hax.toml`)    | Crate                      | Lean project                                         |
|--------------------------|----------------------------|------------------------------------------------------|
| `traits-codec`           | `openmls_traits`           | `traits/proofs/traits-codec/lean` (`TraitsCodec`)     |
| `basic-credential-codec` | `openmls_basic_credential` | `basic_credential/proofs/basic-credential-codec/lean` |
| `openmls-codec`          | `openmls`                  | `openmls/proofs/openmls-codec/lean`                   |

Each Lean project requires TlsCodec from git (same cryspen/formats revision as
the Cargo patch), which brings the aeneas Lean library (cryspen/aeneas
`fdaef843`), hax-lean (`v0.3.41`) and mathlib; the two downstream projects also
require `TraitsCodec` by relative path. Each project has its own
`.lake/packages`.

## Scope and assumptions

- Covered: the tls_codec impls (`Size`, `Serialize`, `Deserialize`,
  `DeserializeBytes`, `SerializeBytes` where present) of the wire types of
  `openmls_traits` (`SignatureScheme`, `HpkeCiphertext`, `HpkePrivateKey`,
  `VerifiableCiphersuite`, `Ciphersuite`), of `SignatureKeyPair`, and of the
  `openmls` types listed in the `openmls-codec` scenario of `hax.toml`
  (versions, ciphersuite, credentials, extensions). Each satisfies the
  tls_codec trait contracts (panic freedom, lengths, consumed bytes), and the
  round-trip / decoder-agreement lemmas of `*/src/codec_specs.rs` (the files list
  what is left out: `Extension` and `Extensions<T>`, which go through the
  assumed `RatchetTreeExtension` codec, `LastResortExtension`'s `NonEmptyStd`
  (empty encoding) and `UnknownExtension`'s decoder agreement (no byte-slice
  decoder)).
- Not covered: the round trips assume that encoding succeeds; no contract says
  that encoding succeeds when the lengths fit. The specs relate the encoder and
  the decoders to each other, not to the RFC 9420 byte layout. Other wire types
  (tree, messages, framing) are not in scope.
- Default features only: the variants behind `draft-ietf-mls-pq-ciphersuites`
  (post-quantum `SignatureScheme` / `Ciphersuite` values), `extensions-draft`
  (`AppDataDictionary`, `AppDataUpdate`, `AppEphemeral`) and the other draft
  features are not extracted.
- tls_codec is verified with its `mls` and `std` features, on 64-bit targets
  (`numBits_eq_64`), for in-memory readers and writers (its README).
- Assumptions (each project's `Assumptions/` and `scripts/axiom_whitelist.txt`,
  checked by `scripts/AxiomGate.lean`): `equal_ct` compares the bytes
  (`EqualCtSpec`), the derived `Debug` of three enums returns `Ok`
  (`FmtAssumptions`), the `RatchetTreeExtension` codec satisfies its contracts
  (`RatchetTreeSpecs`; aeneas cannot extract its mutually recursive codec), and
  TlsCodec's own (`size_of` values, 64-bit `usize` (`numBits_eq_64`)).

## Requirements

- Rust (rustup) and `cargo-hax` 0.5.0 (`cargo hax extract`), Lean via elan (the
  toolchain of the projects' `lean-toolchain`), `perl` (`post_extract.sh`) and
  `python3` (`check_statements.py`).
- `protoc` only for workspace-wide cargo builds (the `interop_client` crate);
  the extraction and the per-crate tests do not need it.

## Replay

All commands run from the repository root.

1. Fetch the Lean dependencies of each project (TlsCodec, aeneas, hax, mathlib
   and its build cache). Needed before extracting: the scenarios read
   TlsCodec's `translation.json` from `.lake/packages/TlsCodec`.

       for p in traits/proofs/traits-codec/lean \
                basic_credential/proofs/basic-credential-codec/lean \
                openmls/proofs/openmls-codec/lean; do
         (cd $p && lake exe cache get)
       done

2. Extract the three scenarios in dependency order and apply the
   post-extraction fix-up of each project (the script also works around
   charon's rustc being older than the workspace `rust-version`, see its
   header):

       sh proofs/extract.sh

   The extraction rewrites the `Extraction/` folders, the
   `<Project>/Extraction.lean` files and the `translation.json` files (and
   checks the other hax-managed files); the working tree must stay clean
   (identical extraction, `Cargo.toml` restored):

       git status --short

3. Build each project and run its gates, from the project directory, in the
   order traits, basic_credential, openmls (`lake build` first: the gates need
   the built modules):

       lake build                              # the proofs
       lake build TlsCodec.Tools.AxiomGate     # the gate's tool (not imported by the proofs)
       lake env lean scripts/AxiomGate.lean    # axioms vs scripts/axiom_whitelist.txt
       python3 scripts/check_statements.py     # proved statements = generated obligations

   Expected: no error and no `declaration uses sorry`; the axiom gates report
   7, 7 and 24 axioms used, all whitelisted; `check_statements.py` reports 48,
   9 and 195 statements with 0 problems. Each project builds its own copy of
   TlsCodec, aeneas and hax-lean (about a quarter of an hour each once mathlib
   comes from its cache) and prints many linter and deprecation warnings
   (mostly `mvcgen`, deprecated in Lean 4.35).

The Rust side builds and tests as usual (`cargo test -p openmls -p
openmls_traits -p openmls_basic_credential`, clippy). In OpenMLS's
own code the only runtime change is the saturating sum in
`Extension::tls_serialized_len`; the `[patch]` also builds OpenMLS against the
tls_codec fixes of the tls_codec verification branch (length, varint and I/O
error fixes, derive hardening).
