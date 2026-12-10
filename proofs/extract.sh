#!/bin/sh
# Extracts the three proof scenarios of `hax.toml`, in dependency order, and
# applies each project's post-extraction fix-up.
#
# WORKAROUND: the charon release that hax pins (nightly-2026.10.31) runs
# rustc 1.93, below the workspace `rust-version`, and cargo refuses to build
# the packages (`--ignore-rust-version` cannot be passed through hax). The
# extracted code needs nothing newer, so this script lowers `rust-version` in
# the workspace `Cargo.toml` for the duration of the extraction only.
# Undo: drop the `sed` / restore lines once charon's rustc reaches it.
set -eu
cd "$(dirname "$0")/.."

if [ -e Cargo.toml.extract-orig ]; then
  echo "Cargo.toml.extract-orig exists (an interrupted run): restore it first" >&2
  exit 1
fi
cp Cargo.toml Cargo.toml.extract-orig
trap 'mv Cargo.toml.extract-orig Cargo.toml' EXIT
trap 'exit 130' INT TERM HUP
sed 's/^rust-version = ".*"$/rust-version = "1.93.0"/' Cargo.toml.extract-orig > Cargo.toml

cargo hax extract traits-codec basic-credential-codec openmls-codec
for p in traits/proofs/traits-codec/lean \
         basic_credential/proofs/basic-credential-codec/lean \
         openmls/proofs/openmls-codec/lean; do
  sh "$p/scripts/post_extract.sh"
done
