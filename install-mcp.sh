#!/bin/sh
# Install agentgate-mcp — one-shot, Rust only, no root.
# Always downloads the tagged source into a scratch dir, builds the mcp crate
# and removes the scratch dir on exit.
#   ./install-mcp.sh        # or: curl -sL <tag>/install-mcp.sh | sh
# Requires cargo + Rust 1.89+. Installs into ~/.cargo/bin.
# AGENTGATE_TAG overrides the tag to install (default v0.1.0-alpha.1).
set -eu

if ! command -v cargo >/dev/null 2>&1; then
  echo "need cargo + Rust 1.89+ — install via https://rustup.rs" >&2
  exit 1
fi

tag="${AGENTGATE_TAG:-v0.1.0-alpha.1}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone --quiet --depth 1 --branch "$tag" "https://github.com/Armanoide/agentgate.git" "$tmp/agentgate"
cd "$tmp/agentgate/crates/mcp"
cargo install --path . --locked

echo "✓ agentgate-mcp installed"
echo "→ make sure ~/.cargo/bin is on PATH (export PATH=\"\$HOME/.cargo/bin:\$PATH\")"
echo "→ enroll it in your global opencode config (~/.config/opencode/opencode.json) — see docs/guide/quickstart.md (MCP approval surface)"
