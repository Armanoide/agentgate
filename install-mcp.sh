#!/bin/sh
# Install agentgate-mcp — one-shot, Rust only, no root.
# Always downloads the tagged source into a scratch dir, builds the mcp crate
# and removes the scratch dir on exit.
#   ./install-mcp.sh        # or: curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh
# Requires cargo + Rust 1.89+. Installs into ~/.cargo/bin.
# AGENTGATE_TAG overrides the tag to install (default: the latest v0.1.0-alpha.* tag from origin, auto-detected).
set -eu

if ! command -v cargo >/dev/null 2>&1; then
  echo "need cargo + Rust 1.89+ — install via https://rustup.rs" >&2
  exit 1
fi

if [ -z "${AGENTGATE_TAG:-}" ]; then
  tag="$(git ls-remote --tags https://github.com/Armanoide/agentgate.git 'refs/tags/v0.1.0-alpha.*' \
    | grep -v '\^{}' \
    | awk '{print $2}' \
    | sed 's|refs/tags/||' \
    | sort -V \
    | tail -1)"
else
  tag="$AGENTGATE_TAG"
fi
if [ -z "$tag" ]; then
  echo "no v0.1.0-alpha.* tag found on origin" >&2
  exit 1
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone --quiet --depth 1 --branch "$tag" "https://github.com/Armanoide/agentgate.git" "$tmp/agentgate"
cd "$tmp/agentgate/crates/mcp"
cargo install --path . --locked

echo "✓ agentgate-mcp installed"
echo "→ make sure ~/.cargo/bin is on PATH (export PATH=\"\$HOME/.cargo/bin:\$PATH\")"
echo "→ enroll it in your global opencode config (~/.config/opencode/opencode.json) — see docs/guide/getting-started.md (MCP approval surface)"
