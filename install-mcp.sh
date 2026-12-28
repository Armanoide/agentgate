#!/bin/sh
# Install agentgate-mcp from the GitHub release assets — no Rust, no root.
#   ./install-mcp.sh
#   curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh
# Installs to ~/.local/bin/agentgate-mcp. AGENTGATE_TAG overrides the tag
# (default: latest GitHub release). Linux/macOS (x86_64, aarch64) only for now.
# Verifies SHA256SUMS before install.
set -eu

version="${AGENTGATE_TAG:-}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    echo "need curl or wget" >&2
    exit 1
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "need sha256sum or shasum" >&2
    exit 1
  fi
}

api="https://api.github.com/repos/Armanoide/agentgate"
if [ -z "$version" ]; then
  fetch "$api/releases/latest" "$tmp/release.json" || fetch "$api/releases?per_page=1" "$tmp/release.json"
  version="$(sed -n 's/^ *"tag_name": *"\([^"]*\)".*/\1/p' "$tmp/release.json" | head -1)"
fi
if [ -z "$version" ]; then
  echo "no release tag found" >&2
  exit 1
fi
case "$version" in v*) ;; *) version="v$version" ;; esac

os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "unsupported OS: $os" >&2; exit 1 ;;
esac
case "$arch" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac
case "$os" in
  linux) target="${arch}-unknown-linux-gnu" ;;
  darwin) target="${arch}-apple-darwin" ;;
esac

asset="agentgate-${version}-${target}.tar.gz"
base="https://github.com/Armanoide/agentgate/releases/download/${version}"
fetch "$base/$asset" "$tmp/$asset"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
expected="$(awk -v f="$asset" '$2 == f { print $1; exit }' "$tmp/SHA256SUMS")"
if [ -z "$expected" ]; then
  echo "SHA256SUMS has no entry for $asset" >&2
  exit 1
fi
actual="$(sha256 "$tmp/$asset")"
if [ "$actual" != "$expected" ]; then
  echo "checksum mismatch for $asset" >&2
  exit 1
fi

mkdir "$tmp/unpack"
tar -xzf "$tmp/$asset" -C "$tmp/unpack"
mkdir -p "$HOME/.local/bin"
install -m 0755 "$tmp/unpack/agentgate-mcp" "$HOME/.local/bin/agentgate-mcp"

echo "✓ agentgate-mcp installed to $HOME/.local/bin/agentgate-mcp"
echo "→ make sure $HOME/.local/bin is on PATH (export PATH=\"\$HOME/.local/bin:\$PATH\")"
echo "→ enroll it in your global opencode config (~/.config/opencode/opencode.json) — see docs/guide/getting-started.md (MCP approval surface)"
