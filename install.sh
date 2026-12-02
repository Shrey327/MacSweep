#!/bin/bash
# Install the latest Mac Sweep release into /Applications (or $MACSWEEP_INSTALL_DIR).
set -euo pipefail

REPO="Shrey327/MacSweep"
APP_NAME="Mac Sweep.app"
DEST="${MACSWEEP_INSTALL_DIR:-/Applications}"
REQUESTED="${MACSWEEP_VERSION:-latest}"

say() { printf '%s\n' "$*" >&2; }
die() { say "Error: $*"; exit 1; }

for tool in curl unzip shasum xattr ditto; do
  command -v "$tool" >/dev/null 2>&1 || die "Required tool not found: $tool"
done

api="https://api.github.com/repos/$REPO/releases/$REQUESTED"
say "Fetching release info from $api ..."
release_json="$(curl -fsSL --retry 2 "$api")" || die "Could not reach GitHub. Check your internet connection."

tag="$(printf '%s\n' "$release_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
[ -n "$tag" ] || die "Could not determine the release tag."
version="${tag#v}"
asset="MacSweep-${version}-universal.zip"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/macsweep-install.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

say "Downloading $asset ($tag) ..."
curl -fL --retry 2 --progress-bar \
  "https://github.com/$REPO/releases/download/$tag/$asset" -o "$tmp/$asset"
curl -fsSL --retry 2 \
  "https://github.com/$REPO/releases/download/$tag/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"

say "Verifying checksum ..."
(cd "$tmp" && shasum -a 256 -c SHA256SUMS.txt) || die "Checksum verification failed. Do not install this file."

say "Extracting ..."
unzip -q "$tmp/$asset" -d "$tmp/unpacked"
[ -d "$tmp/unpacked/$APP_NAME" ] || die "Archive did not contain $APP_NAME"

# The release is ad hoc signed, not notarized. Clear the download quarantine so
# macOS does not block the first launch (same as right-click > Open).
xattr -dr com.apple.quarantine "$tmp/unpacked/$APP_NAME" 2>/dev/null || true

mkdir -p "$DEST"
target="$DEST/$APP_NAME"
if [ -e "$target" ]; then
  say "Replacing existing app at $target"
  rm -rf "$target"
fi
ditto "$tmp/unpacked/$APP_NAME" "$target"

say ""
say "Installed: $target"
say "Open it with: open -a 'Mac Sweep'"
say "If macOS still blocks it: System Settings > Privacy & Security > Open Anyway."
