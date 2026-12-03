#!/usr/bin/env bash
# Prints the release notes for a version: direct download links, then its CHANGELOG.md section.
# Usage: release-notes.sh <version> <owner/repo>   (version without the leading "v")
# Asset names must match the ones produced by .github/workflows/release.yml.
set -euo pipefail

VERSION="${1:?version}"
REPO="${2:?owner/repo}"
BASE="https://github.com/${REPO}/releases/download/v${VERSION}"

link() { printf '[%s](%s/%s)' "$1" "$BASE" "$2"; }

cat <<EOF
## Download

| | Desktop app | Command line |
|---|---|---|
| **macOS** | $(link "Installer (.dmg, universal)" "keyp-desktop-${VERSION}-macos-universal.dmg") | $(link "Apple silicon" "keyp-${VERSION}-macos-arm64.tar.gz") · $(link "Intel" "keyp-${VERSION}-macos-x86_64.tar.gz") |
| **Windows** | $(link "Installer (.exe)" "keyp-desktop-${VERSION}-windows-x86_64-setup.exe") | $(link "x86_64 (.zip)" "keyp-${VERSION}-windows-x86_64.zip") |
| **Linux** | $(link "AppImage" "keyp-desktop-${VERSION}-linux-x86_64.AppImage") · $(link ".deb" "keyp-desktop-${VERSION}-linux-x86_64.deb") | $(link "x86_64 (.tar.gz)" "keyp-${VERSION}-linux-x86_64.tar.gz") |

Every file has a \`.sha256\` checksum next to it: \`shasum -a 256 -c <file>.sha256\`.
EOF

# The section between "## [VERSION]" and the next "## [" heading (or the link definitions at the
# end of the file); empty for test builds (rc).
SECTION="$(awk -v v="## [${VERSION}]" '
  index($0, "## [") == 1 { if (found) exit; found = (index($0, v) == 1); next }
  /^\[[^]]+\]: / { if (found) exit }
  found
' CHANGELOG.md)"

printf '\n## What'"'"'s new\n'
if [ -n "$(printf '%s' "$SECTION" | tr -d '[:space:]')" ]; then
  printf '%s\n' "$SECTION"
else
  # shellcheck disable=SC2016 # the backticks are Markdown
  printf '\nTest build: see [`CHANGELOG.md`](https://github.com/%s/blob/v%s/CHANGELOG.md).\n' "$REPO" "$VERSION"
fi
