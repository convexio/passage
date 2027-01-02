#!/usr/bin/env bash
# Render curated release notes for a `cli-vX.Y.Z` tag from CHANGELOG.md
# (falling back to git commit subjects if the version section is missing),
# plus concise install and SHA256SUMS verification snippets.
#
# Usage: scripts/render-release-notes.sh <tag> [changelog_path]
set -euo pipefail

TAG="${1:-}"
CHANGELOG="${2:-CHANGELOG.md}"
if [ -z "$TAG" ]; then
  echo "Usage: $0 <tag> [changelog_path]" >&2
  exit 2
fi

VERSION="${TAG#cli-v}"
VERSION="${VERSION#v}"
BASE_URL="https://github.com/convexio/passage/releases/download/${TAG}"

section=""
if [ -f "$CHANGELOG" ]; then
  section="$(python3 - "$CHANGELOG" "$VERSION" <<'PY'
import re, sys

path, version = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8").read()
pat = re.compile(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", re.M | re.S)
m = pat.search(text)
if m:
    print(m.group(1).strip())
PY
)"
fi

if [ -z "$section" ]; then
  prev_tag="$(git tag --list 'cli-v*' --sort=-v:refname | awk -v cur="$TAG" '$0 != cur { print; exit }')"
  if [ -n "$prev_tag" ]; then
    section="### Changes since \`${prev_tag}\`"$'\n\n'"$(git log --no-merges --format='- %s' "${prev_tag}..HEAD" | head -n 40)"
  else
    section="### Highlights"$'\n\n'"- Passage CLI and Linux passkey services release \`${VERSION}\`."
  fi
fi

cat <<EOF
${section}

### Install & Verify

**secureblue / Fedora Atomic (zero-dependency \`.rpm\`):**
\`\`\`sh
curl -fsSLO "${BASE_URL}/passage-${VERSION}-1.x86_64.rpm"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
run0 rpm-ostree install "./passage-${VERSION}-1.x86_64.rpm"
systemctl reboot
# After reboot (uhid and passage-uhid-broker.service start automatically via preset):
systemctl --user enable --now passage-fido.service
\`\`\`

**Fedora / RHEL, Debian / Ubuntu, Arch Linux:**
- RPM: \`sudo dnf install ./passage-${VERSION}-1.x86_64.rpm\` (or \`.aarch64.rpm\`)
- DEB: \`sudo apt install ./passage_${VERSION}-1_amd64.deb\` (or \`_arm64.deb\`)
- Arch: \`sudo pacman -U ./passage-${VERSION}-1-x86_64.pkg.tar.zst\` (or \`-aarch64.pkg.tar.zst\`)

**macOS / Linux (Homebrew):**
\`\`\`sh
brew install convexio/tap/passage
\`\`\`

See the [Linux Passkeys Guide](https://convexio.github.io/passage/linux-passkeys/) for GNOME / Trivalent / Chrome / \`credentialsd\` setup details.
EOF
