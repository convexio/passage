#!/usr/bin/env bash
# publish-linux-repos.sh: build GPG-signed RPM (`createrepo_c` + `repomd.xml.asc`) and
# APT (`dpkg-scanpackages` + `apt-ftparchive` + `InRelease` / `Release.gpg`) repositories
# for dl.passage.convexio.de from a release dist directory.
#
# Usage:
#   GPG_KEY_FILE=key.asc scripts/publish-linux-repos.sh <dist-dir> <repo-work-dir>
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
DIST="${1:?usage: publish-linux-repos.sh DIST REPO_WORK}"
WORK="${2:?usage: publish-linux-repos.sh DIST REPO_WORK}"
: "${GPG_KEY_FILE:?set GPG_KEY_FILE}"

GNUPGHOME="$(mktemp -d)"
chmod 0700 "$GNUPGHOME"
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT

gpg --batch --quiet --import "$GPG_KEY_FILE"
key="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr/{print $10; exit}')"
[ -n "$key" ] || { echo "publish-linux-repos: no secret GPG key imported" >&2; exit 1; }

# Verify imported signing key fingerprint matches the committed public key.
committed_fpr="$(gpg --batch --show-keys --with-colons "$ROOT/cli/packaging/linux/passage-packages.asc" | awk -F: '/^fpr/{print $10; exit}')"
if [ "$key" != "$committed_fpr" ]; then
  echo "publish-linux-repos: signing key fingerprint ($key) does not match cli/packaging/linux/passage-packages.asc ($committed_fpr)" >&2
  exit 1
fi

sign() { gpg --batch --yes --quiet --local-user "$key" --digest-algo SHA512 "$@"; }

apt="${WORK}/apt"
rpm="${WORK}/rpm/stable"
mkdir -p "${apt}/pool/stable" "${rpm}"

# Refresh APT pool and metadata.
rm -f "${apt}/pool/stable"/passage_*.deb
cp "${DIST}"/passage_*.deb "${apt}/pool/stable/"

for arch in amd64 arm64; do
  dir="${apt}/dists/stable/main/binary-${arch}"
  mkdir -p "$dir"
  (cd "$apt" && dpkg-scanpackages --multiversion --arch "$arch" "pool/stable" /dev/null 2>/dev/null) >"${dir}/Packages"
  grep -q "^Package: passage\$" "${dir}/Packages" || {
    echo "publish-linux-repos: missing ${arch} passage deb in ${DIST}" >&2
    exit 1
  }
  gzip -9nkf "${dir}/Packages"
done

(
  cd "${apt}/dists/stable"
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=Convexio \
    -o APT::FTPArchive::Release::Label="Convexio Passage" \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
    -o APT::FTPArchive::Release::Components=main \
    release . >Release
  sign --clearsign -o InRelease Release
  sign --armor --detach-sign -o Release.gpg Release
)

# Refresh RPM pool and signed repodata.
rm -f "${rpm}"/passage-*.rpm
cp "${DIST}"/passage-*.rpm "${rpm}/"
rm -rf "${rpm}/repodata"
createrepo_c --quiet "${rpm}"
sign --armor --detach-sign -o "${rpm}/repodata/repomd.xml.asc" "${rpm}/repodata/repomd.xml"

cp "$ROOT/cli/packaging/linux/passage-packages.asc" "${WORK}/passage-packages.asc"
cp "$ROOT/cli/packaging/linux/convexio-passage.repo" "${WORK}/passage.repo"

echo "Built signed Passage APT and RPM repositories (key=${key}) in ${WORK}"
