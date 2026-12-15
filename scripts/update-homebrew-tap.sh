#!/usr/bin/env bash
# Render Formula/passage.rb from a release's SHA256SUMS and push it to
# github.com/convexio/homebrew-tap when HOMEBREW_TAP_SSH_KEY_B64 or
# HOMEBREW_TAP_TOKEN is set.
#
# Usage: update-homebrew-tap.sh [--dry-run] <VERSION> <SHA256SUMS> [TAP_REPO]
set -euo pipefail

DRY_RUN=0
POSITIONAL=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -*)
      echo "update-homebrew-tap.sh: unknown option: $1" >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

VERSION="${POSITIONAL[0]:-${VERSION:-}}"
SHA256SUMS_PATH="${POSITIONAL[1]:-${SHA256SUMS:-}}"
TAP_REPO="${POSITIONAL[2]:-${TAP_REPO:-github.com/convexio/homebrew-tap}}"

VERSION="${VERSION#cli-v}"
VERSION="${VERSION#v}"
if [ -z "$VERSION" ] || [ -z "$SHA256SUMS_PATH" ]; then
  echo "Usage: update-homebrew-tap.sh [--dry-run] <VERSION> <SHA256SUMS> [TAP_REPO]" >&2
  exit 2
fi
if [ ! -f "$SHA256SUMS_PATH" ]; then
  echo "update-homebrew-tap.sh: SHA256SUMS not found: $SHA256SUMS_PATH" >&2
  exit 1
fi

sha_of() {
  local file="$1"
  local sha
  sha="$(awk -v f="$file" '$2 == f || $2 == ("*" f) { print $1; exit }' "$SHA256SUMS_PATH")"
  if [[ ! "$sha" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "update-homebrew-tap.sh: missing or invalid sha256 for $file in $SHA256SUMS_PATH" >&2
    exit 1
  fi
  printf '%s' "$sha"
}

SHA_DARWIN_ARM64="$(sha_of "passage-${VERSION}-aarch64-apple-darwin.tar.xz")"
SHA_DARWIN_X64="$(sha_of "passage-${VERSION}-x86_64-apple-darwin.tar.xz")"
SHA_LINUX_ARM64="$(sha_of "passage-${VERSION}-aarch64-unknown-linux-musl.tar.xz")"
SHA_LINUX_X64="$(sha_of "passage-${VERSION}-x86_64-unknown-linux-musl.tar.xz")"

BASE_URL="https://github.com/convexio/passage/releases/download/cli-v${VERSION}"

render_formula() {
  cat <<EOF
class Passage < Formula
  desc "Native age-backed password manager with post-quantum remote transfer and QR device pairing"
  homepage "https://github.com/convexio/passage"
  version "${VERSION}"
  license "MIT"

  conflicts_with "passage", because: "both install a \`passage\` binary"

  on_macos do
    on_arm do
      url "${BASE_URL}/passage-${VERSION}-aarch64-apple-darwin.tar.xz"
      sha256 "${SHA_DARWIN_ARM64}"
    end
    on_intel do
      url "${BASE_URL}/passage-${VERSION}-x86_64-apple-darwin.tar.xz"
      sha256 "${SHA_DARWIN_X64}"
    end
  end

  on_linux do
    on_arm do
      url "${BASE_URL}/passage-${VERSION}-aarch64-unknown-linux-musl.tar.xz"
      sha256 "${SHA_LINUX_ARM64}"
    end
    on_intel do
      url "${BASE_URL}/passage-${VERSION}-x86_64-unknown-linux-musl.tar.xz"
      sha256 "${SHA_LINUX_X64}"
    end
  end

  def install
    bin.install "passage"
    generate_completions_from_executable(bin/"passage", "completions")
    man_dir = buildpath/"man"
    system bin/"passage", "mangen", man_dir
    man1.install Dir[man_dir/"*.1"]
  end

  test do
    ENV["PASSAGE_DIR"] = testpath/"store"
    ENV["PASSAGE_IDENTITIES_FILE"] = testpath/"identities"
    system bin/"passage", "init", "--no-git"
    pipe_output("#{bin}/passage insert --multiline Email/test", "hunter2\n", 0)
    assert_path_exists testpath/"store/Email/test.age"
    assert_equal "hunter2", shell_output("#{bin}/passage show Email/test").chomp
  end
end
EOF
}

if [ "$DRY_RUN" -eq 1 ] || { [ -z "${HOMEBREW_TAP_SSH_KEY_B64:-}" ] && [ -z "${HOMEBREW_TAP_TOKEN:-}" ]; }; then
  if [ "$DRY_RUN" -eq 0 ]; then
    echo "update-homebrew-tap.sh: neither HOMEBREW_TAP_SSH_KEY_B64 nor HOMEBREW_TAP_TOKEN set; printing formula only" >&2
  fi
  render_formula
  exit 0
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

b64_decode() {
  if printf 'YQ==' | base64 --decode >/dev/null 2>&1; then
    base64 --decode
  else
    base64 -D
  fi
}

export GIT_TERMINAL_PROMPT=0
TAP_SLUG="${TAP_REPO%.git}"
if [ -n "${HOMEBREW_TAP_SSH_KEY_B64:-}" ]; then
  SSH_KEY="$WORK_DIR/deploy_key"
  printf '%s' "$HOMEBREW_TAP_SSH_KEY_B64" | b64_decode >"$SSH_KEY"
  chmod 0600 "$SSH_KEY"
  export GIT_SSH_COMMAND="ssh -i $SSH_KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$WORK_DIR/known_hosts"
  TAP_HOST="${TAP_SLUG%%/*}"
  TAP_PATH="${TAP_SLUG#*/}"
  if [ "$TAP_HOST" = "github.com" ]; then
    TAP_URL="ssh://git@ssh.github.com:443/${TAP_PATH}.git"
  else
    TAP_URL="git@${TAP_HOST}:${TAP_PATH}.git"
  fi
else
  ASKPASS="$WORK_DIR/askpass.sh"
  cat >"$ASKPASS" <<'EOF'
#!/usr/bin/env bash
case "$1" in
Username*) printf 'x-access-token\n' ;;
Password*) printf '%s\n' "$HOMEBREW_TAP_TOKEN" ;;
*) printf '\n' ;;
esac
EOF
  chmod 0700 "$ASKPASS"
  export GIT_ASKPASS="$ASKPASS"
  TAP_URL="https://${TAP_SLUG}.git"
fi

git clone --depth 1 --branch main "$TAP_URL" "$WORK_DIR/tap"
mkdir -p "$WORK_DIR/tap/Formula"
render_formula >"$WORK_DIR/tap/Formula/passage.rb"

cd "$WORK_DIR/tap"
if git diff --quiet -- Formula/passage.rb \
  && git ls-files --error-unmatch Formula/passage.rb >/dev/null 2>&1; then
  echo "update-homebrew-tap.sh: Formula/passage.rb is already up to date for ${VERSION}"
  exit 0
fi

git config user.name "convexio-bot"
git config user.email "bot@convexio.de"
git add Formula/passage.rb
git commit -m "passage ${VERSION}"
git push origin main
echo "update-homebrew-tap.sh: updated ${TAP_REPO} Formula/passage.rb to ${VERSION}"
