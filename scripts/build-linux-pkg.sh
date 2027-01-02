#!/usr/bin/env bash
# Build native zero-dependency Linux packages (.rpm, .deb, .pkg.tar.zst) for Passage using nfpm.
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

PACKAGERS="${PACKAGERS:-rpm deb archlinux}"
while [ $# -gt 0 ]; do
  case "$1" in
    --packagers) PACKAGERS="${2:?missing value for --packagers}"; shift 2 ;;
    -h|--help)
      echo "Usage: build-linux-pkg.sh [--packagers \"rpm deb archlinux\"]"
      exit 0
      ;;
    *) echo "build-linux-pkg: unknown option: $1" >&2; exit 2 ;;
  esac
done

PASSAGE_VERSION="${PASSAGE_VERSION:-0.4.0}"
NFPM_ARCH="${NFPM_ARCH:-amd64}"
BIN_DIR="${BIN_DIR:-$ROOT/cli/target/release}"
COMPLETIONS_DIR="${COMPLETIONS_DIR:-}"
MAN_DIR="${MAN_DIR:-}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"

command -v nfpm >/dev/null 2>&1 || {
  echo "build-linux-pkg: nfpm not found on PATH" >&2
  exit 1
}

for bin in passage passage-uhid-broker passage-nmh; do
  if [ ! -f "$BIN_DIR/$bin" ]; then
    echo "build-linux-pkg: missing binary $BIN_DIR/$bin" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/passage-nfpm.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

STAGED_UNITS_DIR="$WORK_DIR/units"
mkdir -p "$STAGED_UNITS_DIR" "$OUT_DIR"

# Rewrite unit paths from /usr/local/bin and %h/.local/bin to vendor /usr/bin paths for packaged installs.
sed 's|/usr/local/bin/passage-uhid-broker|/usr/bin/passage-uhid-broker|g' \
  cli/packaging/linux/passage-uhid-broker.service >"$STAGED_UNITS_DIR/passage-uhid-broker.service"
sed 's|%h/\.local/bin/passage|/usr/bin/passage|g' \
  cli/packaging/linux/passage-fido.service >"$STAGED_UNITS_DIR/passage-fido.service"
sed 's|%h/\.local/bin/passage|/usr/bin/passage|g' \
  cli/packaging/linux/passage-agent.service >"$STAGED_UNITS_DIR/passage-agent.service"
sed 's|/usr/local/bin/passage|/usr/bin/passage|g' \
  cli/packaging/linux/de.convexio.Passage.Credentials.service >"$STAGED_UNITS_DIR/de.convexio.Passage.Credentials.service"

if [ -z "$COMPLETIONS_DIR" ]; then
  COMPLETIONS_DIR="$WORK_DIR/completions"
  mkdir -p "$COMPLETIONS_DIR"
  "$BIN_DIR/passage" completions bash >"$COMPLETIONS_DIR/passage.bash"
  "$BIN_DIR/passage" completions zsh >"$COMPLETIONS_DIR/_passage"
  "$BIN_DIR/passage" completions fish >"$COMPLETIONS_DIR/passage.fish"
fi

if [ -z "$MAN_DIR" ]; then
  MAN_DIR="$WORK_DIR/man"
  mkdir -p "$MAN_DIR"
  "$BIN_DIR/passage" mangen "$MAN_DIR"
fi

for packager in $PACKAGERS; do
  tmp_cfg="$WORK_DIR/nfpm-${packager}.yaml"
  sed \
    -e "s|\${PASSAGE_VERSION}|${PASSAGE_VERSION}|g" \
    -e "s|\${NFPM_ARCH}|${NFPM_ARCH}|g" \
    -e "s|\${BIN_DIR}|${BIN_DIR}|g" \
    -e "s|\${STAGED_UNITS_DIR}|${STAGED_UNITS_DIR}|g" \
    -e "s|\${COMPLETIONS_DIR}|${COMPLETIONS_DIR}|g" \
    -e "s|\${MAN_DIR}|${MAN_DIR}|g" \
    cli/packaging/linux/nfpm.yaml >"$tmp_cfg"
  if [ "$packager" = "rpm" ] && [ -n "${NFPM_RPM_KEY_FILE:-}" ]; then
    {
      printf 'rpm:\n'
      printf '  signature:\n'
      printf '    key_file: "%s"\n' "$NFPM_RPM_KEY_FILE"
    } >>"$tmp_cfg"
  fi
  nfpm package --config "$tmp_cfg" --packager "$packager" --target "$OUT_DIR"
done

echo "Built Linux packages (${PACKAGERS}, arch=${NFPM_ARCH}) in $OUT_DIR"
