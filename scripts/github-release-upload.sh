#!/usr/bin/env bash
# Idempotently create/update a GitHub Release on github.com/convexio/passage
# and upload release assets using GITHUB_RELEASE_TOKEN.
#
# Usage: github-release-upload.sh [--title TITLE] [--notes-file FILE] <tag> [file...]
set -euo pipefail

TITLE=""
NOTES_FILE=""
POSITIONAL=()
while [ $# -gt 0 ]; do
  case "$1" in
    --title)
      TITLE="${2:?missing value for --title}"
      shift 2
      ;;
    --notes-file)
      NOTES_FILE="${2:?missing value for --notes-file}"
      shift 2
      ;;
    -*)
      echo "github-release-upload.sh: unknown option: $1" >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

tag="${POSITIONAL[0]:-}"
if [ -z "$tag" ]; then
  echo "usage: $0 [--title TITLE] [--notes-file FILE] <tag> [file...]" >&2
  exit 2
fi
FILES=("${POSITIONAL[@]:1}")

: "${GITHUB_RELEASE_TOKEN:?GITHUB_RELEASE_TOKEN is required}"
gh_repo="${GITHUB_RELEASE_REPO:-convexio/passage}"
api_base="https://api.github.com/repos/${gh_repo}"
upload_base="https://uploads.github.com/repos/${gh_repo}"

version="${tag#cli-v}"
version="${version#v}"
if [ -z "$TITLE" ]; then
  TITLE="Passage ${version} — CLI & Linux Passkeys"
fi

if [ -n "$NOTES_FILE" ] && [ ! -f "$NOTES_FILE" ]; then
  echo "missing notes file: $NOTES_FILE" >&2
  exit 1
fi

curl_gh() {
  curl -fsS \
    -H "Authorization: Bearer ${GITHUB_RELEASE_TOKEN}" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    "$@"
}

rel_json="$(curl -sS \
  -H "Authorization: Bearer ${GITHUB_RELEASE_TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "${api_base}/releases/tags/${tag}" || true)"

rel_id="$(printf '%s' "$rel_json" | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(d.get("id", "") if isinstance(d, dict) else "")
except Exception:
    print("")
')"

prerelease="false"
case "$tag" in
  *-*) prerelease="true" ;;
esac

payload="$(python3 - "$tag" "$TITLE" "$prerelease" "$NOTES_FILE" <<'PY'
import json, sys

tag, title, prerelease, notes_file = sys.argv[1:5]
data = {
    "tag_name": tag,
    "name": title,
    "draft": False,
    "prerelease": prerelease == "true",
}
if notes_file:
    data["body"] = open(notes_file, encoding="utf-8").read()
    data["generate_release_notes"] = False
else:
    data["generate_release_notes"] = True
print(json.dumps(data))
PY
)"

if [ -z "$rel_id" ]; then
  rel_json="$(curl_gh -X POST -H "Content-Type: application/json" -d "$payload" "${api_base}/releases")"
  rel_id="$(printf '%s' "$rel_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  echo "Created GitHub Release ${gh_repo}@${tag} (id=${rel_id})"
else
  curl_gh -X PATCH -H "Content-Type: application/json" -d "$payload" "${api_base}/releases/${rel_id}" >/dev/null
  echo "Updated existing GitHub Release ${gh_repo}@${tag} (id=${rel_id})"
fi

if [ "${#FILES[@]}" -gt 0 ]; then
  existing_assets="$(curl_gh "${api_base}/releases/${rel_id}/assets?per_page=100")"

  for file in "${FILES[@]}"; do
    [ -f "$file" ] || { echo "missing file: $file" >&2; exit 1; }
    name="$(basename "$file")"
    old_id="$(printf '%s' "$existing_assets" | python3 -c 'import json,sys
name = sys.argv[1]
for a in json.load(sys.stdin):
    if a.get("name") == name:
        print(a["id"])
        break
' "$name")"
    if [ -n "$old_id" ]; then
      curl_gh -X DELETE "${api_base}/releases/assets/${old_id}" >/dev/null
    fi
    echo "Uploading ${name} to GitHub Release ${tag}..."
    curl_gh -X POST \
      -H "Content-Type: application/octet-stream" \
      --data-binary "@${file}" \
      "${upload_base}/releases/${rel_id}/assets?name=${name}" >/dev/null
  done
fi

echo "Published GitHub Release ${gh_repo}@${tag}"
