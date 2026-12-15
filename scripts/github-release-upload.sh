#!/usr/bin/env bash
# Idempotently create/update a GitHub Release on github.com/convexio/passage
# and upload release assets using GITHUB_RELEASE_TOKEN.
# Usage: github-release-upload.sh <tag> <file...>
set -euo pipefail

tag="${1:-}"
if [ -z "$tag" ] || [ $# -lt 2 ]; then
  echo "usage: $0 <tag> <file...>" >&2
  exit 2
fi
shift

: "${GITHUB_RELEASE_TOKEN:?GITHUB_RELEASE_TOKEN is required}"
gh_repo="${GITHUB_RELEASE_REPO:-convexio/passage}"
api_base="https://api.github.com/repos/${gh_repo}"
upload_base="https://uploads.github.com/repos/${gh_repo}"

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

if [ -z "$rel_id" ]; then
  prerelease="false"
  case "$tag" in
    *-*) prerelease="true" ;;
  esac
  body="$(python3 -c 'import json,sys; print(json.dumps({
    "tag_name": sys.argv[1],
    "name": f"Passage CLI {sys.argv[1].removeprefix(\"cli-v\")}",
    "draft": False,
    "prerelease": sys.argv[2] == "true",
    "generate_release_notes": True,
  }))' "$tag" "$prerelease")"
  rel_json="$(curl_gh -X POST -H "Content-Type: application/json" -d "$body" "${api_base}/releases")"
  rel_id="$(printf '%s' "$rel_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  echo "Created GitHub Release ${gh_repo}@${tag} (id=${rel_id})"
else
  echo "Updating existing GitHub Release ${gh_repo}@${tag} (id=${rel_id})"
fi

existing_assets="$(curl_gh "${api_base}/releases/${rel_id}/assets?per_page=100")"

for file in "$@"; do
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

echo "Published GitHub Release ${gh_repo}@${tag}"
