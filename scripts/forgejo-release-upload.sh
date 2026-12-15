#!/usr/bin/env bash
# Idempotently manage a Forgejo Release and its assets for a git tag.
# Requires only curl, python3, and basename.
set -euo pipefail

cmd="${1:-}"
tag="${2:-}"
if [ -z "$cmd" ] || [ -z "$tag" ]; then
  echo "usage: $0 <ensure|upload|download-all> <tag> [args...]" >&2
  exit 2
fi
shift 2

: "${GITHUB_SERVER_URL:?GITHUB_SERVER_URL is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
: "${REPO_TOKEN:?REPO_TOKEN is required}"

api_base="${GITHUB_SERVER_URL%/}/api/v1/repos/${GITHUB_REPOSITORY}"
auth_hdr="Authorization: token ${REPO_TOKEN}"

ensure_release() {
  local resp rel_id prerelease body
  resp="$(curl -sS -H "$auth_hdr" "${api_base}/releases/tags/${tag}" || true)"
  rel_id="$(printf '%s' "$resp" | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(d.get("id", "") if isinstance(d, dict) else "")
except Exception:
    print("")
')"
  if [ -n "$rel_id" ]; then
    printf '%s\n' "$rel_id"
    return 0
  fi

  prerelease="false"
  case "$tag" in
    *-*) prerelease="true" ;;
  esac

  body="$(python3 -c 'import json,sys; print(json.dumps({"tag_name":sys.argv[1],"name":f"Passage CLI {sys.argv[1].removeprefix(\"cli-v\")}","draft":False,"prerelease":sys.argv[2]=="true"}))' "$tag" "$prerelease")"
  resp="$(curl -fsS -X POST -H "$auth_hdr" -H "Content-Type: application/json" -d "$body" "${api_base}/releases")"
  rel_id="$(printf '%s' "$resp" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id", ""))')"
  if [ -z "$rel_id" ]; then
    echo "failed to parse Forgejo release ID for ${tag}: ${resp}" >&2
    exit 1
  fi
  printf '%s\n' "$rel_id"
}

delete_existing_asset() {
  local rel_id="$1" name="$2"
  local existing_id
  existing_id="$(curl -fsS -H "$auth_hdr" "${api_base}/releases/${rel_id}/assets" | python3 -c 'import json,sys
name = sys.argv[1]
for a in json.load(sys.stdin):
    if a.get("name") == name:
        print(a["id"])
        break
' "$name")"
  if [ -n "$existing_id" ]; then
    curl -fsS -X DELETE -H "$auth_hdr" "${api_base}/releases/${rel_id}/assets/${existing_id}" >/dev/null
  fi
}

case "$cmd" in
  ensure)
    rel_id="$(ensure_release)"
    echo "Forgejo release ready for ${tag} (id=${rel_id})"
    ;;
  upload)
    rel_id="$(ensure_release)"
    for file in "$@"; do
      if [ ! -f "$file" ]; then
        echo "skipping missing artifact: $file" >&2
        continue
      fi
      name="$(basename "$file")"
      delete_existing_asset "$rel_id" "$name"
      echo "Uploading ${name} to Forgejo release ${tag} (id=${rel_id})..."
      curl -fsS -X POST -H "$auth_hdr" \
        -F "attachment=@${file}" \
        "${api_base}/releases/${rel_id}/assets?name=${name}" >/dev/null
    done
    echo "Uploaded assets for ${tag}"
    ;;
  download-all)
    dest_dir="${1:?usage: $0 download-all <tag> <dest_dir>}"
    mkdir -p "$dest_dir"
    rel_id="$(ensure_release)"
    curl -fsS -H "$auth_hdr" "${api_base}/releases/${rel_id}/assets" | python3 -c 'import json,sys
for a in json.load(sys.stdin):
    print(a["name"], a["browser_download_url"])
' | while read -r name url; do
      [ -n "$name" ] || continue
      echo "Downloading ${name} from Forgejo release ${tag}..."
      curl -fsSL -H "$auth_hdr" -o "${dest_dir}/${name}" "$url"
    done
    ;;
  *)
    echo "unknown command: ${cmd}" >&2
    exit 2
    ;;
esac
