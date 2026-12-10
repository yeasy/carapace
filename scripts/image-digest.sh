#!/usr/bin/env bash
set -euo pipefail

# Public registry read. A missing tag is expected; auth/transport/other
# registry errors fail closed so publication never treats them as absence.
tag="${1:?Pass the image tag to look up}"
repository=yeasy/carapace
token=$(curl -fsS --retry 3 "https://ghcr.io/token?scope=repository:${repository}:pull" | jq -er '.token')
headers=$(mktemp)
trap 'rm -f "$headers"' EXIT
status=$(curl -sS --retry 3 --head --dump-header "$headers" --output /dev/null --write-out '%{http_code}' \
  --header "Authorization: Bearer $token" \
  --header 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  "https://ghcr.io/v2/$repository/manifests/$tag")
case "$status" in
  200)
    digest=$(awk 'tolower($1) == "docker-content-digest:" { sub(/\r$/, "", $2); print $2 }' "$headers")
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "GHCR returned no valid digest for $tag." >&2; exit 1; }
    printf '%s\n' "$digest"
    ;;
  404) ;;
  *) echo "GHCR lookup of $tag failed with HTTP $status." >&2; exit 1 ;;
esac
