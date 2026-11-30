#!/usr/bin/env bash
# Print the injectors whose image must be built and published, one per line.
# Decisions and reasons go to stderr.
#
#   - Version tag, or any branch other than main: every injector.
#   - Merge to main: an injector is selected when its files, the files it is
#     built from, or the CI configuration changed since the commit recorded in
#     the image currently published under the rolling tag (OCI label
#     org.opencontainers.image.revision, set by the build). An injector with no
#     recorded commit, an unknown commit, or an unreachable registry is selected.
#     Failing to find the previous state therefore always builds, never skips.
#
# Inputs (environment):
#   CIRCLE_SHA1, CIRCLE_BRANCH, CIRCLE_TAG   set by CircleCI (SHA defaults to HEAD)
#   DOCKERHUB_USERNAME, DOCKERHUB_PASS       optional, avoid the anonymous pull limit
#   IMAGE_REPO_PREFIX                        default "openbas/injector-"
#   IMAGE_TAG                                default "rolling"
#   ROLLING_REVISIONS_DIR                    local simulation: read the published
#                                            commit of <injector> from this directory
#                                            instead of the registry
#
# Only git objects are read: the working tree is never used or modified.
set -euo pipefail

SHA="${CIRCLE_SHA1:-$(git rev-parse HEAD)}"
IMAGE_REPO_PREFIX="${IMAGE_REPO_PREFIX:-openbas/injector-}"
IMAGE_TAG="${IMAGE_TAG:-rolling}"
REVISION_LABEL="org.opencontainers.image.revision"
REGISTRY="https://registry-1.docker.io"

# Inputs every image is built from, besides its own directory.
# - .circleci/: the build commands and arguments, and this script.
# The shared injector code (injector_common/) is added per injector, only for the
# Dockerfiles that copy it (all but ai-redteam and prowler).
SHARED_PATHS=(.circleci)
SHARED_CODE=injector_common

log() { echo "changed-injectors: $*" >&2; }

# Every directory of the commit that holds a Dockerfile is an injector.
all_injectors() {
  git ls-tree -r --name-only "$SHA" | sed -n 's|^\([^/]*\)/Dockerfile$|\1|p' | sort
}

# Commit recorded in the image published under the rolling tag, empty if none.
published_revision() {
  local injector="$1"
  if [ -n "${ROLLING_REVISIONS_DIR:-}" ]; then
    cat "${ROLLING_REVISIONS_DIR}/${injector}" 2>/dev/null || true
    return 0
  fi
  registry_revision "${IMAGE_REPO_PREFIX}${injector}" 2>/dev/null || true
}

# Read the label of the rolling image from the registry, without pulling it:
# token, manifest (first linux manifest of an index), config blob.
registry_revision() {
  local repo="$1" token manifest digest config
  local accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
  local auth=()
  if [ -n "${DOCKERHUB_USERNAME:-}" ]; then
    auth=(-u "${DOCKERHUB_USERNAME}:${DOCKERHUB_PASS:-}")
  fi

  token=$(curl -fsS --max-time 30 "${auth[@]}" \
    "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull" |
    jq -r '.token // empty')
  [ -n "$token" ] || return 0

  get() { curl -fsSL --max-time 30 -H "Authorization: Bearer ${token}" "$@"; }

  manifest=$(get -H "Accept: ${accept}" "${REGISTRY}/v2/${repo}/manifests/${IMAGE_TAG}")
  digest=$(jq -r '[.manifests[]? | select(.platform.os == "linux")][0].digest // empty' <<<"$manifest")
  if [ -n "$digest" ]; then
    manifest=$(get -H "Accept: ${accept}" "${REGISTRY}/v2/${repo}/manifests/${digest}")
  fi
  config=$(jq -r '.config.digest // empty' <<<"$manifest")
  [ -n "$config" ] || return 0

  get "${REGISTRY}/v2/${repo}/blobs/${config}" |
    jq -r --arg label "$REVISION_LABEL" '.config.Labels[$label] // empty'
}

builds_from_common() {
  git show "${SHA}:${1}/Dockerfile" | grep -q "$SHARED_CODE"
}

main() {
  local injectors injector revision paths changed
  injectors=$(all_injectors)

  if [ -n "${CIRCLE_TAG:-}" ] || [ "${CIRCLE_BRANCH:-}" != "main" ]; then
    log "tag '${CIRCLE_TAG:-}' / branch '${CIRCLE_BRANCH:-}': every injector"
    echo "$injectors"
    return 0
  fi

  for injector in $injectors; do
    revision=$(published_revision "$injector")
    if ! [[ "$revision" =~ ^[0-9a-f]{40}$ ]]; then
      log "${injector}: build (no commit recorded in the published image)"
      echo "$injector"
      continue
    fi
    if ! git cat-file -e "${revision}^{commit}" 2>/dev/null; then
      git fetch --quiet origin "$revision" 2>/dev/null || true
    fi
    if ! git cat-file -e "${revision}^{commit}" 2>/dev/null; then
      log "${injector}: build (published commit ${revision:0:8} not found in the repository)"
      echo "$injector"
      continue
    fi

    paths=("$injector" "${SHARED_PATHS[@]}")
    if builds_from_common "$injector"; then
      paths+=("$SHARED_CODE")
    fi
    changed=$(git diff --name-only "$revision" "$SHA" -- "${paths[@]}")
    if [ -n "$changed" ]; then
      log "${injector}: build (changed since ${revision:0:8}: $(head -n 3 <<<"$changed" | paste -sd, -))"
      echo "$injector"
    else
      log "${injector}: skip (unchanged since ${revision:0:8})"
    fi
  done
}

main
