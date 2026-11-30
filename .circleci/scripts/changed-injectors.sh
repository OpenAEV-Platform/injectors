#!/usr/bin/env bash
# Print the injectors whose image must be built and published, one per line.
# Decisions and reasons go to stderr.
#
#   - Version tag, any branch other than main, or FORCE_FULL_REBUILD=true: every
#     injector.
#   - Merge to main: an injector is selected when its files, the files it is
#     built from, or the CI configuration changed since the commit recorded in
#     the image currently published under the rolling tag (OCI label
#     org.opencontainers.image.revision, set by the build). The image is pushed to
#     two namespaces (openaev/, openbas/): both are read, and the injector is
#     selected when a lookup fails, a label is missing or invalid, or the two
#     commits differ. Failing to find the previous state therefore always builds,
#     never skips.
#
# Usage: changed-injectors.sh [--all]   (--all: list every injector, no detection)
#
# Inputs (environment):
#   FORCE_FULL_REBUILD=true                  select every injector
#   CIRCLE_SHA1, CIRCLE_BRANCH, CIRCLE_TAG   set by CircleCI (SHA defaults to HEAD)
#   DOCKERHUB_USERNAME, DOCKERHUB_PASS       optional, avoid the anonymous pull limit
#                                            (given to curl on stdin, never on its command line)
#   IMAGE_REPO_PREFIXES                      default "openaev/injector- openbas/injector-"
#                                            (every namespace the rolling image is pushed to)
#   IMAGE_TAG                                default "rolling"
#   ROLLING_REVISIONS_DIR                    local simulation: read the published
#                                            commit from <dir>/<namespace>/<injector>
#                                            (namespace: openaev, openbas) instead of
#                                            the registry
#
# Only git objects are read: the working tree is never used or modified.
set -euo pipefail

SHA="${CIRCLE_SHA1:-$(git rev-parse HEAD)}"
IMAGE_REPO_PREFIXES="${IMAGE_REPO_PREFIXES:-openaev/injector- openbas/injector-}"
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

# Every directory of the commit that holds a Dockerfile is an injector. Names are
# restricted to [a-z0-9-]: they end up in a URL.
all_injectors() {
  git ls-tree -r --name-only "$SHA" | sed -n 's|^\([a-z0-9-][a-z0-9-]*\)/Dockerfile$|\1|p' | sort
}

# Commit recorded in the images published under the rolling tag, empty when it
# cannot be trusted: a lookup failed, a label is missing or invalid, or the
# namespaces disagree. One warning per cause.
published_revision() {
  local injector="$1" prefix repo revision first="" first_repo=""
  for prefix in $IMAGE_REPO_PREFIXES; do
    repo="${prefix}${injector}"
    if [ -n "${ROLLING_REVISIONS_DIR:-}" ]; then
      revision=$(cat "${ROLLING_REVISIONS_DIR}/${prefix%%/*}/${injector}" 2>/dev/null) || revision=""
    else
      revision=$(registry_revision "$repo") || return 0 # warning already logged
    fi
    if ! [[ "$revision" =~ ^[0-9a-f]{40}$ ]]; then
      log "warning: ${repo}:${IMAGE_TAG}: no valid commit label"
      return 0
    fi
    if [ -n "$first" ] && [ "$revision" != "$first" ]; then
      log "warning: ${first_repo} (${first:0:8}) and ${repo} (${revision:0:8}) published different commits"
      return 0
    fi
    first="$revision"
    first_repo="$repo"
  done
  echo "$first"
}

# Token request. The credentials go to curl on stdin (--config -), so they never
# show in the process list.
token_request() {
  local repo="$1" mode="$2"
  local url="https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull"
  if [ "$mode" = auth ]; then
    local credentials="${DOCKERHUB_USERNAME}:${DOCKERHUB_PASS:-}"
    credentials="${credentials//\\/\\\\}"
    credentials="${credentials//\"/\\\"}"
    printf 'user = "%s"\n' "$credentials" |
      curl -fsS --max-time 30 -K - "$url" | jq -r '.token // empty'
  else
    curl -fsS --max-time 30 "$url" | jq -r '.token // empty'
  fi
}

# Read the label of the rolling image from the registry, without pulling it:
# token, manifest (first linux manifest of an index), config blob.
# Returns 1, after a warning, when the registry cannot be read.
registry_revision() {
  local repo="$1" token="" manifest digest config
  local accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

  if [ -n "${DOCKERHUB_USERNAME:-}" ]; then
    token=$(token_request "$repo" auth 2>/dev/null) || token=""
    [ -n "$token" ] || log "warning: login to the registry failed (auth denied or registry unreachable), retrying anonymously"
  fi
  if [ -z "$token" ]; then
    token=$(token_request "$repo" anon 2>/dev/null) || token=""
  fi
  if [ -z "$token" ]; then
    log "warning: ${repo}: no registry token (registry unreachable or auth denied), the image will be rebuilt"
    return 1
  fi

  get() { curl -fsSL --max-time 30 -H "Authorization: Bearer ${token}" "$@"; }

  manifest=$(get -H "Accept: ${accept}" "${REGISTRY}/v2/${repo}/manifests/${IMAGE_TAG}" 2>/dev/null) || {
    log "warning: ${repo}:${IMAGE_TAG}: manifest not readable, the image will be rebuilt"
    return 1
  }
  digest=$(jq -r '[.manifests[]? | select(.platform.os == "linux")][0].digest // empty' <<<"$manifest")
  if [ -n "$digest" ]; then
    manifest=$(get -H "Accept: ${accept}" "${REGISTRY}/v2/${repo}/manifests/${digest}" 2>/dev/null) || {
      log "warning: ${repo}:${IMAGE_TAG}: platform manifest not readable, the image will be rebuilt"
      return 1
    }
  fi
  config=$(jq -r '.config.digest // empty' <<<"$manifest")
  [ -n "$config" ] || return 0

  get "${REGISTRY}/v2/${repo}/blobs/${config}" 2>/dev/null |
    jq -r --arg label "$REVISION_LABEL" '.config.Labels[$label] // empty' || {
    log "warning: ${repo}:${IMAGE_TAG}: image config not readable, the image will be rebuilt"
    return 1
  }
}

builds_from_common() {
  local dockerfile
  dockerfile=$(git show "${SHA}:${1}/Dockerfile")
  grep -q "$SHARED_CODE" <<<"$dockerfile"
}

main() {
  local injectors injector revision paths changed
  injectors=$(all_injectors)

  if [ "${1:-}" = "--all" ]; then
    echo "$injectors"
    return 0
  fi
  if [ "${FORCE_FULL_REBUILD:-}" = "true" ]; then
    log "full rebuild requested: every injector"
    echo "$injectors"
    return 0
  fi
  if [ -n "${CIRCLE_TAG:-}" ] || [ "${CIRCLE_BRANCH:-}" != "main" ]; then
    log "tag '${CIRCLE_TAG:-}' / branch '${CIRCLE_BRANCH:-}': every injector"
    echo "$injectors"
    return 0
  fi

  for injector in $injectors; do
    revision=$(published_revision "$injector")
    if [ -z "$revision" ]; then
      log "${injector}: build (no single trusted commit in the published images)"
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
    if ! changed=$(git diff --name-only "$revision" "$SHA" -- "${paths[@]}"); then
      log "${injector}: build (git diff against ${revision:0:8} failed)"
      echo "$injector"
      continue
    fi
    if [ -n "$changed" ]; then
      log "${injector}: build (changed since ${revision:0:8}: $(head -n 3 <<<"$changed" | paste -sd, -))"
      echo "$injector"
    else
      log "${injector}: skip (unchanged since ${revision:0:8})"
    fi
  done
}

main "$@"
