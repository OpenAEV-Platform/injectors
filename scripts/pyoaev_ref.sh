#!/bin/bash
# Pick the pyoaev (client-python) source that matches the ref being built,
# so tests and images of one ref always run the same pyoaev.
#
# | Ref built                            | pyoaev source                            |
# |--------------------------------------|------------------------------------------|
# | main, and PRs into main              | client-python main (git)                 |
# | release/*, and PRs into release/*    | client-python branch of the same name    |
# | version tag                          | the version pinned in pyproject.toml     |
#
# Usage:
#   scripts/pyoaev_ref.sh ref       Print the client-python ref (empty for a tag)
#   scripts/pyoaev_ref.sh resolve   Print the commit SHA of that ref (empty for a tag)
#   scripts/pyoaev_ref.sh install   In an injector directory, after its install:
#                                   reinstall pyoaev from git at that commit in
#                                   the injector's env, then log the version and
#                                   source used. The env is the poetry env by
#                                   default; PYOAEV_RUN_PREFIX="" targets the
#                                   current interpreter (setuptools injectors).
#
# Context read: PYOAEV_REF (explicit override), CircleCI CIRCLE_TAG /
# CIRCLE_BRANCH, GitHub Actions GITHUB_REF_TYPE / GITHUB_BASE_REF /
# GITHUB_REF_NAME. A branch that is neither main nor release/* (a feature
# branch, a PR head on CircleCI) builds against client-python main.

set -euo pipefail

PYOAEV_REPO_URL="https://github.com/OpenAEV-Platform/client-python"
RUN_PREFIX="${PYOAEV_RUN_PREFIX-poetry run}"

pyoaev_ref() {
  if [ -n "${PYOAEV_REF+x}" ]; then
    echo "${PYOAEV_REF}"
    return
  fi
  if [ -n "${CIRCLE_TAG:-}" ] || [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    echo ""
    return
  fi
  local branch="${GITHUB_BASE_REF:-}"
  if [ -z "$branch" ]; then
    branch="${CIRCLE_BRANCH:-${GITHUB_REF_NAME:-main}}"
  fi
  case "$branch" in
    release/*) echo "$branch" ;;
    *) echo "main" ;;
  esac
}

checked_ref() {
  local ref
  ref="$(pyoaev_ref)"
  if [ -n "$ref" ] && ! [[ "$ref" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    echo "pyoaev_ref: refusing unexpected ref '$ref'" >&2
    exit 1
  fi
  echo "$ref"
}

resolve_ref() {
  local ref sha
  ref="$(checked_ref)"
  if [ -z "$ref" ]; then
    echo ""
    return
  fi
  sha="$(git ls-remote --exit-code "$PYOAEV_REPO_URL" "refs/heads/$ref" | cut -f1)" || {
    echo "pyoaev_ref: client-python has no branch '$ref'" >&2
    exit 1
  }
  echo "$sha"
}

log_installed() {
  # shellcheck disable=SC2086 # the prefix is meant to split into words
  $RUN_PREFIX python - <<'PY'
import importlib.metadata as metadata
import json

dist = metadata.distribution("pyoaev")
direct_url = dist.read_text("direct_url.json")
source = "PyPI"
if direct_url:
    info = json.loads(direct_url)
    vcs = info.get("vcs_info", {})
    source = f"{info.get('url')} @ {vcs.get('requested_revision', '')} ({vcs.get('commit_id', '')})"
print(f"pyoaev in use: {dist.version} from {source}")
PY
}

install_ref() {
  local ref sha
  # shellcheck disable=SC2086
  if ! $RUN_PREFIX python -m pip show -q pyoaev >/dev/null 2>&1; then
    echo "pyoaev source: none (this project does not install pyoaev)"
    return
  fi
  ref="$(checked_ref)"
  if [ -z "$ref" ]; then
    echo "pyoaev source: the version pinned in pyproject.toml (tag build, no override)"
    log_installed
    return
  fi
  sha="$(resolve_ref)"
  echo "pyoaev source: client-python ${ref} (${sha})"
  # shellcheck disable=SC2086
  $RUN_PREFIX python -m pip uninstall -y -q pyoaev
  # shellcheck disable=SC2086
  $RUN_PREFIX python -m pip install -q "git+${PYOAEV_REPO_URL}@${sha}"
  log_installed
}

case "${1:-ref}" in
  ref) checked_ref ;;
  resolve) resolve_ref ;;
  install) install_ref ;;
  *)
    echo "usage: $0 [ref|resolve|install]" >&2
    exit 2
    ;;
esac
