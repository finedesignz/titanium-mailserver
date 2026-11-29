#!/usr/bin/env bash
# Weekly upstream sync. Runs on the Actions runner inside the fork checkout (full history, tags).
#
# Detects the newest upstream v1.x stable tag, builds a workflow-neutral snapshot of it, merges that
# into sync/<tag> (never rebase, never force), re-runs the SEL strip and the guard, opens ONE pull
# request and advances the upstream mirror branch by fast-forward. It never merges a pull request and
# never pushes to the base branch. The required checks (guard, image) do not start from this job: a
# pull request opened with GITHUB_TOKEN triggers no pull_request workflows, and workflow_dispatch runs
# never satisfy a required status check. An authenticated maintainer or agent closes and reopens the PR.
#
# Inputs (environment, validated before use): IN_TAG (optional vX.Y.Z), IN_BASE (default main),
# IN_MIRROR (default upstream/main), GH_TOKEN, GITHUB_REPOSITORY.
#
# The whole body lives in main() and the file ends with `main "$@"; exit`, so bash has parsed
# everything before the first command runs: switching branches while the script executes cannot
# change what bash reads.
set -euo pipefail

UPSTREAM_URL="https://github.com/stalwartlabs/stalwart"
TAG_RE='^v1\.[0-9]+\.[0-9]+$'
REF_RE='^[A-Za-z0-9._/-]+$'
export PYTHONDONTWRITEBYTECODE=1

log() { printf 'sync: %s\n' "$*"; }
die() { printf 'sync: error: %s\n' "$*" >&2; exit 1; }

# ver_gt A B: true when version A is strictly newer than B (version sort).
ver_gt() {
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" = "$1" ]
}

# open_issue TITLE BODY_FILE: create an issue unless an open one with the same title exists.
open_issue() {
  local title="$1" body="$2" existing
  existing=$(gh issue list -R "$GITHUB_REPOSITORY" --state open --search "\"$title\" in:title" \
    --json number,title --jq "[.[] | select(.title == \"$title\")] | length")
  if [ "$existing" != "0" ]; then
    log "an open issue titled '$title' already exists; not creating another"
    return 0
  fi
  gh issue create -R "$GITHUB_REPOSITORY" --title "$title" --body-file "$body" >/dev/null
  log "opened issue: $title"
}

is_owned() {
  case "$1" in
    README.md|NOTICE|SEL-REMOVAL.md|Dockerfile|tools/*|.github/*) return 0 ;;
    *) return 1 ;;
  esac
}

is_patched() {
  grep -v '^#' tools/patched-files.txt | grep -Fxq -- "$1"
}

is_crate_path() {
  case "$1" in
    Cargo.toml|Cargo.lock|*/Cargo.toml|*/Cargo.lock|crates/*) return 0 ;;
    *) return 1 ;;
  esac
}

main() {
  local tag_in="${IN_TAG:-}" base="${IN_BASE:-main}" mirror="${IN_MIRROR:-upstream/main}"
  : "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
  : "${GH_TOKEN:?GH_TOKEN is required}"

  # (1) validate inputs
  if [ -n "$tag_in" ] && ! [[ "$tag_in" =~ $TAG_RE ]]; then die "tag input '$tag_in' is not vN.N.N with N=1"; fi
  local ref
  for ref in "$base" "$mirror"; do
    [[ "$ref" =~ $REF_RE ]] || die "branch name '$ref' has characters outside A-Za-z0-9._/-"
    case "$ref" in -*|*..*) die "branch name '$ref' is not allowed" ;; esac
    git ls-remote --exit-code --heads origin "refs/heads/$ref" >/dev/null || die "branch '$ref' does not exist on origin"
  done
  git fetch --quiet --no-tags origin \
    "+refs/heads/$base:refs/remotes/origin/$base" "+refs/heads/$mirror:refs/remotes/origin/$mirror"

  git config user.name "github-actions[bot]"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

  # (2) upstream remote and tag selection
  git remote remove upstream 2>/dev/null || true
  git remote add upstream "$UPSTREAM_URL"
  git fetch --quiet --tags upstream
  local tag newest
  newest=$(git ls-remote --tags --refs upstream 'refs/tags/v1.*' | sed 's#.*refs/tags/##' \
    | grep -E "$TAG_RE" | sort -V | tail -n1 || true)
  if [ -n "$tag_in" ]; then
    git ls-remote --exit-code --tags --refs upstream "refs/tags/$tag_in" >/dev/null \
      || die "tag $tag_in does not exist upstream"
    tag="$tag_in"
  else
    [ -n "$newest" ] || die "no v1.x stable tag found upstream"
    tag="$newest"
  fi

  # (3) last synced tag from the mirror tip
  local mirror_sha last
  mirror_sha=$(git rev-parse --verify "refs/remotes/origin/$mirror^{commit}")
  last=$(git log -1 --format=%B "$mirror_sha" | git interpret-trailers --parse \
    | sed -n 's/^Upstream-Tag:[[:space:]]*//p' | tail -n1)
  if [ -z "$last" ]; then
    last=$(git tag --points-at "$mirror_sha" | grep -E "$TAG_RE" | sort -V | tail -n1 || true)
  fi
  [ -n "$last" ] || die "cannot determine the last synced tag of $mirror ($mirror_sha)"
  [[ "$last" =~ $TAG_RE ]] || die "last synced tag '$last' is not a v1 tag"
  if [ -z "$tag_in" ]; then
    if ! ver_gt "$tag" "$last"; then
      log "no new upstream tag (newest $tag, last synced $last)"
      return 0
    fi
  elif ver_gt "$last" "$tag"; then
    die "explicit tag $tag is older than the last synced tag $last"
  fi
  log "syncing $tag (last synced $last, base $base, mirror $mirror)"

  # (4) one PR per tag, idempotent
  if git ls-remote --exit-code --heads origin "refs/heads/sync/$tag" >/dev/null 2>&1; then
    log "branch sync/$tag already exists on origin; nothing to do"
    return 0
  fi
  if [ "$(gh pr list -R "$GITHUB_REPOSITORY" --head "sync/$tag" --state open --json number --jq length)" != "0" ]; then
    log "an open pull request from sync/$tag exists; nothing to do"
    return 0
  fi

  # (5) workflow-neutral snapshot: the tag's tree with .github/workflows held at the mirror tip
  local tag_commit snap_tree snapshot idx wf_tree
  tag_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
  idx=$(mktemp -u)
  export GIT_INDEX_FILE="$idx"
  git read-tree "$tag_commit^{tree}"
  git rm -r -q --cached --ignore-unmatch -- .github/workflows
  if wf_tree=$(git rev-parse -q --verify "$mirror_sha:.github/workflows"); then
    git read-tree --prefix=.github/workflows/ "$wf_tree"
  fi
  snap_tree=$(git write-tree)
  unset GIT_INDEX_FILE
  rm -f "$idx"
  if [ "$(git rev-parse "$mirror_sha^{tree}")" = "$snap_tree" ]; then
    snapshot="$mirror_sha"
  else
    snapshot=$(git commit-tree "$snap_tree" -p "$mirror_sha" \
      -m "Upstream snapshot $tag" -m "Upstream-Tag: $tag
Upstream-Commit: $tag_commit")
  fi
  log "snapshot $snapshot (upstream commit $tag_commit)"

  # (6) merge into sync/<tag>
  git switch -q -c "sync/$tag" "origin/$base"
  local rc=0
  git merge --no-ff --no-commit "$snapshot" || rc=$?
  if ! git rev-parse -q --verify MERGE_HEAD >/dev/null; then
    if [ "$rc" -eq 0 ]; then
      log "$base already contains $tag; nothing to do"
      return 0
    fi
    die "git merge failed before producing a merge state (exit $rc)"
  fi

  # (7) conflict policy
  local resolved="" unresolved="" p stages
  local -a unmerged=()
  mapfile -d '' -t unmerged < <(git diff --name-only --diff-filter=U -z)
  for p in "${unmerged[@]}"; do
    stages=$(git ls-files -u -z -- "$p" | tr '\0' '\n' | awk '{print $3}' | sort -u | tr -d '\n')
    if [ "$stages" = "13" ]; then
      # modify/delete: we removed the path (strip or fork cleanup), upstream changed it -> stay deleted
      git rm -q -f -- "$p"
      resolved+="- $p: kept deleted (removed in the fork, changed upstream)"$'\n'
    elif is_patched "$p"; then
      unresolved+="- $p: hand-patched file (tools/patched-files.txt)"$'\n'
    elif is_owned "$p"; then
      if git cat-file -e "HEAD:$p" 2>/dev/null; then
        git checkout -q HEAD -- "$p"
        resolved+="- $p: kept ours (fork-owned path)"$'\n'
      else
        git rm -q -f -- "$p"
        resolved+="- $p: kept deleted (fork-owned path absent in $base)"$'\n'
      fi
    elif is_crate_path "$p"; then
      case "$stages" in
        *3*) git checkout -q --theirs -- "$p"; git add -- "$p"
             resolved+="- $p: took upstream (the strip re-applies the fork changes)"$'\n' ;;
        *)   git rm -q -f -- "$p"
             resolved+="- $p: deleted upstream, deleted here"$'\n' ;;
      esac
    else
      unresolved+="- $p"$'\n'
    fi
  done
  if [ -n "$unresolved" ]; then
    git merge --abort
    local body
    body=$(mktemp)
    {
      echo "The weekly sync could not merge upstream $tag into $base automatically."
      echo
      echo "Paths needing a manual merge:"
      echo
      printf '%s' "$unresolved"
      echo
      echo "Retry after fixing with: gh workflow run sync.yml -f tag=$tag"
    } >"$body"
    open_issue "sync $tag: manual merge needed" "$body"
    die "unresolved merge conflicts in sync/$tag"
  fi
  # upstream may add files under .github that the fork does not carry: drop them
  local -a added=()
  mapfile -d '' -t added < <(git diff --cached --name-only --diff-filter=A -z HEAD -- .github)
  for p in "${added[@]}"; do
    git rm -q -f -- "$p"
    resolved+="- $p: dropped (upstream-only path under .github)"$'\n'
  done

  # (8) commit the merge, then re-run the strip
  git commit -q -m "Merge upstream $tag"
  rc=0
  python3 tools/strip-sel.py --upstream-tag "$tag" || rc=$?
  if [ "$rc" -ne 0 ]; then
    local body
    body=$(mktemp)
    if [ "$rc" -eq 2 ]; then
      echo "ossify.py changed upstream in $tag: read the new script, then re-pin OSSIFY_BLOB in tools/strip-sel.py via PR." >"$body"
      open_issue "sync $tag: ossify.py changed upstream, re-pin OSSIFY_BLOB via PR" "$body"
    else
      echo "tools/strip-sel.py failed (exit $rc) while syncing $tag; see the workflow run log." >"$body"
      open_issue "sync $tag: strip failed" "$body"
    fi
    die "strip failed for $tag (exit $rc)"
  fi
  if [ -n "$(git status --porcelain)" ]; then
    git add -A
    git commit -q -m "Strip SEL code from upstream $tag"
  fi

  # (9) guard
  local out
  out=$(mktemp)
  rc=0
  python3 tools/check-no-sel.py >"$out" 2>&1 || rc=$?
  cat "$out"
  if [ "$rc" -ne 0 ]; then
    local body
    body=$(mktemp)
    {
      echo "tools/check-no-sel.py exited $rc on sync/$tag (not pushed)."
      echo
      echo '```'
      tail -n 60 "$out"
      echo '```'
    } >"$body"
    open_issue "sync $tag: guard failed" "$body"
    die "guard failed for $tag (exit $rc)"
  fi

  # (10) push, open the PR, advance the mirror
  git push origin "sync/$tag"
  local pr_body delta
  pr_body=$(mktemp)
  delta=$(git diff "origin/$base" HEAD -- SEL-REMOVAL.md | grep -E '^\+' | grep -vE '^\+\+\+' | cut -c2- | head -n 40 || true)
  {
    echo "Weekly upstream sync: **$tag**"
    echo
    echo "- Upstream commit: $tag_commit"
    echo "- Compare: $UPSTREAM_URL/compare/$last...$tag"
    echo "- Base: $base. Merge only; no rebase, no force push."
    echo
    echo "Strip delta (SEL-REMOVAL.md):"
    echo
    echo '```'
    if [ -n "$delta" ]; then printf '%s\n' "$delta"; else echo "(no change)"; fi
    echo '```'
    echo
    echo "Resolved conflicts:"
    echo
    if [ -n "$resolved" ]; then printf '%s' "$resolved"; else echo "none"; fi
    echo
    echo "Required checks: this PR was opened by the sync job with GITHUB_TOKEN, so GitHub starts no"
    echo "pull_request workflows for it and the required checks guard and image stay missing (merge blocked)."
    echo "An authenticated maintainer or agent starts them by closing and reopening the PR:"
    echo
    echo '```'
    echo "gh pr close <number> -R $GITHUB_REPOSITORY"
    echo "gh pr reopen <number> -R $GITHUB_REPOSITORY"
    echo '```'
    echo
    echo "Nothing merges automatically."
  } >"$pr_body"
  gh pr create -R "$GITHUB_REPOSITORY" --base "$base" --head "sync/$tag" \
    --title "Merge upstream $tag" --body-file "$pr_body"

  if [ "$snapshot" != "$mirror_sha" ]; then
    git push origin "$snapshot:refs/heads/$mirror"
  fi
  log "done: sync/$tag opened; close and reopen the PR as an authenticated user to start guard and image"
}

main "$@"; exit
