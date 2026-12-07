#!/usr/bin/env bash
# Prints the fluxcore version of a commit (HEAD by default), e.g. v1.18.0-flux.124:
#   v1.18.0  the newest upstream release merged into it. Upstream tags a release on its main branch,
#            on a merge of dev into main, and we merge dev: so a release counts as merged when the tag
#            is in our history or the dev side of that merge (the tag's second parent) is.
#   124      how many commits beala/main has had since that release came in: the merge commit is 1,
#            each later commit on beala/main adds one, and the count starts again at the next upstream
#            release merge. Commits that came in through a merge (upstream's, a feature branch's) don't count.
# Needs upstream's tags: git fetch <upstream remote> 'refs/tags/companion-v*:refs/tags/companion-v*'
# Kept short: the MeshCore app shows only the first 19 characters of a firmware version.
set -euo pipefail

REV=${1:-HEAD}
BASE_TAG= POINT=
for tag in $(git tag -l 'companion-v*' --sort=-v:refname); do
  for p in "$tag^{commit}" "$tag^2"; do
    if c=$(git rev-parse -q --verify "$p") && git merge-base --is-ancestor "$c" "$REV"; then
      BASE_TAG=$tag POINT=$c
      break 2
    fi
  done
done
if [ -z "$BASE_TAG" ]; then
  echo "version.sh: no companion-v* release in the history of $REV (fetch upstream's tags)" >&2
  exit 1
fi
# commits on the first-parent line of REV that have the release in their history
COUNT=$(comm -12 <(git rev-list --first-parent "$REV" | sort) \
                 <(git rev-list --ancestry-path "$POINT..$REV" | sort) | wc -l)
echo "${BASE_TAG#companion-}-flux.${COUNT}"
