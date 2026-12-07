#!/usr/bin/env bash
# Print the next stable version from the reachable stable tag and commit history.
# An empty result means there is no release-worthy change.
set -euo pipefail

last=$(git tag --merged HEAD --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed -n '1p' || true)
if [[ -z "$last" ]]; then
  echo v0.1.0
  exit 0
fi

changed=$(git diff --name-only "$last..HEAD")
release_worthy=false
while IFS= read -r file; do
  case "$file" in
    ""|docs/*|*.md|*.MD|LICENSE|*.png|*.jpg|*.jpeg|*.svg|*.gif|.github/workflows/*|.github/scripts/next-version.sh) ;;
    *) release_worthy=true; break ;;
  esac
done <<< "$changed"
if [[ "$release_worthy" != true ]]; then
  exit 0
fi

IFS=. read -r major minor patch <<< "${last#v}"
if git log --format=%B "$last..HEAD" | grep -iE 'BREAKING[ -]CHANGE' >/dev/null \
  || git log --format=%s "$last..HEAD" | grep -E '^[a-zA-Z]+(\([^)]*\))?!:' >/dev/null; then
  major=$((major + 1)); minor=0; patch=0
elif git log --format=%s "$last..HEAD" | grep -iE '^feat(\([^)]*\))?:' >/dev/null; then
  minor=$((minor + 1)); patch=0
else
  patch=$((patch + 1))
fi
printf 'v%d.%d.%d\n' "$major" "$minor" "$patch"
