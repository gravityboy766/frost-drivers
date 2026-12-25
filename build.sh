#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

REPO_USER="${FROST_GH_USER:-gravityboy766}"
REPO_NAME="${FROST_GH_REPO:-frost-drivers}"
BRANCH="main"
GH_TOKEN="${FROST_GH_TOKEN:-}"

if [ -z "$GH_TOKEN" ] && [ -f .frost_token ]; then
  GH_TOKEN="$(tr -d ' \t\r\n' < .frost_token)"
fi

if [ -z "$GH_TOKEN" ]; then
  echo "No GitHub token found."
  echo
  echo "Put your token in a file next to this script:"
  echo "  echo ghp_yourtoken > .frost_token"
  echo
  echo "Or pass it once:"
  echo "  FROST_GH_TOKEN=ghp_yourtoken bash build.sh"
  echo
  echo ".frost_token is git-ignored, so it is never pushed."
  exit 1
fi

REMOTE="https://${REPO_USER}:${GH_TOKEN}@github.com/${REPO_USER}/${REPO_NAME}.git"

echo "Ensuring repo ${REPO_USER}/${REPO_NAME} exists..."
curl -s -o /dev/null -H "Authorization: token ${GH_TOKEN}" -H "Accept: application/vnd.github+json" \
  "https://api.github.com/user/repos" \
  -d "{\"name\":\"${REPO_NAME}\",\"private\":${FROST_GH_PRIVATE:-true}}" || true

mkdir -p tools
date -u +%s > tools/trigger.txt

if [ ! -d .git ]; then
  git init -q
  git checkout -q -b "$BRANCH" 2>/dev/null || git branch -q -M "$BRANCH"
fi

git config user.email "frost@local" >/dev/null 2>&1 || true
git config user.name "$REPO_USER" >/dev/null 2>&1 || true

git add -A
git commit -q -m "frost build $(date -u +%Y%m%d-%H%M%S)" || echo "Nothing new to commit."

git push -f "$REMOTE" "$BRANCH"

echo
echo "Pushed to ${REPO_USER}/${REPO_NAME}."
echo "Watch the build here:"
echo "  https://github.com/${REPO_USER}/${REPO_NAME}/actions"
echo "When the run is green, open it and download the artifact."
