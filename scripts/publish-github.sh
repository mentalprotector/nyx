#!/usr/bin/env bash
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$project_root"
command -v gh >/dev/null || { echo 'Install GitHub CLI (gh).'; exit 1; }
command -v git >/dev/null || { echo 'Install Git.'; exit 1; }
gh auth status >/dev/null 2>&1 || { echo 'Run: gh auth login -s repo,workflow'; exit 1; }
actor="$(gh api user --jq .login)"
actor_id="$(gh api user --jq .id)"
repository="$actor/relay"
if gh repo view "$repository" --json nameWithOwner >/dev/null 2>&1; then
  echo "Repository $repository already exists. No changes pushed."
  exit 1
fi
if [[ ! -d .git ]]; then git init --initial-branch=main; fi
if [[ "$(git branch --show-current)" != main ]]; then
  echo 'Expected branch main. No changes pushed.'; exit 1
fi
if git remote get-url origin >/dev/null 2>&1; then
  echo 'Remote origin already exists. No changes pushed.'; exit 1
fi
if ! git config user.name >/dev/null; then git config user.name "$actor"; fi
if ! git config user.email >/dev/null; then git config user.email "$actor_id+$actor@users.noreply.github.com"; fi
git add -- .gitignore package.json index.html vite.config.ts src src-tauri scripts .github
if ! git diff --cached --quiet; then git commit -m 'Add Relay Windows client and manual build workflow'; fi
gh repo create "$repository" --private --source=. --remote=origin --push
gh repo view "$repository" --json url --jq .url
