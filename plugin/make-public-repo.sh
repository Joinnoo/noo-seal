#!/bin/sh
# D22 (A14): makes the small public repo for Anthropic's plugin directory, from this folder only (MIT), on this Mac.
# It creates nothing on GitHub and pushes nothing: Noo's owner does that, when ready (R44: « Only the Anthropic thing in
# a public repo »).
#   plugin/make-public-repo.sh <github owner> <target folder>
#   e.g. plugin/make-public-repo.sh M-RR-J ~/.noo/noo-claude-plugin
# Then, by hand: gh repo create <owner>/noo-claude-plugin --public --source <target folder> --push
set -eu
owner=${1:?github owner}; out=${2:?target folder}
here=$(cd "$(dirname "$0")" && pwd)
[ -e "$out" ] && { echo "$out exists: pick an empty folder" >&2; exit 2; }
mkdir -p "$out"
# The plugin's files only: never this script, never anything from the rest of Noo's repo.
(cd "$here" && tar cf - --exclude make-public-repo.sh --exclude .DS_Store .claude-plugin .mcp.json LICENSE README.md monitors skills) | (cd "$out" && tar xf -)
grep -rl OWNER "$out" | while read -r f; do sed -i '' "s#OWNER/noo-claude-plugin#$owner/noo-claude-plugin#g" "$f"; done
if grep -rn OWNER "$out"; then echo "OWNER left" >&2; exit 1; fi
cd "$out"
claude plugin validate .
git init -q -b main
git add -A
GIT_AUTHOR_NAME=Noo GIT_AUTHOR_EMAIL=beta@joinnoo.com GIT_COMMITTER_NAME=Noo GIT_COMMITTER_EMAIL=beta@joinnoo.com \
  git commit -q -m "Noo's plugin for Claude, v1.0.0"
git tag v1.0.0
git ls-files
echo "ready: $out (not on GitHub; nothing pushed)"
