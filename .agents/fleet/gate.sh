#!/bin/bash
# gate.sh <lane>: the only way lane work reaches main.
#   1. waits for the global merge lock (one merge at a time)
#   2. requires a clean lane worktree, rebases opt/<lane> onto main
#   3. runs check.sh on the rebased branch
#   4. fast-forwards main in the user's checkout and records the result in ledger.md
# Exit codes: 0 merged or nothing to merge, 1 checks failed, 2 usage/dirty, 3 rebase conflict, 4 ff failed.
set -uo pipefail
. "/Users/elvin/Developer/路由器计费/.agents/fleet/env.sh"
REPO="/Users/elvin/Developer/路由器计费"
lane="${1:-}"
[ -n "$lane" ] || { echo "usage: gate.sh <lane>"; exit 2; }
case "$lane" in *[!a-z0-9-]*) echo "gate: bad lane name"; exit 2;; esac

# Status file for lanes that run the gate in the background and poll it.
STATUS="$FLEET_DIR/gate-status/$lane"
mkdir -p "$FLEET_DIR/gate-status"

if [ -z "${FLEET_GATE_LOCKED:-}" ]; then
  echo "QUEUED $(date '+%m-%d %H:%M:%S') waiting for merge lock" > "$STATUS"
  FLEET_GATE_LOCKED=1 exec "$FLEET_DIR/lockrun" "$FLEET_DIR/merge.lock" "$0" "$@"
fi

echo "RUNNING $(date '+%m-%d %H:%M:%S') (log: /tmp/fleet-gate-$lane.log)" > "$STATUS"
trap 'rc=$?; case $rc in 0) r=OK;; 1) r=GATE-FAIL;; 2) r=DIRTY-OR-USAGE;; 3) r=CONFLICT;; 4) r=FF-FAIL;; *) r=ERROR;; esac; echo "DONE $r exit=$rc $(date "+%m-%d %H:%M:%S") (log: /tmp/fleet-gate-$lane.log)" > "$STATUS"' EXIT

WT="$REPO/.worktrees/$lane"
BR="opt/$lane"
ledger() { printf '%s | %-10s | %s\n' "$(date '+%m-%d %H:%M')" "$lane" "$*" >> "$FLEET_DIR/ledger.md"; }

[ -d "$WT" ] || { echo "gate: no worktree $WT"; exit 2; }
cd "$WT" || exit 2
[ "$(git rev-parse --abbrev-ref HEAD)" = "$BR" ] || { echo "gate: $WT is not on $BR"; exit 2; }
if [ -n "$(git status --porcelain)" ]; then
  echo "gate: worktree not clean; commit or remove these first:"; git status --short
  exit 2
fi

if ! git rebase main >/tmp/fleet-gate-$lane.rebase 2>&1; then
  git rebase --abort >/dev/null 2>&1
  ledger "CONFLICT rebasing onto main (branch left as before). Resolve with 'git rebase main' in the worktree, then gate again."
  echo "gate: rebase onto main conflicted; branch restored. Details:"; cat /tmp/fleet-gate-$lane.rebase
  exit 3
fi

n=$(git rev-list --count main..HEAD)
if [ "$n" -eq 0 ]; then
  echo "gate: nothing to merge (branch is at main)"; exit 0
fi

echo "gate: checking $n commit(s) from $BR on top of main..."
if ! "$FLEET_DIR/check.sh" "$WT" 2>&1 | tee /tmp/fleet-gate-$lane.log; then
  :
fi
if ! grep -q '^CHECK PASS' /tmp/fleet-gate-$lane.log; then
  ledger "GATE-FAIL $(grep '^CHECK FAIL' /tmp/fleet-gate-$lane.log | head -1) (log: /tmp/fleet-gate-$lane.log)"
  echo "gate: checks failed, nothing merged. Full log: /tmp/fleet-gate-$lane.log"
  exit 1
fi

if ! git -C "$REPO" merge --ff-only "$BR" >/tmp/fleet-gate-$lane.ff 2>&1; then
  ledger "FF-FAIL fast-forward of main failed: $(head -3 /tmp/fleet-gate-$lane.ff | tr '\n' ' ')"
  echo "gate: fast-forward of main failed:"; cat /tmp/fleet-gate-$lane.ff
  exit 4
fi

ledger "MERGED $n commit(s): $(git log --format=%s -n "$n" | tr '\n' ';' | cut -c1-300)"
echo "gate: MERGED $n commit(s) into main"
exit 0
