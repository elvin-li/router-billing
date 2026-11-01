# router-billing optimization fleet: shared rules

Every lane reads this file first, then its own brief `lanes/<lane>.md`, then its log `lanes/<lane>.log.md`.
Paths contain Chinese characters (`路由器计费`): always double-quote them in shell commands.

- Repo (user's checkout, branch `main`): `/Users/elvin/Developer/路由器计费`. Never edit, commit, merge, reset or check out anything there.
- Your worktree: `/Users/elvin/Developer/路由器计费/.worktrees/<lane>` on branch `opt/<lane>`. All edits and commits happen here.
- Fleet dir: `/Users/elvin/Developer/路由器计费/.agents/fleet` (`$FLEET_DIR`). Do not edit anything in it except your own `lanes/<lane>.log.md` and appending lines to `ledger.md`.
- The product: a Go 1.22 captive-portal billing service that runs on an ARM64 OpenWrt router (little CPU and RAM). SQLite (modernc, pure Go), nftables/iptables enforcement, WeChat/Alipay payments, admin web UI + JSON API, end-user portal.

## Goal of the fleet

Optimize the existing system. In priority order:

1. **Correctness bugs**: wrong logic, unhandled errors, edge cases, money/time arithmetic (expiry, rounding, time zones), state machines.
2. **Concurrency**: data races, check-then-act races (double redemption / double crediting must be atomic in the DB), lock scope, goroutine and ticker leaks, missing context cancellation, unbounded goroutines or queues.
3. **Security**: authn/authz on every handler, CSRF, input validation, SQL built by string concatenation, shell/argument injection in exec calls, XSS (`template.HTML`, JS contexts), non-constant-time secret compares, secrets in logs, missing rate limits.
4. **Performance and footprint**: N+1 queries, missing indexes, per-request template parsing or regexp compiling, per-item `exec` that could be batched, hot-path allocations, polling that could be cheaper. The router is small, so memory and CPU matter.
5. **Robustness**: `rows.Close`/`rows.Err`, `resp.Body.Close`, HTTP client and server timeouts, transaction rollback on error, crash-safe file writes.

## Hard constraints

- No new features, no UI redesign, no new dependencies (go.mod/go.sum unchanged), no renamed routes, JSON fields, template data fields, config keys or DB columns.
- Change behavior only to fix a demonstrable bug; say what was wrong in the commit message.
- Follow the repo convention: each bug fix comes with a regression test; each performance change comes with evidence (a `go test -bench` result, `EXPLAIN QUERY PLAN`, or a counted reduction of queries/execs) written in the commit message or your log.
- Never weaken, skip or delete existing tests to get green. A test that is wrong gets fixed with an explanation.
- DB schema changes only as additive migrations, and only the `db` lane writes them. Other lanes append `REQUEST db: ...` to the ledger.
- Edit only the files your brief says you own (plus their `_test.go` files). If your fix truly needs a change elsewhere, make the smallest call-site change that keeps the build green and note it in the commit; otherwise append `REQUEST <lane>: ...` to the ledger. Keep exported signatures stable where you can.
- Do not edit CHANGELOG.md, README.md, SECURITY.md, .github/, Dockerfile, version strings, or git tags. Do not push. The orchestrator writes the changelog at the end.
- No network except the Go module proxy. Never contact the real router (192.168.1.202), never ssh, never call real payment, SMS or webhook endpoints, never run deploy/install scripts against this Mac.
- Small, focused commits. Message style matches history: `fix(pay): ...`, `perf(db): ...`, `sec(auth): ...`, `test(...)`, `refactor(...)` (refactor only when a fix needs it).

## Heavy commands go through the CPU limiter

The Mac is shared and usually overloaded. Run every `go test`, `go vet`, `go build`, `golangci-lint` and benchmark through the slot limiter:

```sh
. "/Users/elvin/Developer/路由器计费/.agents/fleet/env.sh"
"$FLEET_DIR/slot" go test -race -count=1 ./internal/db/...
"$FLEET_DIR/slot" "$FLEET_DIR/check.sh"        # full CI-equivalent check of the current worktree
```

`slot` may print "waiting"; that is normal. Use explicit timeouts of at least 30 minutes for full checks. Prefer targeted package tests while iterating and the full `check.sh` before gating.

## Getting work onto main: the gate

Commit in your worktree, make sure `git status` is clean, then (bash tool timeout 1800000 ms):

```sh
"/Users/elvin/Developer/路由器计费/.agents/fleet/gate-wait" <lane>
```

`gate-wait` starts `gate.sh <lane>` in the background and waits up to 25 minutes. If it prints `STILL WAITING`, run the same command again (it never starts a second gate for your lane). Other lanes may be ahead of you in the merge queue; a full check takes several minutes.

The gate waits for a global merge lock, rebases `opt/<lane>` onto `main`, runs `check.sh`, and fast-forwards `main`. It records MERGED / GATE-FAIL / CONFLICT in `ledger.md` and the latest result in `gate-status/<lane>`. Results: `DONE OK` merged (or nothing to merge); `GATE-FAIL` checks failed (read `/tmp/fleet-gate-<lane>.log`); `DIRTY-OR-USAGE` worktree not clean; `CONFLICT` rebase conflict (branch restored; run `git rebase main` yourself, resolve, re-test, gate again); `FF-FAIL` fast-forward of main failed (report as BLOCKER).
After `DONE OK` your branch is identical to main; keep committing on it.

Gate often: every 1–3 finished findings. Long-lived unmerged branches cause conflicts.
Never run `git merge`, `git reset --hard`, `git push` or force operations yourself, and never touch other lanes' branches or worktrees.

## Ledger and blockers

`ledger.md` is append-only, one line per event: `MM-DD HH:MM | <lane> | <TEXT>`. Use it for `REQUEST <lane>: ...`, `BLOCKER: ...`, `DONE: ...`.
Before starting each iteration, read the ledger for `REQUEST <your lane>` lines and for BLOCKER lines that affect you.

If you are blocked by something outside your lane (main is red, a test outside your area fails or flakes, the tooling misbehaves, a needed change belongs to another lane), append a `BLOCKER:` line and also call `send_message` (sessionId `parent`, severity `info`) with one or two sentences. Do not use severity `warning`, `success` or `error` yourself. Then keep working on other findings.

A test that fails at random: rerun it once. If it is in your area, fix the flake. If not, report it as a BLOCKER and continue.

## Your log: `lanes/<lane>.log.md`

Create it on the first iteration with these sections, and keep it current, since each iteration starts with no memory except this file and git:

```
# Lane <lane> log
## Coverage            (one row per owned file: file | reviewed? | findings)
## Findings            (- [F<n>] file:line, problem, severity, status: open | merged <sha> | wontfix: reason | request→<lane>)
## Iterations          (- <date time> what was done, gate result)
```

## Definition of done (per lane)

The lane is complete only when all of these hold:

1. Every owned file has a Coverage row marked reviewed against the five goal areas above.
2. Every finding is `merged <sha>` (the sha is reachable from `main`), `wontfix` with a reason, or a `request→<lane>` that exists in the ledger.
3. `git -C "/Users/elvin/Developer/路由器计费/.worktrees/<lane>" status --porcelain` is empty and `git rev-list --count main..opt/<lane>` is 0.
4. Requests addressed to your lane in the ledger are handled (merged or answered with wontfix in the ledger).
5. You appended `DONE: <n> findings merged, <m> wontfix` to the ledger and wrote `LANE COMPLETE` as the last line of your log.

Do not declare completion while a finding is open. Do not pad the list with cosmetic changes to look productive; "reviewed, no findings" is a valid coverage row.
