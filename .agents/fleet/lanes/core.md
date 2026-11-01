# Lane core

Owned: `internal/scheduler/**`, `internal/service/**`, `internal/models/**`, `internal/voucher/**`, `internal/backup/**`, `internal/server/expiry_reminder.go`, `internal/server/wait.go`, and their tests.

Focus:
- Billing time arithmetic: session start/extend/expiry, plan durations, schedules (`models/schedule.go`), boundaries at midnight and month ends, time zone (router local time vs UTC in DB), use of monotonic time for intervals, clock jumps on a router without RTC (NTP sync after boot).
- Scheduler: ticker lifecycle, no overlapping runs, stops on shutdown via context, sweep cost per tick on a DB with many sessions, errors not swallowed.
- Voucher generation and redemption: randomness from crypto/rand, uniform alphabet without modulo bias, redemption atomic (exactly one winner under concurrency).
- Backup rotator: crash-safe writes (temp file + fsync + rename), retention ordering, never deletes the newest good backup, behaviour when disk is full.
- Expiry reminders and the wait page: duplicate reminders, goroutine leaks, polling cost.
