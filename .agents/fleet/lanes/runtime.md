# Lane runtime

Owned in `internal/server/`: `server.go`, `health.go`, `metrics.go`, `stats_stream.go`, `devices_stream.go`, plus shared test helpers (`*_test.go` files that define helpers used by many tests, not individual feature tests).

You are also the cross-cutting concurrency lane.

Focus:
- `server.go`: `http.Server` timeouts (ReadHeaderTimeout, ReadTimeout, WriteTimeout vs. SSE streams, IdleTimeout), MaxHeaderBytes, middleware order (recover, logging, security headers, auth), templates parsed once, static file caching headers, graceful shutdown hooks (`cmd/` belongs to `infra`; coordinate through the ledger).
- SSE streams (`stats_stream`, `devices_stream`): goroutine and ticker cleanup when the client disconnects, bounded number of concurrent streams, no per-client DB polling storm (share one producer if cheap), flush errors handled.
- Metrics and health: cheap to scrape, no locks held across I/O, no unbounded label growth.
- Whole-repo concurrency sweep: run `"$FLEET_DIR/slot" go test -race -count=3 ./...` periodically; find shared maps/structs without locks, `sync.WaitGroup` misuse, goroutines without exit paths. Fix in your files; for other lanes' files append `REQUEST <lane>:` with the race report, or fix a test-only flake yourself with a minimal change.
- Test-suite speed: find the slowest tests (`go test -json` timings) and speed up shared helpers (e.g. DB setup per test) without reducing coverage. Faster tests help every lane's gate.
