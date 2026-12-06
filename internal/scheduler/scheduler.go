package scheduler

import (
	"context"
	"log"
	"time"
)

// Expirer expires due MAC subscriptions and removes them from the firewall.
type Expirer interface {
	ExpireDue(ctx context.Context) (int, error)
}

// Run executes e.ExpireDue immediately and on every interval until ctx is canceled.
// Errors are logged without stopping the loop.
func Run(ctx context.Context, e Expirer, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	if _, err := e.ExpireDue(ctx); err != nil {
		log.Printf("scheduler: initial expire: %v", err)
	}
	if ctx.Err() != nil {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := e.ExpireDue(ctx); err != nil {
				log.Printf("scheduler: expire: %v", err)
			}
		}
	}
}
