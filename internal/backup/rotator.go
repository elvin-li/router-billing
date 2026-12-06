// Package backup runs periodic SQLite snapshots and prunes expired copies.
package backup

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"router-billing/internal/db"
)

type Rotator struct {
	DB         *db.DB
	DBPath     string        // /var/lib/router-billing/billing.db
	Dir        string        // /var/lib/router-billing/backups
	RetainDays int           // 7
	Interval   time.Duration // 24h
	Enabled    bool
}

func (r *Rotator) Run(ctx context.Context) {
	if !r.Enabled {
		return
	}
	if r.Dir == "" {
		r.Dir = filepath.Join(filepath.Dir(r.DBPath), "backups")
	}
	if r.RetainDays <= 0 {
		r.RetainDays = 7
	}
	if r.Interval <= 0 {
		r.Interval = 24 * time.Hour
	}
	if err := os.MkdirAll(r.Dir, 0o755); err != nil {
		log.Printf("backup: mkdir %s: %v (disabled)", r.Dir, err)
		return
	}
	log.Printf("backup: rotator on (dir=%s retain=%dd interval=%s)", r.Dir, r.RetainDays, r.Interval)

	r.once(ctx)
	if ctx.Err() != nil {
		return
	}

	t := time.NewTicker(r.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.once(ctx)
		}
	}
}

func (r *Rotator) once(ctx context.Context) {
	if _, err := r.DB.Exec(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		log.Printf("backup: checkpoint failed: %v", err)
	}
	dst := filepath.Join(r.Dir, fmt.Sprintf("billing-%s.db", time.Now().Format("20060102-150405")))
	if err := copyFile(r.DBPath, dst); err != nil {
		log.Printf("backup: copy: %v", err)
		return
	}
	log.Printf("backup: wrote %s", dst)
	r.prune()
}

func (r *Rotator) prune() {
	cutoff := time.Now().AddDate(0, 0, -r.RetainDays)
	entries, err := os.ReadDir(r.Dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	var items []item
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "billing-") || !strings.HasSuffix(name, ".db") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, item{filepath.Join(r.Dir, name), info.ModTime()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.Before(items[j].mod) })
	// Always retain at least min(keep, len(items)) snapshots regardless of cutoff.
	keep := r.RetainDays
	if keep < 1 {
		keep = 1
	}
	for i, it := range items {
		if it.mod.Before(cutoff) && len(items)-i > keep {
			if err := os.Remove(it.path); err != nil {
				log.Printf("backup: prune %s: %v", it.path, err)
			} else {
				log.Printf("backup: pruned %s", it.path)
			}
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	ok = true
	return nil
}
