package db

import (
	"database/sql"
	"fmt"
)

// runMigrations idempotently applies schema.sql, adds any missing columns,
// and backfills sessions.subject from sessions.username when present.
func runMigrations(d *sql.DB) error {
	if _, err := d.Exec(schemaSQL); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}

	columns := []struct{ table, name, def string }{
		{"macs", "user_id", "INTEGER"},
		{"macs", "schedule_json", "TEXT NOT NULL DEFAULT ''"},
		{"macs", "notes", "TEXT NOT NULL DEFAULT ''"},
		{"orders", "user_id", "INTEGER"},
		{"orders", "last_queried_at", "DATETIME"},
		{"sessions", "kind", "TEXT NOT NULL DEFAULT 'admin'"},
		{"sessions", "subject", "TEXT NOT NULL DEFAULT ''"},
		{"sessions", "user_id", "INTEGER"},
		{"users", "suspended", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "totp_secret", "TEXT NOT NULL DEFAULT ''"},
		{"users", "totp_pending", "TEXT NOT NULL DEFAULT ''"},
		{"users", "notify_expiry", "INTEGER NOT NULL DEFAULT 1"},
	}

	colCache := make(map[string]map[string]bool, 4)
	tableCols := func(table string) (map[string]bool, error) {
		if m, ok := colCache[table]; ok {
			return m, nil
		}
		m, err := loadTableColumns(d, table)
		if err != nil {
			return nil, err
		}
		colCache[table] = m
		return m, nil
	}

	for _, c := range columns {
		cols, err := tableCols(c.table)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", c.table, err)
		}
		if cols[c.name] {
			continue
		}
		if _, err := d.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", c.table, c.name, c.def)); err != nil {
			return fmt.Errorf("alter %s.%s: %w", c.table, c.name, err)
		}
		cols[c.name] = true
	}

	// Copy sessions.username into sessions.subject if the username column exists.
	if sessCols, err := tableCols("sessions"); err == nil && sessCols["username"] {
		if _, err := d.Exec(`UPDATE sessions SET subject = username WHERE subject IS NULL OR subject = ''`); err != nil {
			return fmt.Errorf("backfill sessions.subject: %w", err)
		}
	}
	return nil
}

func loadTableColumns(d *sql.DB, table string) (map[string]bool, error) {
	rows, err := d.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make(map[string]bool, 12)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return cols, nil
}
