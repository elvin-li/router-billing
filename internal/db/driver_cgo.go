//go:build cgo

package db

import _ "github.com/mattn/go-sqlite3"

const SQLiteDriverName = "sqlite3"

func sqliteDSN(path string) string {
	return "file:" + path + "?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=on"
}
