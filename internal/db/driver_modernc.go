//go:build !cgo

package db

import _ "modernc.org/sqlite"

const SQLiteDriverName = "sqlite"

func sqliteDSN(path string) string {
	return "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)"
}
