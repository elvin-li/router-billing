package server

import (
	"database/sql"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"router-billing/internal/db"
)

// openProbeDB opens path as an immutable read-only SQLite database for schema validation.
func openProbeDB(path string) (*sql.DB, error) {
	return sql.Open(db.SQLiteDriverName, "file:"+path+"?mode=ro&immutable=1")
}

// handleAdminBackup checkpoints the WAL and streams the SQLite database file (GET /admin/backup).
func (a *App) handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	a.streamBackup(w, r, "admin", clientIP(r))
}

// handleAPIBackup checkpoints the WAL and streams the SQLite database file (GET /api/admin/backup).
func (a *App) handleAPIBackup(w http.ResponseWriter, r *http.Request, actor string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	a.streamBackup(w, r, actor, clientIP(r))
}

func (a *App) streamBackup(w http.ResponseWriter, r *http.Request, actor, ip string) {
	if _, err := a.DB.Exec(r.Context(), "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		log.Printf("backup: checkpoint failed: %v", err)
	}
	f, err := os.Open(a.Cfg.DBPath)
	if err != nil {
		http.Error(w, "open db: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	stamp := time.Now().Format("20060102-150405")
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="billing-`+stamp+`.db"`)
	size := int64(0)
	if st != nil {
		size = st.Size()
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("backup: copy: %v", err)
	}
	via := "ui"
	if strings.HasPrefix(actor, "api:") {
		via = "api"
	}
	a.DB.Audit(r.Context(), actor, "backup", "",
		fmt.Sprintf("size=%d via=%s ip=%s", size, via, ip))
}

// handleAdminBackupRestore validates an uploaded SQLite database and stages it as
// <dbPath>.pending-restore so MaybeApplyPendingRestore swaps it in on next service start.
func (a *App) handleAdminBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/health", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		http.Error(w, "upload too large or malformed", http.StatusBadRequest)
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	file, hdr, err := r.FormFile("backup")
	if err != nil {
		http.Error(w, "missing field: backup", http.StatusBadRequest)
		return
	}
	defer file.Close()

	dir := filepath.Dir(a.Cfg.DBPath)
	tmp, err := os.CreateTemp(dir, ".restore-*.db.upload")
	if err != nil {
		http.Error(w, "tempfile: "+err.Error(), http.StatusInternalServerError)
		return
	}
	tmpPath := tmp.Name()
	closed := false
	cleanup := func() {
		if !closed {
			_ = tmp.Close()
			closed = true
		}
		_ = os.Remove(tmpPath)
	}

	if _, err := io.Copy(tmp, file); err != nil {
		cleanup()
		http.Error(w, "write: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = file.Close()
	if r.MultipartForm != nil {
		_ = r.MultipartForm.RemoveAll()
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		http.Error(w, "fsync: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tmp.Close(); err != nil {
		closed = true
		cleanup()
		http.Error(w, "close: "+err.Error(), http.StatusInternalServerError)
		return
	}
	closed = true

	if err := validateSQLiteFile(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		http.Error(w, "validation: "+err.Error(), http.StatusBadRequest)
		return
	}

	pending := a.Cfg.DBPath + ".pending-restore"
	if err := os.Rename(tmpPath, pending); err != nil {
		cleanup()
		http.Error(w, "stage: "+err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("restore: staged %s (%d B) as %s — admin must restart to apply",
		hdr.Filename, hdr.Size, pending)
	a.DB.Audit(r.Context(), "admin", "restore_staged", hdr.Filename,
		"size="+strconv.FormatInt(hdr.Size, 10))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset=utf-8>
<title>restore staged</title><style>body{font-family:-apple-system,sans-serif;max-width:560px;margin:60px auto;padding:0 20px;line-height:1.6;color:#0f172a}code{background:#f1f5f9;padding:1px 6px;border-radius:4px}</style>
</head><body>
<h1>✓ 备份已上传，等待重启切换</h1>
<p>已暂存为：<code>%s</code>（%d 字节）</p>
<p>当前服务仍在用旧 DB，所有请求照常工作。</p>
<p style="background:#fef3c7;padding:12px 16px;border-radius:8px;">
要正式生效，<strong>在路由器上执行</strong>：
<br><br><code>/etc/init.d/router-billing restart</code><br><br>
重启时会自动把旧 DB 备份到 <code>%s.before-restore-YYYYMMDD-HHMMSS</code>，再切到新文件。
</p>
<p>反悔？删掉暂存文件即可恢复原状：<br><code>rm %s</code></p>
<p><a href="/admin/health">← 返回</a></p>
</body></html>`, pending, hdr.Size, a.Cfg.DBPath, pending)
}

// MaybeApplyPendingRestore atomically replaces dbPath with <dbPath>.pending-restore on startup
// and archives the existing DB as <dbPath>.before-restore-<timestamp>.
func MaybeApplyPendingRestore(dbPath string) error {
	pending := dbPath + ".pending-restore"
	st, err := os.Stat(pending)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if st.Size() < 16 {
		_ = os.Remove(pending)
		return fmt.Errorf("pending-restore too small (%d B); removed", st.Size())
	}
	if err := validateSQLiteFile(pending); err != nil {
		_ = os.Remove(pending)
		return fmt.Errorf("pending-restore failed validation: %w; removed", err)
	}
	stamp := time.Now().Format("20060102-150405")
	rollback := dbPath + ".before-restore-" + stamp
	if _, err := os.Stat(dbPath); err == nil {
		if err := os.Rename(dbPath, rollback); err != nil {
			return fmt.Errorf("rollback rename: %w", err)
		}
		_ = os.Rename(dbPath+"-wal", rollback+"-wal")
		_ = os.Rename(dbPath+"-shm", rollback+"-shm")
	}
	if err := os.Rename(pending, dbPath); err != nil {
		_ = os.Rename(rollback, dbPath)
		return fmt.Errorf("apply rename: %w", err)
	}
	log.Printf("restore: applied %s; archived replaced db at %s", dbPath, rollback)
	return nil
}

// validateSQLiteFile verifies the SQLite 3 header magic and the presence of the `macs` table.
func validateSQLiteFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("read header: %w", err)
	}
	if string(hdr[:]) != "SQLite format 3\x00" {
		return fmt.Errorf("not a SQLite 3 database (bad magic)")
	}
	probe, err := openProbeDB(path)
	if err != nil {
		return fmt.Errorf("open probe: %w", err)
	}
	defer probe.Close()
	var n int
	if err := probe.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='macs'`).Scan(&n); err != nil {
		return fmt.Errorf("schema probe: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("uploaded file has no `macs` table — not a router-billing DB")
	}
	return nil
}
