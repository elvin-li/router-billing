package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

// setupJSONLogger configures standard log output to emit one JSON object per
// line: {"ts":"…","svc":"router-billing","ver":"…","msg":"…"}.
// Timestamp uses UTC RFC3339 with microsecond precision.
func setupJSONLogger(version string) {
	log.SetFlags(0)
	log.SetOutput(&jsonLogWriter{
		out:     os.Stderr,
		version: version,
	})
}

type jsonLogRecord struct {
	TS  string `json:"ts"`
	Svc string `json:"svc"`
	Ver string `json:"ver"`
	Msg string `json:"msg"`
}

type jsonLogWriter struct {
	out     io.Writer
	version string
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (w *jsonLogWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if len(p) > 0 && p[len(p)-1] == '\n' {
		p = p[:len(p)-1]
	}
	var tsBuf [27]byte
	rec := jsonLogRecord{
		TS:  string(time.Now().UTC().AppendFormat(tsBuf[:0], "2006-01-02T15:04:05.000000Z")),
		Svc: "router-billing",
		Ver: w.version,
		Msg: string(p),
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Reset()
	enc := json.NewEncoder(&w.buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return 0, err
	}
	if _, err := w.out.Write(w.buf.Bytes()); err != nil {
		return 0, err
	}
	return origLen, nil
}
