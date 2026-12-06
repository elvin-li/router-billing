package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// handleAdminDevicesStream streams the live device list over SSE every 5 seconds.
func (a *App) handleAdminDevicesStream(w http.ResponseWriter, r *http.Request) {
	serveSSE(w, r, "devices", 5*time.Second, func(ctx context.Context) ([]byte, error) {
		return json.Marshal(a.buildDeviceList(ctx))
	})
}

type deviceJSON struct {
	MAC        string `json:"mac"`
	IP         string `json:"ip"`
	Hostname   string `json:"hostname"`
	Online     bool   `json:"online"`
	Known      bool   `json:"known"`
	Active     bool   `json:"active"`
	Label      string `json:"label,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	LastSeenAt string `json:"last_seen_at"`
	Bytes      uint64 `json:"bytes"`
	Packets    uint64 `json:"packets"`
	BytesHuman string `json:"bytes_human"`
}

func (a *App) buildDeviceList(ctx context.Context) []deviceJSON {
	views := a.collectDevices(ctx)
	out := make([]deviceJSON, len(views))
	for i, dv := range views {
		dj := deviceJSON{
			MAC:        dv.MAC,
			IP:         dv.IP,
			Hostname:   dv.Hostname,
			Online:     dv.Online,
			Known:      dv.Known,
			Active:     dv.Active,
			Label:      dv.Label,
			LastSeenAt: dv.LastSeen.Local().Format("2006-01-02 15:04:05"),
			Bytes:      dv.Bytes,
			Packets:    dv.Packets,
		}
		if dv.Known {
			dj.ExpiresAt = formatTime(dv.ExpiresAt)
		}
		if dv.Bytes > 0 {
			dj.BytesHuman = humanBytes(dv.Bytes)
		}
		out[i] = dj
	}
	return out
}
