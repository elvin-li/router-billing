package server

import (
	"net/http"
	"net/url"
	"strings"
)

var wifiEscaper = strings.NewReplacer(`\`, `\\`, `;`, `\;`, `,`, `\,`, `"`, `\"`, `:`, `\:`)

// wifiQRPayload formats a camera-scannable WIFI:T:<auth>;S:<ssid>;P:<password>;H:<hidden>;; string.
func wifiQRPayload(ssid, password string, hidden bool) string {
	var b strings.Builder
	b.Grow(len(ssid) + len(password) + 24)
	b.WriteString("WIFI:")
	if password == "" {
		b.WriteString("T:nopass;S:")
		b.WriteString(escapeWifi(ssid))
		b.WriteByte(';')
	} else {
		b.WriteString("T:WPA;S:")
		b.WriteString(escapeWifi(ssid))
		b.WriteString(";P:")
		b.WriteString(escapeWifi(password))
		b.WriteByte(';')
	}
	if hidden {
		b.WriteString("H:true;")
	}
	b.WriteByte(';')
	return b.String()
}

func escapeWifi(s string) string {
	return wifiEscaper.Replace(s)
}

type ssidCard struct {
	Title       string
	SSID        string
	HasPassword bool
	Password    string
	Tip         string
	QRPath      string
}

// handleAdminSSIDCards renders printable Wi-Fi scan-to-join cards (GET /admin/ssid-cards).
func (a *App) handleAdminSSIDCards(w http.ResponseWriter, r *http.Request) {
	info := a.Cfg.SSIDs
	if info.Free == "" {
		info.Free = "Free_WiFi"
	}
	if info.Paid == "" {
		info.Paid = "Paid_WiFi"
	}
	if info.PaidSecure == "" {
		info.PaidSecure = "Paid_Secure_WiFi"
	}
	freeCard := ssidCard{
		Title:  "熟人 / 管理 WiFi（加密）",
		SSID:   info.Free,
		Tip:    "信任的人才连这个 · 管理员也用这个进 /admin",
		QRPath: "/admin/ssid-cards/qr?ssid=" + url.QueryEscape(info.Free),
	}
	if info.FreeKey != "" {
		freeCard.HasPassword = true
		freeCard.Password = info.FreeKey
		freeCard.QRPath += "&password=" + url.QueryEscape(info.FreeKey)
	}
	cards := []ssidCard{
		freeCard,
		{
			Title:  "付费 WiFi（开放，扫码付）",
			SSID:   info.Paid,
			Tip:    "客户连这个 · 浏览器自动跳付费页",
			QRPath: "/admin/ssid-cards/qr?ssid=" + url.QueryEscape(info.Paid),
		},
	}
	if info.PaidKey != "" {
		cards = append(cards, ssidCard{
			Title:       "VIP 付费 WiFi（加密）",
			SSID:        info.PaidSecure,
			HasPassword: true,
			Password:    info.PaidKey,
			Tip:         "VIP 客户：已付费设备 + 知道密码才能连",
			QRPath:      "/admin/ssid-cards/qr?ssid=" + url.QueryEscape(info.PaidSecure) + "&password=" + url.QueryEscape(info.PaidKey),
		})
	}

	portal := a.Cfg.PortalBase() + "/user/login"
	cards = append(cards, ssidCard{
		Title:  "已注册账号？扫码登录",
		SSID:   portal,
		Tip:    "在已有任意网络下扫码进入账号管理",
		QRPath: "/admin/ssid-cards/qr?url=" + url.QueryEscape(portal),
	})

	a.render(w, "admin_ssid_cards.html", a.adminCtx(r, "ssid-cards", map[string]any{
		"Cards":  cards,
		"Portal": portal,
	}))
}

// handleAdminSSIDCardQR encodes a Wi-Fi or URL payload as a QR PNG (GET /admin/ssid-cards/qr).
func (a *App) handleAdminSSIDCardQR(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var payload string
	if u := q.Get("url"); u != "" {
		payload = u
	} else {
		ssid := q.Get("ssid")
		if ssid == "" {
			http.Error(w, "missing ssid or url", http.StatusBadRequest)
			return
		}
		payload = wifiQRPayload(ssid, q.Get("password"), false)
	}
	writeQRPNG(w, payload, "public, max-age=300", "qr: ")
}
