#!/bin/sh
# 创建或更新加密收费 SSID（共用 paid 区域与 MAC 白名单）：
#   PAID_SECURE_SSID=Paid_Secure_WiFi PAID_SECURE_KEY=超过8位的密码 sh setup-secure-ssid.sh
set -e

PAID_SECURE_SSID="${PAID_SECURE_SSID:-Paid_Secure_WiFi}"
PAID_SECURE_KEY="${PAID_SECURE_KEY:-}"

[ -n "$PAID_SECURE_KEY" ] || { echo "请先 export PAID_SECURE_KEY=至少8位密码" >&2; exit 2; }
[ "${#PAID_SECURE_KEY}" -ge 8 ] || { echo "密码至少 8 位" >&2; exit 2; }

WIRELESS_CFG="$(uci -q show wireless 2>/dev/null || true)"
WIFI_DEV=""
SECTION=""
while IFS= read -r line; do
    case "$line" in
        wireless.*=wifi-device)
            if [ -z "$WIFI_DEV" ]; then
                s="${line#wireless.}"
                s="${s%=wifi-device}"
                case "$s" in
                    *.*) ;;
                    *) WIFI_DEV="$s" ;;
                esac
            fi
            ;;
        wireless.*.ssid="'${PAID_SECURE_SSID}'")
            if [ -z "$SECTION" ]; then
                s="${line#wireless.}"
                s="${s%.ssid=*}"
                case "$s" in
                    *.*) ;;
                    *) SECTION="$s" ;;
                esac
            fi
            ;;
    esac
done <<EOF
$WIRELESS_CFG
EOF

[ -n "$WIFI_DEV" ] || { echo "找不到 wifi-device" >&2; exit 1; }

if [ -n "$SECTION" ]; then
    echo "SSID ${PAID_SECURE_SSID} 已存在，仅更新密码"
    uci batch >/dev/null <<EOF
set wireless.${SECTION}.encryption='psk2'
set wireless.${SECTION}.key='${PAID_SECURE_KEY}'
set wireless.${SECTION}.isolate='1'
commit wireless
EOF
else
    echo "新增 ${PAID_SECURE_SSID}"
    uci batch >/dev/null <<EOF
add wireless wifi-iface
set wireless.@wifi-iface[-1].device='${WIFI_DEV}'
set wireless.@wifi-iface[-1].network='paid'
set wireless.@wifi-iface[-1].mode='ap'
set wireless.@wifi-iface[-1].ssid='${PAID_SECURE_SSID}'
set wireless.@wifi-iface[-1].ifname='wl-paidsec'
set wireless.@wifi-iface[-1].encryption='psk2'
set wireless.@wifi-iface[-1].key='${PAID_SECURE_KEY}'
set wireless.@wifi-iface[-1].isolate='1'
commit wireless
EOF
fi

wifi reload
echo "完成。${PAID_SECURE_SSID} (psk2) 已上线。"
