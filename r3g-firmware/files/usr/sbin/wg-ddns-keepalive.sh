#!/bin/sh
# Dynamic WireGuard DDNS endpoint refresher and keepalive helper (IPv4-only for 4G).
# Reads public_key, endpoint_host, and endpoint_port from UCI network.wg0_home.
# Safe no-op when WireGuard or wg0 / wg0_home is not configured.

IFACE="wg0"
PEER_SEC="wg0_home"
LOG_TAG="wg-ddns"
STALE_SEC=180

[ -d "/sys/class/net/$IFACE" ] || exit 0
command -v wg >/dev/null 2>&1 || exit 0

PEER_KEY=$(uci -q get "network.${PEER_SEC}.public_key")
ENDPOINT_HOST=$(uci -q get "network.${PEER_SEC}.endpoint_host")
ENDPOINT_PORT=$(uci -q get "network.${PEER_SEC}.endpoint_port")

if [ -z "$PEER_KEY" ] || [ -z "$ENDPOINT_HOST" ] || [ -z "$ENDPOINT_PORT" ]; then
	exit 0
fi

NEW_IP=$(resolveip -4 "$ENDPOINT_HOST" 2>/dev/null) || NEW_IP=""
NEW_IP="${NEW_IP%%
*}"
if [ -z "$NEW_IP" ]; then
	logger -t "$LOG_TAG" "Failed to resolve IPv4 for $ENDPOINT_HOST"
	exit 0
fi

TARGET_EP="${NEW_IP}:${ENDPOINT_PORT}"
TAB="$(printf '\t')"
CUR_EP=""
LAST_HS=0
while IFS="$TAB" read -r pub _psk ep _aips hs _rx _tx _ka; do
	if [ -n "$_ka" ] && [ "$pub" = "$PEER_KEY" ]; then
		CUR_EP="$ep"
		LAST_HS="$hs"
		break
	fi
done <<EOF
$(wg show "$IFACE" dump 2>/dev/null)
EOF

if [ "$CUR_EP" != "$TARGET_EP" ]; then
	logger -t "$LOG_TAG" "Updating $IFACE endpoint ($CUR_EP -> $TARGET_EP)"
	wg set "$IFACE" peer "$PEER_KEY" endpoint "$TARGET_EP"
	exit 0
fi

case "$LAST_HS" in
	''|*[!0-9]*) LAST_HS=0 ;;
esac

NOW=$(date +%s)
AGE=$((NOW - LAST_HS))
if [ "$LAST_HS" -eq 0 ] || [ "$AGE" -gt "$STALE_SEC" ]; then
	logger -t "$LOG_TAG" "Handshake stale (${AGE}s), refreshing $IFACE endpoint $TARGET_EP"
	wg set "$IFACE" peer "$PEER_KEY" endpoint "$TARGET_EP"
fi

exit 0
