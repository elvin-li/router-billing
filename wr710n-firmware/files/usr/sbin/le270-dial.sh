#!/bin/sh
# Auto-dial and interface binding for Fibocom LE270 (Eigencomm EC718) USB modems.
# Supports RNDIS (usb0), CDC-ECM (ethX/usb0), CDC-NCM (wwan0), and AT activation
# across both swconfig (network.wan_4g.ifname) and DSA (network.wan_4g.device) schemas.

LOCK="/tmp/le270-dial.lock"
LOG_TAG="le270"

if ! mkdir "$LOCK" 2>/dev/null; then
	exit 0
fi
trap 'rm -rf "$LOCK"' EXIT
trap 'rm -rf "$LOCK"; exit 1' INT TERM HUP

. /lib/le270.sh

log() {
	logger -t "$LOG_TAG" "$1"
}

bind_option_if_needed() {
	has_tty_port && return 0
	[ -w /sys/bus/usb-serial/drivers/option1/new_id ] || return 0

	local u vid pid
	for u in /sys/bus/usb/devices/*; do
		[ -r "$u/idVendor" ] && [ -r "$u/idProduct" ] || continue
		IFS= read -r vid < "$u/idVendor" 2>/dev/null || continue
		IFS= read -r pid < "$u/idProduct" 2>/dev/null || continue
		case "$vid" in
			2cb7|19d1|1e0e|1782)
				log "Registering USB modem $vid:$pid to option1 serial driver"
				printf '%s %s\n' "$vid" "$pid" > /sys/bus/usb-serial/drivers/option1/new_id 2>/dev/null || true
				sleep 1
				;;
		esac
	done
}

dial_via_at() {
	local found=""
	found=$(find_at_port || true)
	if [ -z "$found" ]; then
		log "No responsive AT port found (OK if modem auto-dials natively via RNDIS/ECM)"
		return 1
	fi

	log "Found AT port: $found, sending auto-dial commands"
	send_at "$found" "AT+CFUN=1" 3 || true
	send_at "$found" "AT+CGACT=1,1" 3 || true
	send_at "$found" "AT+GTRNDIS=1,1" 3 || true
	send_at "$found" "AT+ECNETDEVCTL=2,1,1" 3 || true
	return 0
}

bind_option_if_needed
dial_via_at || true
sleep 2

USB_DEV=""
if ! find_usb_netdev USB_DEV || [ -z "$USB_DEV" ]; then
	log "No USB network interface detected yet"
	exit 0
fi

log "Detected USB modem network interface: $USB_DEV"
ip link set "$USB_DEV" up 2>/dev/null || ifconfig "$USB_DEV" up 2>/dev/null || true

DEV_OPT="device"
if uci -q get network.wan_4g.ifname >/dev/null 2>&1 || \
   { ! uci -q get network.wan_4g.device >/dev/null 2>&1 && uci -q get network.lan.ifname >/dev/null 2>&1; }; then
	DEV_OPT="ifname"
fi

CUR_DEV=$(uci -q get "network.wan_4g.${DEV_OPT}" || true)
if [ "$CUR_DEV" != "$USB_DEV" ]; then
	log "Updating network.wan_4g.${DEV_OPT} from '$CUR_DEV' to '$USB_DEV'"
	uci set "network.wan_4g.${DEV_OPT}=$USB_DEV"
	uci commit network
	/etc/init.d/network reload
	sleep 2
fi

ADDR_INFO=$(ip addr show dev "$USB_DEV" 2>/dev/null || ifconfig "$USB_DEV" 2>/dev/null || true)
case "$ADDR_INFO" in
	*"inet "*) ;;
	*)
		log "Bringing up wan_4g ($USB_DEV) via DHCP"
		ifup wan_4g
		;;
esac

exit 0
