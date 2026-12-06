#!/bin/sh
# 3-tier self-healing connectivity watchdog for LE270 USB modems.
# Tier 1 (fails 2 & 4): re-dial LE270 + restart wan_4g
# Tier 2 (fail 6):      AT+CFUN=1,1 modem soft-reboot
# Tier 3 (fail 10):     router reboot

LOCK="/tmp/le270-watchdog.lock"
FAIL_FILE="/tmp/le270_fail_count"
LOG_TAG="le270-watchdog"

if ! mkdir "$LOCK" 2>/dev/null; then
	exit 0
fi
trap 'rm -rf "$LOCK"' EXIT
trap 'rm -rf "$LOCK"; exit 1' INT TERM HUP

. /lib/le270.sh

soft_reboot_modem() {
	local port=""
	port=$(find_at_port || true)
	if [ -n "$port" ]; then
		logger -t "$LOG_TAG" "Tier 2: sending AT+CFUN=1,1 modem soft-reboot on $port"
		send_at "$port" "AT+CFUN=1,1" 3 || true
		rm -f "$AT_PORT_CACHE"
		ifdown wan_4g 2>/dev/null || true
		return 0
	fi
	logger -t "$LOG_TAG" "Tier 2: no responsive AT port found, falling back to redial + wan_4g restart"
	/usr/sbin/le270-dial.sh
	ifdown wan_4g
	sleep 2
	ifup wan_4g
	return 1
}

USB_DEV=""
if ! find_usb_netdev USB_DEV || [ -z "$USB_DEV" ]; then
	if has_tty_port; then
		logger -t "$LOG_TAG" "USB serial present without netdev, invoking le270-dial.sh"
		/usr/sbin/le270-dial.sh
	fi
	exit 0
fi

if ping -I "$USB_DEV" -c 2 -W 3 223.5.5.5 >/dev/null 2>&1 || \
   ping -I "$USB_DEV" -c 2 -W 3 119.29.29.29 >/dev/null 2>&1; then
	cur=""
	[ -r "$FAIL_FILE" ] && { IFS= read -r cur < "$FAIL_FILE" || true; }
	[ "$cur" = "0" ] || printf '0\n' > "$FAIL_FILE"
	exit 0
fi

FAILS=0
[ -r "$FAIL_FILE" ] && { IFS= read -r FAILS < "$FAIL_FILE" || true; }
case "$FAILS" in
	''|*[!0-9]*) FAILS=0 ;;
esac
FAILS=$((FAILS + 1))
printf '%s\n' "$FAILS" > "$FAIL_FILE"

logger -t "$LOG_TAG" "Connectivity check failed on $USB_DEV ($FAILS/10)"

case "$FAILS" in
	2|4)
		logger -t "$LOG_TAG" "Tier 1 (fail $FAILS): re-dialing LE270 and restarting wan_4g"
		/usr/sbin/le270-dial.sh
		ifdown wan_4g
		sleep 2
		ifup wan_4g
		;;
	6)
		soft_reboot_modem
		;;
	*)
		if [ "$FAILS" -ge 10 ]; then
			printf '0\n' > "$FAIL_FILE"
			logger -t "$LOG_TAG" "Tier 3 (fail $FAILS): connectivity unrecoverable, rebooting router"
			sync
			reboot
		fi
		;;
esac
