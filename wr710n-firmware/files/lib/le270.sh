# Shared sysfs and AT-command helpers for Fibocom LE270 (Eigencomm EC718) USB modems.
# Sourced by /etc/hotplug.d/net/30-le270-net and /usr/sbin/le270-*.sh under BusyBox ash.

AT_PORT_CACHE="/tmp/le270_at_port"

has_tty_port() {
	local p
	for p in /dev/ttyUSB* /dev/ttyACM*; do
		[ -c "$p" ] && return 0
	done
	return 1
}

is_usb_netdev() {
	local dev="$1"
	case "$dev" in
		''|lo|eth0|lan*|wan|br-*|phy*|wlan*|mon*|wg*) return 1 ;;
	esac
	[ -e "/sys/class/net/$dev/device" ] || return 1
	[ -d "/sys/class/net/$dev/wireless" ] && return 1
	[ -e "/sys/class/net/$dev/phy80211" ] && return 1
	if [ -e "/sys/class/net/$dev/device/bInterfaceNumber" ] || \
	   [ -d "/sys/class/net/$dev/device/subsystem/drivers/usb" ]; then
		return 0
	fi
	return 1
}

find_usb_netdev() {
	local d dev
	for d in /sys/class/net/*; do
		[ -e "$d" ] || continue
		dev="${d##*/}"
		if is_usb_netdev "$dev"; then
			if [ -n "${1:-}" ]; then
				eval "$1=\$dev"
			else
				printf '%s\n' "$dev"
			fi
			return 0
		fi
	done
	[ -n "${1:-}" ] && eval "$1=''"
	return 1
}

send_at() {
	local port="$1" cmd="$2" timeout="${3:-2}"
	chat -t "$timeout" '' "$cmd" 'OK' < "$port" > "$port" 2>/dev/null
}

find_at_port() {
	local port=""
	if [ -r "$AT_PORT_CACHE" ]; then
		IFS= read -r port < "$AT_PORT_CACHE" || true
		if [ -c "$port" ] && send_at "$port" "AT" 2; then
			printf '%s\n' "$port"
			return 0
		fi
	fi
	for port in /dev/ttyACM* /dev/ttyUSB*; do
		[ -c "$port" ] || continue
		if send_at "$port" "AT" 2; then
			printf '%s\n' "$port" > "$AT_PORT_CACHE"
			printf '%s\n' "$port"
			return 0
		fi
	done
	return 1
}
