#!/bin/sh
# One-command diagnostic report for LE270 USB modems.

. /lib/le270.sh

echo "=== System Resources ==="
free -m
df -h /overlay

echo ""
echo "=== USB Devices (lsusb) ==="
lsusb 2>/dev/null || echo "lsusb not available"

echo ""
echo "=== Loaded USB/Modem Kernel Modules ==="
lsmod | grep -E 'usb|rndis|cdc|option|acm|xhci|chipidea|ohci|ehci' || true

echo ""
echo "=== Serial Ports ==="
ls -l /dev/ttyACM* /dev/ttyUSB* 2>/dev/null || echo "None"

echo ""
echo "=== USB Network Interfaces ==="
FOUND_NET=""
for d in /sys/class/net/*; do
	[ -e "$d" ] || continue
	dev="${d##*/}"
	if is_usb_netdev "$dev"; then
		FOUND_NET="$dev"
		echo "Detected USB netdev: $dev"
		ip addr show dev "$dev" 2>/dev/null || ifconfig "$dev" 2>/dev/null || true
	fi
done
[ -z "$FOUND_NET" ] && echo "No USB network interface detected"

echo ""
echo "=== wan_4g UCI & Status ==="
uci show network.wan_4g 2>/dev/null || true
ubus call network.interface.wan_4g status 2>/dev/null | grep -E '"up"|"device"|"address"|"nexthop"' || true

echo ""
echo "=== Routing Table ==="
ip route

echo ""
echo "=== Internet Connectivity Test ==="
if [ -n "$FOUND_NET" ]; then
	ping -I "$FOUND_NET" -c 3 -W 3 223.5.5.5 || echo "Ping via $FOUND_NET failed"
else
	ping -c 3 -W 3 223.5.5.5 || echo "Default ping failed"
fi

echo ""
echo "=== Recent LE270 Syslog ==="
logread | grep -iE 'le270|usb|rndis|cdc|option' | tail -n 20
