# TP-Link TL-WR710N v1 OpenWrt 19.07 Firmware

Custom OpenWrt 19.07.10 (`ath79/generic`, profile `tplink_tl-wr710n-v1`) firmware for **Fibocom LE270 (Eigencomm EC718) 4G USB modems**.

> **WARNING — 8MB Flash Required**: Only **8MB Flash** TL-WR710N v1 units (**EU/US** retail versions, or **hardware-modded CN** units upgraded to 8MB Flash) can flash these images. **Stock CN TL-WR710N v1 units only have 2MB Flash and CANNOT flash OpenWrt.**

## Built-in Features

- **LE270 USB 4G Modem Auto-Dial**: USB 1.1/2.0 (`ohci` + `chipidea2`), RNDIS/ECM/NCM + ACM/Option serial drivers, hotplug + boot auto-bind (`le270-dial.sh`), `wan_4g` primary WAN (metric 10) with fast DNS (`223.5.5.5`, `119.29.29.29`, `peerdns=0`).
- **3-Tier Self-Healing Watchdog** (`/usr/sbin/le270-watchdog.sh`, cron every 2 min):
  - **Tier 1** (fails 2 & 4): Re-dial LE270 and restart `wan_4g`.
  - **Tier 2** (fail 6): Send `AT+CFUN=1,1` modem soft-reboot.
  - **Tier 3** (fail 10): Reboot router.
- **Two Variants** (IPv6 & PPPoE stripped to save RAM/Flash on 32MB RAM devices):
  - `mini-luci`: Lightweight LuCI web UI (`uhttpd`, `luci-mod-admin-full`, `luci-theme-bootstrap`).
  - `no-luci`: Pure SSH image with maximum free RAM and Flash.
- **Default Network & Wi-Fi**: LAN `192.168.2.1`, SSID `OpenWrt-TL-WR710N` (password `TL-WR710N-2026`).

## Building

Requires Docker (`linux/amd64`):

```bash
cd wr710n-firmware
./build.sh
```

Output images are placed in `wr710n-firmware/out/mini-luci/` and `wr710n-firmware/out/no-luci/`.

## Verification

SSH into `root@192.168.2.1` and run:

```sh
le270-status.sh
```
