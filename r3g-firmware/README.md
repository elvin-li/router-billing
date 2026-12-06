# Xiaomi Mi Router 3G (R3G v1) OpenWrt 24.10 Firmware

Custom OpenWrt 24.10.1 (`ramips/mt7621`, profile `xiaomi_mi-router-3g`) firmware preconfigured for **Fibocom LE270 (Eigencomm EC718) 4G USB modems**, dual-band 802.11r Wi-Fi, 3-tier self-healing 4G watchdog, and **WireGuard** remote management.

> **Hardware**: Xiaomi Mi Router 3G v1 (MT7621A, 128MB NAND Flash, 256MB RAM, USB 3.0). Do **not** flash on R3G v2 (no USB, 16MB NOR Flash).

## Built-in Features

- **LE270 USB 4G Modem Auto-Dial**: USB RNDIS/ECM/NCM + ACM/Option serial drivers, hotplug + boot auto-bind (`le270-dial.sh`), primary WAN `wan_4g` (metric 10) with fast DNS (`223.5.5.5`, `119.29.29.29`, `peerdns=0`).
- **3-Tier Self-Healing Watchdog** (`/usr/sbin/le270-watchdog.sh`, cron every 2 min):
  - **Tier 1** (fails 2 & 4): Re-dial LE270 and restart `wan_4g`.
  - **Tier 2** (fail 6): Send `AT+CFUN=1,1` modem soft-reboot.
  - **Tier 3** (fail 10): Reboot router.
- **Dual-Band Merged Wi-Fi + 802.11r**: Both 2.4GHz and 5GHz broadcast `OpenWrt-R3G` (password `R3G-2026`, country `CN`) with Fast Transition (`ieee80211r=1`, `ft_psk_generate_local=1`).
- **WireGuard Out of the Box**: Includes `kmod-wireguard`, `wireguard-tools`, `luci-proto-wireguard`, and `/usr/sbin/wg-ddns-keepalive.sh` (IPv4-only DDNS endpoint refresher + stale-handshake recovery).
- **Default LAN IP**: `192.168.2.1` (avoids conflicts with `192.168.1.1`, `192.168.31.1`, and modem `192.168.225.x`).

## Building

Requires Docker (uses `linux/amd64` `ubuntu:22.04` + OpenWrt 24.10.1 ImageBuilder via TUNA mirror):

```bash
cd r3g-firmware
./build.sh
```

Output images are written to `r3g-firmware/out/`:
- `*-squashfs-kernel1.bin` + `*-squashfs-rootfs0.bin` — initial install from stock/SSH/U-Boot
- `*-squashfs-sysupgrade.bin` — upgrade from existing OpenWrt

## Flashing

### Initial Install (`kernel1.bin` + `rootfs0.bin`)

From stock Xiaomi SSH (or OpenWrt/initramfs SSH), copy both files to `/tmp` and write to `kernel1` and `rootfs0`:

```sh
# On your Mac/PC:
scp out/*-squashfs-kernel1.bin out/*-squashfs-rootfs0.bin root@192.168.31.1:/tmp/

# On the router:
mtd write /tmp/*-squashfs-kernel1.bin kernel1
mtd write /tmp/*-squashfs-rootfs0.bin rootfs0
nvram set flag_try_sys1_failed=1
nvram commit
reboot
```

### Upgrading Existing OpenWrt (`sysupgrade.bin`)

Via LuCI (**System → Backup / Flash Firmware**) or SSH:

```sh
scp out/*-squashfs-sysupgrade.bin root@192.168.2.1:/tmp/
ssh root@192.168.2.1 'sysupgrade -n /tmp/*-squashfs-sysupgrade.bin'
```

Use `sysupgrade -n` on major config changes so `/etc/uci-defaults/99-r3g-le270` applies cleanly on first boot.

## Verifying LE270 4G Modem

SSH into `root@192.168.2.1` and run the built-in diagnostic script:

```sh
le270-status.sh
```

This reports memory/overlay usage, `lsusb`, loaded USB/modem kernel modules, `/dev/ttyACM*`/`ttyUSB*` ports, detected USB netdev (`usb0`), `wan_4g` status, routing table, ping test to `223.5.5.5`, and recent `le270` syslog entries.

To inspect watchdog logs:

```sh
logread | grep le270-watchdog
```

## WireGuard Remote Management

WireGuard packages and `/usr/sbin/wg-ddns-keepalive.sh` (cron every 2 min) are preinstalled, but **no keys or domains are baked into the image**. `wg-ddns-keepalive.sh` is a safe no-op until `wg0` and peer section `network.wg0_home` are configured.

Example UCI setup on the router:

```sh
uci set network.wg0=interface
uci set network.wg0.proto='wireguard'
uci set network.wg0.private_key='<ROUTER_PRIVATE_KEY>'
uci add_list network.wg0.addresses='10.66.66.2/24'

uci set network.wg0_home=wireguard_wg0
uci set network.wg0_home.public_key='<SERVER_PUBLIC_KEY>'
uci set network.wg0_home.endpoint_host='your-ddns.example.com'
uci set network.wg0_home.endpoint_port='51820'
uci set network.wg0_home.persistent_keepalive='25'
uci add_list network.wg0_home.allowed_ips='10.66.66.0/24'

uci commit network
ifup wg0
```

Once configured, `wg-ddns-keepalive.sh` dynamically reads `public_key`, `endpoint_host`, and `endpoint_port` from `network.wg0_home`, resolves the host via `resolveip -4` (IPv4-only for 4G), and updates the WireGuard peer endpoint whenever the DDNS IP changes or the handshake is stale (>180s).
