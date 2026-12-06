#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/bin:/Applications/Docker.app/Contents/Resources/bin:$PATH"
export COPYFILE_DISABLE=1

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$SCRIPT_DIR/out"
CACHE_DIR="$SCRIPT_DIR/.cache"
mkdir -p "$OUT_DIR" "$CACHE_DIR/dl"

OPENWRT_VERSION="24.10.1"
IB_FILE="openwrt-imagebuilder-${OPENWRT_VERSION}-ramips-mt7621.Linux-x86_64.tar.zst"
IB_URL="https://mirrors.tuna.tsinghua.edu.cn/openwrt/releases/${OPENWRT_VERSION}/targets/ramips/mt7621/${IB_FILE}"
PROFILE="xiaomi_mi-router-3g"

if [ ! -f "$CACHE_DIR/$IB_FILE" ]; then
  echo ">>> Downloading OpenWrt ${OPENWRT_VERSION} ImageBuilder (TUNA mirror)..."
  curl --http1.1 -C - --retry 10 --retry-delay 2 -fL --progress-bar "$IB_URL" -o "$CACHE_DIR/$IB_FILE.tmp"
  mv "$CACHE_DIR/$IB_FILE.tmp" "$CACHE_DIR/$IB_FILE"
fi

chmod 0644 "$SCRIPT_DIR/files/lib/le270.sh"
chmod +x \
  "$SCRIPT_DIR/files/etc/uci-defaults/99-r3g-le270" \
  "$SCRIPT_DIR/files/etc/init.d/le270-modem" \
  "$SCRIPT_DIR/files/etc/hotplug.d/usb/30-le270-modem" \
  "$SCRIPT_DIR/files/etc/hotplug.d/net/30-le270-net" \
  "$SCRIPT_DIR/files/usr/sbin/le270-dial.sh" \
  "$SCRIPT_DIR/files/usr/sbin/le270-watchdog.sh" \
  "$SCRIPT_DIR/files/usr/sbin/le270-status.sh" \
  "$SCRIPT_DIR/files/usr/sbin/wg-ddns-keepalive.sh"

# Package set for Xiaomi Mi Router 3G v1 (128MB NAND / 256MB RAM) + LE270 + WireGuard.
PACKAGES="\
luci luci-i18n-base-zh-cn \
kmod-usb-core kmod-usb2 kmod-usb3 kmod-usb-ohci kmod-usb-ehci \
kmod-usb-net kmod-usb-net-rndis kmod-usb-net-cdc-ether kmod-usb-net-cdc-ncm \
kmod-usb-acm kmod-usb-serial kmod-usb-serial-option \
kmod-wireguard wireguard-tools luci-proto-wireguard \
usb-modeswitch usbutils chat comgt curl ip-full"

DOCKER_BIN="${DOCKER_BIN:-docker}"

echo ">>> Building OpenWrt ${OPENWRT_VERSION} for ${PROFILE} inside Docker..."
"$DOCKER_BIN" run --rm --platform linux/amd64 \
  -v "$SCRIPT_DIR/files:/work/files:ro" \
  -v "$CACHE_DIR:/work/cache" \
  -v "$OUT_DIR:/work/out" \
  -e "IB_FILE=$IB_FILE" \
  -e "PROFILE=$PROFILE" \
  -e "PACKAGES=$PACKAGES" \
  ubuntu:22.04 bash -euxo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    sed -i "s|http://archive.ubuntu.com/ubuntu|http://mirrors.aliyun.com/ubuntu|g; s|http://security.ubuntu.com/ubuntu|http://mirrors.aliyun.com/ubuntu|g" /etc/apt/sources.list
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
      build-essential gawk unzip bzip2 xz-utils zstd file wget curl git rsync \
      python3 python3-distutils libncurses5-dev zlib1g-dev ca-certificates

    mkdir -p /tmp/ib
    tar --zstd -xf "/work/cache/$IB_FILE" -C /tmp/ib --strip-components=1
    cd /tmp/ib
    rm -rf dl && ln -s /work/cache/dl dl

    # Use Tsinghua TUNA opkg mirror.
    sed -i "s|https://downloads.openwrt.org|https://mirrors.tuna.tsinghua.edu.cn/openwrt|g" repositories.conf

    cp -a /work/files /tmp/files
    find /tmp/files \( -name ".DS_Store" -o -name "._*" \) -delete
    chown -R 0:0 /tmp/files

    make image PROFILE="$PROFILE" PACKAGES="$PACKAGES" FILES="/tmp/files"

    cp -v bin/targets/ramips/mt7621/*mi-router-3g*.bin /work/out/
    cp -v bin/targets/ramips/mt7621/sha256sums /work/out/ 2>/dev/null || true
    cp -v bin/targets/ramips/mt7621/*.manifest /work/out/ 2>/dev/null || true
  '

echo ""
echo ">>> Build complete! Output files:"
ls -lh "$OUT_DIR"/*.bin
