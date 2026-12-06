#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/bin:/Applications/Docker.app/Contents/Resources/bin:$PATH"
export COPYFILE_DISABLE=1

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$SCRIPT_DIR/out"
CACHE_DIR="$SCRIPT_DIR/.cache"
mkdir -p "$OUT_DIR" "$CACHE_DIR/dl"

OPENWRT_VERSION="19.07.10"
IB_FILE="openwrt-imagebuilder-${OPENWRT_VERSION}-ath79-generic.Linux-x86_64.tar.xz"
IB_URL="https://downloads.openwrt.org/releases/${OPENWRT_VERSION}/targets/ath79/generic/${IB_FILE}"
PROFILE="tplink_tl-wr710n-v1"

# Cache ImageBuilder tarball locally with resume support.
if [ ! -f "$CACHE_DIR/$IB_FILE" ]; then
  echo ">>> Downloading OpenWrt ${OPENWRT_VERSION} ImageBuilder..."
  curl --http1.1 -C - --retry 10 --retry-delay 2 -fL --progress-bar "$IB_URL" -o "$CACHE_DIR/$IB_FILE.tmp"
  mv "$CACHE_DIR/$IB_FILE.tmp" "$CACHE_DIR/$IB_FILE"
fi

# Set script modes before SquashFS assembly so first-boot avoids OverlayFS copy-up.
chmod 0644 "$SCRIPT_DIR/files/lib/le270.sh"
chmod +x \
  "$SCRIPT_DIR/files/etc/uci-defaults/99-wr710n-le270" \
  "$SCRIPT_DIR/files/etc/init.d/le270-modem" \
  "$SCRIPT_DIR/files/etc/hotplug.d/usb/30-le270-modem" \
  "$SCRIPT_DIR/files/etc/hotplug.d/net/30-le270-net" \
  "$SCRIPT_DIR/files/usr/sbin/le270-dial.sh" \
  "$SCRIPT_DIR/files/usr/sbin/le270-watchdog.sh" \
  "$SCRIPT_DIR/files/usr/sbin/le270-status.sh"

# Package set for WR710N v1.1 (8MB Flash / 32MB RAM) + LE270 USB modem:
# includes USB 1.1/2.0 + RNDIS/ECM/NCM + ACM/Option serial; omits PPPoE and IPv6 to save Flash/RAM.
BASE_PACKAGES="\
kmod-usb-core kmod-usb2 kmod-usb-ohci kmod-usb-chipidea2 \
kmod-usb-net kmod-usb-net-rndis kmod-usb-net-cdc-ether kmod-usb-net-cdc-ncm \
kmod-usb-acm kmod-usb-serial kmod-usb-serial-option \
usb-modeswitch usbutils chat comgt \
-ppp-mod-pppoe -kmod-pppoe -kmod-pppox \
-ip6tables -odhcp6c -kmod-ipv6 -kmod-ip6tables -odhcpd-ipv6only"

DOCKER_BIN="${DOCKER_BIN:-docker}"

echo ">>> Building firmware inside Docker (linux/amd64 ubuntu:22.04)..."
"$DOCKER_BIN" run --rm --platform linux/amd64 \
  -v "$SCRIPT_DIR/files:/work/files:ro" \
  -v "$CACHE_DIR:/work/cache" \
  -v "$OUT_DIR:/work/out" \
  -e "IB_FILE=$IB_FILE" \
  -e "PROFILE=$PROFILE" \
  -e "BASE_PACKAGES=$BASE_PACKAGES" \
  ubuntu:22.04 bash -euxo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    sed -i "s|http://archive.ubuntu.com/ubuntu|http://mirrors.aliyun.com/ubuntu|g; s|http://security.ubuntu.com/ubuntu|http://mirrors.aliyun.com/ubuntu|g" /etc/apt/sources.list
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
      build-essential gawk unzip bzip2 xz-utils file wget curl git rsync \
      python2 python3 libncurses5-dev zlib1g-dev ca-certificates
    ln -sf /usr/bin/python2 /usr/bin/python

    mkdir -p /tmp/ib
    tar -xf "/work/cache/$IB_FILE" -C /tmp/ib --strip-components=1
    cd /tmp/ib
    rm -rf dl && ln -s /work/cache/dl dl

    cp -a /work/files /tmp/files
    find /tmp/files \( -name ".DS_Store" -o -name "._*" \) -delete
    chown -R 0:0 /tmp/files

    build_variant() {
      local variant="$1"
      local extra_pkgs="$2"
      echo "=========================================="
      echo "Building variant: $variant"
      echo "=========================================="
      rm -rf bin/targets/ath79/generic/*
      make image PROFILE="$PROFILE" \
        PACKAGES="$BASE_PACKAGES $extra_pkgs" \
        FILES="/tmp/files"
      mkdir -p "/work/out/$variant"
      cp -v bin/targets/ath79/generic/*wr710n-v1*.bin "/work/out/$variant/"
      cp -v bin/targets/ath79/generic/sha256sums "/work/out/$variant/" 2>/dev/null || true
      cp -v bin/targets/ath79/generic/*.manifest "/work/out/$variant/" 2>/dev/null || true
    }

    # Variant 1: mini-luci (lightweight Web UI).
    build_variant "mini-luci" "uhttpd luci-mod-admin-full luci-theme-bootstrap"

    # Variant 2: no-luci (SSH-only image with maximum free RAM and Flash).
    build_variant "no-luci" ""
  '

echo ""
echo ">>> Build complete! Output files:"
ls -lh "$OUT_DIR"/no-luci/*.bin "$OUT_DIR"/mini-luci/*.bin
