#!/bin/sh
# 安装 router-billing 到 OpenWrt（在解压目录执行：sh install.sh）。
set -e

PKG_DIR="$(cd "$(dirname "$0")" && pwd)"

log() { echo "==> $*"; }
die() { echo "[ERR] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "需要 root 权限"
[ -f "${PKG_DIR}/router-billing" ] || die "二进制 ${PKG_DIR}/router-billing 不存在"

# 依赖检查
for c in nft uci ip; do
    command -v "$c" >/dev/null 2>&1 || die "缺少 $c（请 opkg install nftables uci iproute2）"
done

log "创建目录"
mkdir -p /usr/bin /etc/router-billing /var/lib/router-billing \
         /usr/share/router-billing/web/templates \
         /usr/share/router-billing/web/static \
         /etc/init.d /etc/uci-defaults

log "复制二进制 -> /usr/bin/router-billing"
cp "${PKG_DIR}/router-billing" /usr/bin/router-billing.tmp
chmod 0755 /usr/bin/router-billing.tmp
mv -f /usr/bin/router-billing.tmp /usr/bin/router-billing

log "复制 web 资源 -> /usr/share/router-billing/web/"
cp -r "${PKG_DIR}/web/templates/." /usr/share/router-billing/web/templates/
cp -r "${PKG_DIR}/web/static/."    /usr/share/router-billing/web/static/

if [ -f /etc/router-billing/config.yaml ]; then
    log "已存在 /etc/router-billing/config.yaml，跳过覆盖"
else
    log "首装：写入默认 config.yaml（请立即修改 admin.password）"
    cp "${PKG_DIR}/config.example.yaml" /etc/router-billing/config.yaml
    chmod 0644 /etc/router-billing/config.yaml
fi

log "安装 init 脚本与辅助工具"
cp "${PKG_DIR}/openwrt/etc/init.d/router-billing" /etc/init.d/router-billing
cp "${PKG_DIR}/openwrt/usr/share/router-billing/firewall-billing.sh" \
   "${PKG_DIR}/openwrt/usr/share/router-billing/setup-secure-ssid.sh" \
   /usr/share/router-billing/
chmod 0755 /etc/init.d/router-billing \
           /usr/share/router-billing/firewall-billing.sh \
           /usr/share/router-billing/setup-secure-ssid.sh

UCI_DEFAULT=/etc/uci-defaults/99-router-billing-ssid
WIFI_KEYS=/etc/router-billing/wifi-keys.txt
if [ -f /etc/router-billing/.ssid_applied ]; then
    log "SSID 已配置过，跳过 uci-defaults"
else
    # 未提供 FREE_KEY 时自动生成 12 位字母数字密码
    if [ -z "${FREE_KEY}" ]; then
        FREE_KEY=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 12)
        log "auto-generated Free_WiFi key: ${FREE_KEY}"
    fi
    GEN_FREE_KEY="${FREE_KEY}"
    export FREE_KEY

    # 以 0600 权限保存 WiFi 密码供管理员查阅
    (
        umask 077
        {
            echo "# router-billing wifi keys (mode 0600)"
            echo "# View with: cat ${WIFI_KEYS}"
            echo "free_key=${FREE_KEY}"
            if [ -n "${PAID_SECURE_KEY}" ]; then
                echo "paid_secure_key=${PAID_SECURE_KEY}"
            fi
        } > "${WIFI_KEYS}"
    )
    chmod 0600 "${WIFI_KEYS}"

    log "初始化计费网络与无线 SSID"
    cp "${PKG_DIR}/openwrt/etc/uci-defaults/99-router-billing-ssid" "$UCI_DEFAULT"
    chmod 0755 "$UCI_DEFAULT"
    "$UCI_DEFAULT" && rm -f "$UCI_DEFAULT" && touch /etc/router-billing/.ssid_applied || \
        log "warn: uci-defaults 失败，下次开机会重试"
fi

log "应用 nftables 规则"
/usr/share/router-billing/firewall-billing.sh apply

log "enable + 启动服务"
/etc/init.d/router-billing enable
/etc/init.d/router-billing restart

cat <<EOF

==================================================================
  router-billing 已安装。

  下一步：
    1. 修改管理员密码：vi /etc/router-billing/config.yaml
    2. 重启服务：     /etc/init.d/router-billing restart
    3. 后台地址：     http://<router-lan-ip>:8080/admin/login
    4. 用户中心：     http://<router-lan-ip>:8080/user/login

  SSID 结构：
    Free_WiFi         (WPA2 加密 · 熟人 + 管理用 · 跟 lan 同网段 · 不计费)
                      密码：${GEN_FREE_KEY:-（已存在，见 ${WIFI_KEYS}）}
    Paid_WiFi         (开放 · 受 MAC 白名单 · 用于扫码付费)
    Paid_Secure_WiFi  (WPA2 加密 · 受相同 MAC 白名单 · VIP 通道)
                      启用：PAID_SECURE_KEY=超过8位 sh /usr/share/router-billing/setup-secure-ssid.sh

  WiFi 密码（root only）： cat ${WIFI_KEYS}
  日志：                  logread -e router-billing -f
  防火墙集合：            nft list set inet billing mac_paid
  卸载：                  sh ${PKG_DIR}/openwrt/uninstall.sh
==================================================================
EOF
