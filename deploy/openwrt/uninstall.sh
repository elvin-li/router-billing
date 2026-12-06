#!/bin/sh
# 卸载 router-billing（保留 UCI 网络与无线配置；清理命令见脚本末尾提示）。
set -e

log() { echo "==> $*"; }

[ "$(id -u)" -eq 0 ] || { echo "需要 root" >&2; exit 1; }

log "停止服务"
/etc/init.d/router-billing stop 2>/dev/null || true
/etc/init.d/router-billing disable 2>/dev/null || true

log "撤销 nftables 表"
/usr/share/router-billing/firewall-billing.sh purge 2>/dev/null || true

log "删除文件"
rm -f /usr/bin/router-billing /etc/init.d/router-billing /etc/uci-defaults/99-router-billing-ssid
rm -rf /usr/share/router-billing

if [ "${KEEP_DATA:-0}" = "1" ]; then
    log "保留 /etc/router-billing 和 /var/lib/router-billing（KEEP_DATA=1）"
else
    rm -rf /etc/router-billing /var/lib/router-billing
fi

cat <<'EOF'
卸载完成。

如需移除 Paid_WiFi 的 SSID/网络/防火墙区域，手动执行：
  uci delete network.paid
  uci delete dhcp.paid
  # 删除 ssid 为 Paid_WiFi 的 wifi-iface：
  while s=$(uci -q show wireless | sed -n "s/^wireless\.\([^.]*\)\.ssid='Paid_WiFi'$/\1/p" | head -n1); [ -n "$s" ]; do
      uci delete "wireless.$s"
  done
  uci commit && /etc/init.d/network reload && /etc/init.d/firewall reload && wifi reload
EOF
