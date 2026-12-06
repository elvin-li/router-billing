#!/bin/sh
# 管理 router-billing 的 nftables 表 (inet billing)：
#   apply - 幂等创建表/集合/链，清空链并重装规则（保留 @mac_paid 与 @wg_paid 集合内容）
#   purge - 删除整张表
# 服务启动前调用 apply；卸载脚本调用 purge。

set -e

TABLE_FAMILY="inet"
TABLE_NAME="billing"
SET_NAME="mac_paid"
PAID_IFACE="${PAID_IFACE:-br-paid}"
PORTAL_PORT="${PORTAL_PORT:-8080}"

cmd_apply() {
    # 1. 幂等声明表、集合与空链（保留已有集合元素）
    nft -f - <<NFT
table ${TABLE_FAMILY} ${TABLE_NAME} {
    set ${SET_NAME} {
        type ether_addr
        counter
    }
    set wg_paid {
        type ipv4_addr
        flags timeout
    }
    chain pre {
        type nat hook prerouting priority -1; policy accept;
    }
    chain billing_fwd {
        type filter hook forward priority -1; policy accept;
    }
}
NFT

    # 2. 单独提交 flush 与规则重装（nftables 首次建表同一事务中不支持 flush 新链）
    nft -f - <<NFT
flush chain ${TABLE_FAMILY} ${TABLE_NAME} pre
flush chain ${TABLE_FAMILY} ${TABLE_NAME} billing_fwd

table ${TABLE_FAMILY} ${TABLE_NAME} {
    chain pre {
        # 已付费 MAC：放行（不重定向）
        iifname "${PAID_IFACE}" ether saddr @${SET_NAME} return
        # 未付费但目标在 walled garden：放行（让支付/captive-portal 探测包通过）
        iifname "${PAID_IFACE}" ip daddr @wg_paid return
        # 未付费：HTTP → 门户；HTTPS → reject 触发 CP 探测
        iifname "${PAID_IFACE}" tcp dport 80  redirect to :${PORTAL_PORT}
        iifname "${PAID_IFACE}" tcp dport 443 reject
    }

    chain billing_fwd {
        iifname "${PAID_IFACE}" ether saddr @${SET_NAME} return
        iifname "${PAID_IFACE}" ip daddr @wg_paid return
        iifname "${PAID_IFACE}" drop
    }
}
NFT
}

cmd_purge() {
    nft delete table ${TABLE_FAMILY} ${TABLE_NAME} 2>/dev/null || true
}

case "${1:-apply}" in
    apply) cmd_apply ;;
    purge) cmd_purge ;;
    *) echo "usage: $0 {apply|purge}" >&2; exit 2 ;;
esac
