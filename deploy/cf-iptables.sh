#!/usr/bin/env bash
set -euo pipefail

# 仅针对 TCP 443 端口启用 Cloudflare 回源 IP 白名单，保持 INPUT 默认 ACCEPT，
# 绝对不影响 SSH (29896) 等其他端口。
# 用法:
#   sudo bash cf-iptables.sh            # 拉取最新 Cloudflare IP 并开启/刷新白名单
#   sudo bash cf-iptables.sh --disable  # 一键移除 443 白名单限制

CHAIN="CF_ONLY"
V4_URL="https://www.cloudflare.com/ips-v4"
V6_URL="https://www.cloudflare.com/ips-v6"

disable_rules() {
  echo "==> 正在移除 443 端口 Cloudflare 白名单..."
  while iptables -D INPUT -p tcp --dport 443 -j "$CHAIN" 2>/dev/null; do :; done
  iptables -F "$CHAIN" 2>/dev/null || true
  iptables -X "$CHAIN" 2>/dev/null || true

  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -D INPUT -p tcp --dport 443 -j "$CHAIN" 2>/dev/null; do :; done
    ip6tables -F "$CHAIN" 2>/dev/null || true
    ip6tables -X "$CHAIN" 2>/dev/null || true
  fi
  save_rules
  echo "已关闭 443 Cloudflare 白名单。"
}

save_rules() {
  if [[ -d /etc/sysconfig ]]; then
    iptables-save > /etc/sysconfig/iptables
    if command -v ip6tables-save >/dev/null 2>&1; then
      ip6tables-save > /etc/sysconfig/ip6tables
    fi
  fi
  if systemctl list-unit-files | grep -q '^iptables\.service'; then
    systemctl enable iptables >/dev/null 2>&1 || true
  fi
  if systemctl list-unit-files | grep -q '^ip6tables\.service'; then
    systemctl enable ip6tables >/dev/null 2>&1 || true
  fi
}

if [[ "${1:-}" == "--disable" ]]; then
  disable_rules
  exit 0
fi

echo "==> 正在从 Cloudflare 官方拉取最新 IP 段..."
V4_LIST=$(curl -fsSL --max-time 15 "$V4_URL" | tr -d '\r' | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' || true)
V4_COUNT=$(echo "$V4_LIST" | grep -c '/' || true)
if [[ "$V4_COUNT" -lt 10 ]]; then
  echo "错误: 获取到的 Cloudflare IPv4 CIDR 数量异常 ($V4_COUNT)，已中止以防误封！"
  exit 1
fi

V6_LIST=$(curl -fsSL --max-time 15 "$V6_URL" | tr -d '\r' | grep -E '^[0-9a-fA-F:]+/[0-9]{1,3}$' || true)
V6_COUNT=$(echo "$V6_LIST" | grep -c '/' || true)
if [[ "$V6_COUNT" -lt 5 ]]; then
  echo "错误: 获取到的 Cloudflare IPv6 CIDR 数量异常 ($V6_COUNT)，已中止以防误封！"
  exit 1
fi

echo "==> 校验通过 (IPv4: ${V4_COUNT} 条, IPv6: ${V6_COUNT} 条)，正在原子刷新 ${CHAIN} 链..."

# IPv4
iptables -N "$CHAIN" 2>/dev/null || true
iptables -F "$CHAIN"
iptables -A "$CHAIN" -i lo -j RETURN
while IFS= read -r cidr; do
  [[ -z "$cidr" ]] && continue
  iptables -A "$CHAIN" -s "$cidr" -j RETURN
done <<< "$V4_LIST"
iptables -A "$CHAIN" -j DROP

if ! iptables -C INPUT -p tcp --dport 443 -j "$CHAIN" 2>/dev/null; then
  iptables -I INPUT 1 -p tcp --dport 443 -j "$CHAIN"
fi

# IPv6
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -N "$CHAIN" 2>/dev/null || true
  ip6tables -F "$CHAIN"
  ip6tables -A "$CHAIN" -i lo -j RETURN
  while IFS= read -r cidr; do
    [[ -z "$cidr" ]] && continue
    ip6tables -A "$CHAIN" -s "$cidr" -j RETURN
  done <<< "$V6_LIST"
  ip6tables -A "$CHAIN" -j DROP

  if ! ip6tables -C INPUT -p tcp --dport 443 -j "$CHAIN" 2>/dev/null; then
    ip6tables -I INPUT 1 -p tcp --dport 443 -j "$CHAIN"
  fi
fi

save_rules

echo "==> 当前 INPUT 与 ${CHAIN} 规则状态:"
iptables -L INPUT -n --line-numbers
echo "--- ${CHAIN} 规则条数: $(iptables -L "$CHAIN" -n | wc -l) ---"
echo "完成！443 端口现在仅接受 Cloudflare 回源 IP 与本机回环访问。"
