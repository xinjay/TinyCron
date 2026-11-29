#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./tinycron-linux-amd64}"
INSTALL_BIN="/usr/local/bin/tinycron"
APP_DIR="/opt/tinycron"
CFG_FILE="${APP_DIR}/config.yaml"
SERVICE_FILE="/etc/systemd/system/tinycron.service"

if [[ ! -f "$BIN_SRC" ]]; then
  echo "错误: 未找到服务端二进制文件 $BIN_SRC"
  echo "用法: sudo bash install.sh /path/to/tinycron-linux-amd64"
  exit 1
fi

RUN_USER="tinycron"
RUN_GROUP="tinycron"

if ! id -u "$RUN_USER" >/dev/null 2>&1; then
  echo "==> 创建低权限运行用户 ${RUN_USER}"
  useradd --system --no-create-home --shell /sbin/nologin "$RUN_USER"
fi

echo "==> 创建并加固工作目录 ${APP_DIR}（低权限隔离）"
mkdir -p "${APP_DIR}/data"
chown root:"${RUN_GROUP}" "${APP_DIR}"
chmod 750 "${APP_DIR}"
chown -R "${RUN_USER}:${RUN_GROUP}" "${APP_DIR}/data"
chmod 750 "${APP_DIR}/data"

echo "==> 原子安装二进制到 ${INSTALL_BIN}"
TMP_BIN="${INSTALL_BIN}.new.$$"
install -m 0755 "$BIN_SRC" "$TMP_BIN"

# 授予绑定 80/443 低端口能力（低权限用户 tinycron 运行必需，子进程不继承此能力）
if command -v setcap >/dev/null 2>&1; then
  setcap 'cap_net_bind_service=+ep' "$TMP_BIN" || true
fi
mv -f "$TMP_BIN" "$INSTALL_BIN"

if [[ ! -f "$CFG_FILE" ]]; then
  echo "==> 初始化默认配置文件 ${CFG_FILE}"
  if [[ -f "./config.example.yaml" ]]; then
    install -m 0640 -o root -g "${RUN_GROUP}" ./config.example.yaml "$CFG_FILE"
  else
    cat > "$CFG_FILE" <<'EOF'
server:
  domain: ""
  listen_addr: "127.0.0.1:8080"
storage:
  data_dir: "/opt/tinycron/data"
scheduler:
  max_concurrent: 2
  alert_mem_threshold_mb: 64
EOF
  fi
fi
chown root:"${RUN_GROUP}" "$CFG_FILE"
chmod 0640 "$CFG_FILE"

# 若使用自定义 HTTPS 证书（如 Cloudflare Origin CA），确保 tinycron 组只读权限
for f in "${APP_DIR}"/*.pem "${APP_DIR}"/*.key "${APP_DIR}"/*.crt; do
  if [[ -f "$f" ]]; then
    chown root:"${RUN_GROUP}" "$f"
    chmod 0640 "$f"
  fi
done

echo "==> 安装 systemd 服务 (CentOS 7 兼容)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -m 0644 "${SCRIPT_DIR}/tinycron.service" "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable tinycron
systemctl restart tinycron

echo ""
echo "TinyCron 服务已启动（运行用户: ${RUN_USER}）！请按需完成初始化："
echo "1. 编辑配置（如需公网自动 HTTPS，请填写 server.domain）："
echo "   vi ${CFG_FILE} && systemctl restart tinycron"
echo "2. 首次运行请使用 ${RUN_USER} 身份创建管理员账号（避免 root 写入数据目录权限冲突）："
echo "   su -s /bin/sh ${RUN_USER} -c \"tinycron init-admin -c ${CFG_FILE} --username admin --password '<强密码>'\""
echo "3. 如需本地 tc CLI 远程接入，签发管理员或运维 Token："
echo "   su -s /bin/sh ${RUN_USER} -c \"tinycron token create -c ${CFG_FILE} --name local-cli --scope admin\""
echo "4. 查看运行日志："
echo "   journalctl -u tinycron -f"
