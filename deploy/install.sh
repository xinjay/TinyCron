#!/usr/bin/env bash
set -euo pipefail

# TinyCron Linux 一键安装/升级脚本（支持远程下载 Release 二进制，也支持传入本地二进制文件）
# 用法:
#   远程安装: curl -fsSL https://raw.githubusercontent.com/xinjay/TinyCron/main/deploy/install.sh | sudo bash
#   国内镜像: curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/xinjay/TinyCron/main/deploy/install.sh | sudo TINYCRON_MIRROR="https://ghfast.top/" bash
#   本地安装: sudo bash install.sh /path/to/tinycron-linux-amd64

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "错误: 请使用 root 权限或 sudo 运行此安装脚本" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "错误: 当前安装脚本需要 systemd (systemctl)，未检测到 systemctl" >&2
  exit 1
fi

REPO="${TINYCRON_REPO:-xinjay/TinyCron}"
VERSION="${TINYCRON_VERSION:-latest}"
MIRROR="${TINYCRON_MIRROR:-}"
INSTALL_BIN="/usr/local/bin/tinycron"
APP_DIR="/opt/tinycron"
CFG_FILE="${APP_DIR}/config.yaml"
SERVICE_FILE="/etc/systemd/system/tinycron.service"
RUN_USER="tinycron"
RUN_GROUP="tinycron"

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "错误: 不支持的 CPU 架构 $(uname -m)（目前支持 amd64 / arm64）" >&2
      exit 1
      ;;
  esac
}

ARCH="$(detect_arch)"
BIN_SRC="${1:-}"
TMP_DIR=""

cleanup() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

if [[ -n "$BIN_SRC" ]]; then
  if [[ ! -f "$BIN_SRC" ]]; then
    echo "错误: 未找到指定的二进制文件: $BIN_SRC" >&2
    exit 1
  fi
elif [[ -f "./tinycron-linux-${ARCH}" ]]; then
  BIN_SRC="./tinycron-linux-${ARCH}"
else
  if ! command -v curl >/dev/null 2>&1; then
    echo "错误: 未提供本地二进制且系统未安装 curl，无法从 GitHub Releases 下载" >&2
    exit 1
  fi

  TMP_DIR="$(mktemp -d)"
  BIN_NAME="tinycron-linux-${ARCH}"
  if [[ "$VERSION" == "latest" ]]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  if [[ -n "$MIRROR" ]]; then
    MIRROR="${MIRROR%/}/"
    BASE_URL="${MIRROR}${BASE_URL}"
  fi

  echo "==> 从 Release (${VERSION}, ${ARCH}) 下载 ${BIN_NAME}..."
  curl -fL --retry 3 --progress-bar "${BASE_URL}/${BIN_NAME}" -o "${TMP_DIR}/${BIN_NAME}"

  if curl -fsSL --retry 2 "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"; then
    echo "==> 校验 SHA-256..."
    if command -v sha256sum >/dev/null 2>&1; then
      (cd "$TMP_DIR" && grep " ${BIN_NAME}$" checksums.txt | sha256sum -c -)
    fi
  else
    echo "警告: 未能获取 checksums.txt，跳过校验和验证" >&2
  fi
  BIN_SRC="${TMP_DIR}/${BIN_NAME}"
fi

if ! id -u "$RUN_USER" >/dev/null 2>&1; then
  echo "==> 创建低权限运行用户 ${RUN_USER}"
  NOLOGIN_BIN="$(command -v nologin || echo /sbin/nologin)"
  useradd --system --no-create-home --shell "$NOLOGIN_BIN" "$RUN_USER"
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

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ ! -f "$CFG_FILE" ]]; then
  echo "==> 初始化默认配置文件 ${CFG_FILE}"
  if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/config.example.yaml" ]]; then
    install -m 0640 -o root -g "${RUN_GROUP}" "${SCRIPT_DIR}/config.example.yaml" "$CFG_FILE"
  else
    cat > "$CFG_FILE" <<'EOF'
server:
  domain: ""
  listen_addr: "127.0.0.1:8080"
  acme_email: ""
storage:
  data_dir: "/opt/tinycron/data"
  log_retention_days: 14
  max_log_total_mb: 200
  max_run_log_bytes: 1048576
scheduler:
  max_concurrent: 2
  alert_mem_threshold_mb: 64
  grace_kill_sec: 5
security:
  session_ttl_hours: 168
  login_max_failures: 5
  login_lock_minutes: 10
  trust_cf_header: false
registry:
  enabled: true
  index_url: "https://github.com/xinjay/tinycron-plugins/releases/latest/download/index.json"
  public_key: ""
  mirror_prefix: ""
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

echo "==> 安装并启动 systemd 服务"
if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/tinycron.service" ]]; then
  install -m 0644 "${SCRIPT_DIR}/tinycron.service" "$SERVICE_FILE"
else
  cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=TinyCron Lightweight VPS Automation Scheduler
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tinycron
Group=tinycron
WorkingDirectory=/opt/tinycron
ExecStart=/usr/local/bin/tinycron serve -c /opt/tinycron/config.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

Environment=GOMEMLIMIT=40MiB
Environment=GOGC=50

StandardOutput=journal
StandardError=journal
SyslogIdentifier=tinycron

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$SERVICE_FILE"
fi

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
