#!/usr/bin/env bash
# ssl-setup.sh — 一键申请 Let's Encrypt 证书并启用 Nginx + Certbot 自动 HTTPS
# 用法：./scripts/ssl-setup.sh [--force]
#   --force  即使证书已存在也重新申请（换域名/测试正式证书时可用）
# 前置：
#   1. 服务器已安装 Docker + Docker Compose v2
#   2. 域名已解析到本机公网 IP，安全组放行 80/443
#   3. .env 已填 PUBLIC_BASE_URL，并设置 TLS_DOMAIN / TLS_EMAIL
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    *) echo "✗ 未知参数：$arg（仅支持 --force）" >&2; exit 1 ;;
  esac
done

echo "==> 项目目录：$ROOT_DIR"

# 1. 依赖检查
command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "✗ 需要 Docker Compose v2（docker compose）" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "✗ 未安装 curl" >&2; exit 1; }
[ -f .env ] || { echo "✗ 缺少 .env，请先 cp .env.example .env 并填写真实值" >&2; exit 1; }

# 2. 读取 .env（含 TLS_DOMAIN / TLS_EMAIL / PUBLIC_BASE_URL / TLS_STAGING）
set -a; . ./.env; set +a
TLS_DOMAIN="${TLS_DOMAIN:-}"
TLS_EMAIL="${TLS_EMAIL:-}"
TLS_STAGING="${TLS_STAGING:-false}"
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"

# 启用 tls profile，保证本脚本内所有 compose 命令都带上 nginx / certbot
export COMPOSE_PROFILES=tls

if [ -z "$TLS_DOMAIN" ] || [ "$TLS_DOMAIN" = "mailcas.example.edu.cn" ]; then
  echo "✗ 请在 .env 设置真实 TLS_DOMAIN（对外域名，须解析到本机公网 IP）" >&2
  exit 1
fi
if [ -z "$TLS_EMAIL" ] || [ "$TLS_EMAIL" = "admin@example.edu.cn" ]; then
  echo "✗ 请在 .env 设置真实 TLS_EMAIL（Let's Encrypt 到期提醒邮箱）" >&2
  exit 1
fi

# 校验 TLS_DOMAIN 与 PUBLIC_BASE_URL 主机一致，避免 CAS 报 INVALID_SERVICE
PB_HOST="$(printf '%s' "$PUBLIC_BASE_URL" | sed -E 's#^https?://([^/:]+).*#\1#')"
if [ -n "$PB_HOST" ] && [ "$PB_HOST" != "$TLS_DOMAIN" ]; then
  echo "✗ TLS_DOMAIN($TLS_DOMAIN) 与 PUBLIC_BASE_URL 主机($PB_HOST) 不一致" >&2
  echo "  请统一为同一域名，并确认 CAS 登记的 service 为 https://$TLS_DOMAIN/login" >&2
  exit 1
fi
case "$PUBLIC_BASE_URL" in
  https://*) ;;
  *) echo "✗ 启用 HTTPS 时 PUBLIC_BASE_URL 须以 https:// 开头，当前为：$PUBLIC_BASE_URL" >&2; exit 1 ;;
esac

STAGING_ARG=""
if [ "$TLS_STAGING" = "true" ]; then
  STAGING_ARG="--staging"
  echo "! 当前为 TLS_STAGING=true（Let's Encrypt 测试证书，不受浏览器信任）"
fi

# 3. 准备运行时目录（证书与验证文件不入库）
mkdir -p deploy/certs deploy/certbot-webroot deploy/nginx/conf.d

# 4. 启动 mailcas 与 nginx（00-http.conf 仅 80 端口，不依赖证书，可先启动完成 ACME 验证）
echo "==> 启动 mailcas 与 nginx（仅 HTTP，用于域名验证）..."
docker compose up -d --build mailcas nginx

# 5. 申请证书（证书已存在则默认跳过，--force 时强制重签）
CERT_FILE="deploy/certs/live/$TLS_DOMAIN/fullchain.pem"
if [ "$FORCE" -eq 0 ] && [ -f "$CERT_FILE" ]; then
  echo "==> 证书已存在：$CERT_FILE（跳过申请，如需重签请加 --force）"
else
  echo "==> 通过 webroot 申请 Let's Encrypt 证书：$TLS_DOMAIN ..."
  # 覆盖 compose 中 certbot 的常驻 entrypoint，改为镜像默认 ["certbot"] 执行一次 certonly
  docker compose run --rm --entrypoint certbot certbot \
    certonly --webroot -w /var/www/certbot \
    -d "$TLS_DOMAIN" --email "$TLS_EMAIL" \
    --agree-tos --non-interactive $STAGING_ARG
  echo "✓ 证书已签发"
fi

# 6. 由模板生成 HTTPS 配置（填入真实域名）并平滑 reload nginx
echo "==> 生成 HTTPS 配置并 reload nginx ..."
sed "s/__TLS_DOMAIN__/$TLS_DOMAIN/g" deploy/nginx/templates/10-https.conf.tmpl \
  > deploy/nginx/conf.d/10-https.conf
docker compose exec -T nginx nginx -t
docker compose exec -T nginx nginx -s reload

# 7. 启动 certbot 常驻自动续期容器，并展示整体状态
echo "==> 启动 certbot 常驻续期容器..."
docker compose up -d certbot
echo "==> 容器状态："
docker compose ps

echo ""
echo "✓ HTTPS 已启用：https://$TLS_DOMAIN"
echo "  请确认："
echo "    1. PUBLIC_BASE_URL=https://$TLS_DOMAIN（与 CAS 登记的 service 一致）"
echo "    2. 为使 deploy.sh / upgrade.sh 一并管理 nginx/certbot，建议把 COMPOSE_PROFILES=tls 固化到 .env"
echo "    3. 自动续期由 certbot 容器每 12h 检查，nginx 每 12h reload，无需手动干预"
echo ""
echo "  验证命令（在服务器执行）："
echo "    curl -fsSI http://$TLS_DOMAIN/          # 期望 301 -> https"
echo "    curl -fsSI https://$TLS_DOMAIN/healthz  # 期望 200 ok"
echo "    docker compose logs -f certbot          # 查看续期日志"
