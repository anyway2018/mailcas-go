#!/usr/bin/env bash
# ssl-renew.sh — 手动触发证书续期并 reload nginx（常驻容器已每 12h 自动续期，
#              本脚本用于主动验证续期流程或在异常后手动恢复）
# 用法：./scripts/ssl-renew.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "✗ 需要 Docker Compose v2" >&2; exit 1; }
[ -f .env ] || { echo "✗ 缺少 .env" >&2; exit 1; }

set -a; . ./.env; set +a
export COMPOSE_PROFILES=tls

echo "==> 执行 certbot renew（webroot）..."
docker compose run --rm --entrypoint certbot certbot \
  renew --webroot -w /var/www/certbot --quiet

echo "==> 平滑 reload nginx 使新证书生效..."
docker compose exec -T nginx nginx -s reload

echo "==> 当前证书有效期："
docker compose run --rm --entrypoint certbot certbot certificates || true
echo "✓ 续期流程完成"
