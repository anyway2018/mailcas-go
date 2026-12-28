#!/usr/bin/env bash
# deploy.sh — 首次部署 / 重新部署 mailcas-go
# 用法：./scripts/deploy.sh
# 前置：服务器已安装 Docker + Docker Compose v2，且已填写 .env
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/healthz}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-60}"

echo "==> 项目目录：$ROOT_DIR"

# 1. 依赖检查
command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "✗ 需要 Docker Compose v2（docker compose）" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "✗ 未安装 curl" >&2; exit 1; }

# 2. 配置检查
if [ ! -f .env ]; then
  echo "✗ 缺少 .env，请先执行：cp .env.example .env 并填写真实值" >&2
  exit 1
fi
chmod 600 .env
if command -v make >/dev/null 2>&1; then
  make check-env
else
  echo "! 未安装 make，跳过必填项自动校验，请确认 .env 已全部填写"
fi

# 3. 构建并后台启动
echo "==> 构建并启动容器..."
docker compose up -d --build

# 若启用了 tls profile 但尚未生成 HTTPS 配置，提示先运行 ssl-setup.sh
if [ -f .env ] && grep -qE '^COMPOSE_PROFILES=.*\btls\b' .env; then
  if [ ! -f deploy/nginx/conf.d/10-https.conf ]; then
    echo "! 已启用 tls profile，但尚未签发证书/生成 HTTPS 配置" >&2
    echo "  请执行 ./scripts/ssl-setup.sh 完成 Let's Encrypt 证书申请与 HTTPS 启用" >&2
  fi
fi

# 4. 等待健康检查
echo "==> 等待服务就绪（最多 ${HEALTH_TIMEOUT} 秒）..."
i=0
until [ "$(curl -fsS --max-time 2 "$HEALTH_URL" 2>/dev/null | tr -d '\r\n')" = "ok" ]; do
  i=$((i + 1))
  if [ "$i" -ge "$HEALTH_TIMEOUT" ]; then
    echo "✗ 健康检查超时，服务未就绪；最近日志：" >&2
    docker compose logs --tail=50 >&2
    exit 1
  fi
  sleep 1
done
echo "✓ 健康检查通过（$HEALTH_URL -> ok）"

# 5. 输出状态与版本
echo "==> 容器状态："
docker compose ps
echo "==> 运行版本（/metrics）："
curl -fsS http://127.0.0.1:8080/metrics 2>/dev/null | grep mailcas_build_info || true
echo "✓ 部署完成"
