#!/usr/bin/env bash
# rollback.sh — 回滚到上一个镜像（mailcas-go:prev）
# 用法：./scripts/rollback.sh [镜像标签]（默认 mailcas-go:prev）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGET_IMAGE="${1:-mailcas-go:prev}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/healthz}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-60}"

echo "==> 项目目录：$ROOT_DIR"
command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }

if ! docker image inspect "$TARGET_IMAGE" >/dev/null 2>&1; then
  echo "✗ 找不到回滚镜像 $TARGET_IMAGE；请先执行过 upgrade.sh 或指定存在的镜像标签" >&2
  exit 1
fi

echo "==> 回滚目标镜像：$TARGET_IMAGE"
docker compose down
docker tag "$TARGET_IMAGE" mailcas-go:latest
docker compose up -d --no-build

echo "==> 等待服务就绪（最多 ${HEALTH_TIMEOUT} 秒）..."
i=0
until [ "$(curl -fsS --max-time 2 "$HEALTH_URL" 2>/dev/null | tr -d '\r\n')" = "ok" ]; do
  i=$((i + 1))
  if [ "$i" -ge "$HEALTH_TIMEOUT" ]; then
    echo "✗ 回滚后健康检查未通过；最近日志：" >&2
    docker compose logs --tail=50 >&2
    exit 1
  fi
  sleep 1
done
echo "✓ 健康检查通过"

echo "==> 运行版本（/metrics）："
curl -fsS http://127.0.0.1:8080/metrics 2>/dev/null | grep mailcas_build_info || true
echo "✓ 已回滚到 $TARGET_IMAGE"
echo "! 提示：rollback.sh 只切换镜像，不还原 .env；如需还原配置，请从 ${HOME}/mailcas-go.env.bak.* 手动拷回"
