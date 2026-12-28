#!/usr/bin/env bash
# upgrade.sh — 升级 mailcas-go，失败自动回滚
# 用法：./scripts/upgrade.sh
# 说明：升级前自动备份 .env、保存旧镜像为 mailcas-go:prev；健康检查失败则回滚
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/healthz}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-60}"
STAMP="$(date +%Y%m%d%H%M%S)"
ENV_BACKUP="${HOME}/mailcas-go.env.bak.${STAMP}"

echo "==> 项目目录：$ROOT_DIR"
command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }
[ -f .env ] || { echo "✗ 缺少 .env" >&2; exit 1; }

# 1. 备份 .env（含密钥，放到项目目录外，避免被 compose 重建覆盖）
cp -p .env "$ENV_BACKUP"
chmod 600 "$ENV_BACKUP"
echo "✓ 已备份 .env -> $ENV_BACKUP"

# 2. 保存当前镜像为 prev，供回滚使用
if docker image inspect mailcas-go:latest >/dev/null 2>&1; then
  docker tag mailcas-go:latest mailcas-go:prev
  echo "✓ 已保存旧镜像 mailcas-go:prev"
else
  echo "! 未找到 mailcas-go:latest，本次为首次构建，无法回滚到旧镜像"
fi

# 3. 拉取最新代码（若部署目录是 git 仓库）
OLD_COMMIT=""
if [ -d .git ] && command -v git >/dev/null 2>&1; then
  OLD_COMMIT="$(git rev-parse HEAD)"
  echo "==> 拉取最新代码（当前提交 ${OLD_COMMIT:0:8}）..."
  git pull --ff-only
fi

rollback() {
  echo "✗ 升级后健康检查未通过，执行自动回滚..." >&2
  docker compose down >/dev/null 2>&1 || true
  if docker image inspect mailcas-go:prev >/dev/null 2>&1; then
    docker tag mailcas-go:prev mailcas-go:latest
    docker compose up -d --no-build
    echo "✓ 已回滚到旧镜像 mailcas-go:prev"
  else
    echo "✗ 无旧镜像可回滚，请人工介入" >&2
  fi
  if [ -n "$OLD_COMMIT" ]; then
    git reset --hard "$OLD_COMMIT" >/dev/null 2>&1 || true
    echo "✓ 代码已回退到 ${OLD_COMMIT:0:8}"
  fi
  cp -p "$ENV_BACKUP" .env
  chmod 600 .env
  echo "✓ 已还原 .env 备份"
  exit 1
}

# 4. 重建并启动
echo "==> 构建并启动新版本..."
docker compose up -d --build || rollback

# 5. 等待健康检查，失败即回滚
echo "==> 等待服务就绪（最多 ${HEALTH_TIMEOUT} 秒）..."
i=0
until [ "$(curl -fsS --max-time 2 "$HEALTH_URL" 2>/dev/null | tr -d '\r\n')" = "ok" ]; do
  i=$((i + 1))
  if [ "$i" -ge "$HEALTH_TIMEOUT" ]; then
    docker compose logs --tail=50 >&2
    rollback
  fi
  sleep 1
done

echo "==> 容器状态："
docker compose ps
echo "==> 运行版本（/metrics）："
curl -fsS http://127.0.0.1:8080/metrics 2>/dev/null | grep mailcas_build_info || true
echo "✓ 升级完成（如需回退：./scripts/rollback.sh）"
