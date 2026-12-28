#!/usr/bin/env bash
# healthcheck.sh — 巡检容器状态、健康检查、就绪探测与运行版本
# 用法：./scripts/healthcheck.sh
# 可用环境变量：HEALTH_URL、READY_URL、METRICS_URL、HEALTH_TIMEOUT 覆盖默认值
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/healthz}"
READY_URL="${READY_URL:-http://127.0.0.1:8080/readyz}"
METRICS_URL="${METRICS_URL:-http://127.0.0.1:8080/metrics}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-10}"

echo "==> 项目目录：$ROOT_DIR"
command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "✗ 未安装 curl" >&2; exit 1; }

FAILED=0

# 1. 容器运行状态
echo "==> 容器状态："
docker compose ps
RUNNING="$(docker inspect -f '{{.State.Running}}' mailcas-go 2>/dev/null || echo false)"
if [ "$RUNNING" != "true" ]; then
  echo "✗ 容器 mailcas-go 未处于 running 状态" >&2
  FAILED=1
fi

# 2. /healthz 探活
echo "==> 健康检查 $HEALTH_URL ..."
BODY=""
i=0
until [ "$(curl -fsS --max-time 2 "$HEALTH_URL" 2>/dev/null | tr -d '\r\n')" = "ok" ]; do
  i=$((i + 1))
  if [ "$i" -ge "$HEALTH_TIMEOUT" ]; then
    echo "✗ /healthz 未返回 ok（超时或未就绪）" >&2
    FAILED=1
    break
  fi
  sleep 1
done
if [ "$FAILED" -eq 0 ]; then
  echo "✓ /healthz -> ok"
fi

# 3. /readyz 深度就绪探测（CAS / 企业微信 / 登录目标）
# 只判断顶层 "ready" 字段，刻意不硬编码 checks[].name——
# 检查项名称由各层实现的 Name() 动态决定（腾讯场景为 tencent），
# 硬编码会在接入新认证协议/新登录目标后静默失效。
# 不用 curl -f：503 时仍需拿到响应体用于定位具体失败依赖。
echo "==> 就绪探测 $READY_URL ..."
READY_BODY="$(curl -sS --max-time 8 "$READY_URL" 2>/dev/null || true)"
if printf '%s' "$READY_BODY" | grep -q '"ready":true'; then
  echo "✓ /readyz -> ready"
else
  echo "✗ /readyz 未就绪（上游依赖异常），响应：${READY_BODY:-<无响应>}" >&2
  FAILED=1
fi

# 4. 运行版本
echo "==> 运行版本（/metrics）："
if ! curl -fsS --max-time 3 "$METRICS_URL" 2>/dev/null | grep mailcas_build_info; then
  echo "✗ 无法读取 /metrics 的 mailcas_build_info" >&2
  FAILED=1
fi

# 5. .env 权限提醒
if [ -f .env ]; then
  PERM="$(stat -c '%a' .env 2>/dev/null || echo unknown)"
  if [ "$PERM" != "600" ]; then
    echo "! 安全提醒：.env 权限为 $PERM，建议 chmod 600 .env"
  fi
fi

if [ "$FAILED" -ne 0 ]; then
  echo "==> 最近日志："
  docker compose logs --tail=30 >&2 || true
  echo "✗ 巡检未通过" >&2
  exit 1
fi
echo "✓ 巡检全部通过"
