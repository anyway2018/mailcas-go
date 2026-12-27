#!/usr/bin/env bash
# uninstall.sh — 干净停止并卸载 mailcas-go，删除容器、镜像与项目文件
# 用法：./scripts/uninstall.sh
# 说明：不可逆操作；执行前会二次确认，并可选备份 .env（含密钥）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT:-8080}"

echo "======================================================================"
echo "  mailcas-go 卸载脚本（ irreversible / 不可逆 ）"
echo "======================================================================"
echo "将执行："
echo "  1. 停止并删除容器 mailcas-go 及 compose 网络"
echo "  2. 删除镜像 mailcas-go:latest / mailcas-go:prev"
echo "  3. 可选：删除 Nginx 反代配置（mailcas*.conf）"
echo "  4. 删除整个项目目录：$ROOT_DIR（含 .env 密钥、源码、日志）"
echo "======================================================================"

# 1. 二次确认
read -r -p "确认要卸载吗？输入大写 YES 继续：" ANSWER
if [ "$ANSWER" != "YES" ]; then
  echo "已取消，未做任何改动"
  exit 0
fi

command -v docker >/dev/null 2>&1 || { echo "✗ 未安装 docker" >&2; exit 1; }

# 2. 备份 .env（含真实密钥，默认备份到项目目录外）
if [ -f "$ROOT_DIR/.env" ]; then
  read -r -p "是否先备份 .env 到 ${HOME}/（含密钥，推荐 y）？[y/N] " BK
  if [ "${BK:-N}" = "y" ] || [ "${BK:-N}" = "Y" ]; then
    ENV_BACKUP="${HOME}/mailcas-go.env.bak.$(date +%Y%m%d%H%M%S)"
    cp -p "$ROOT_DIR/.env" "$ENV_BACKUP"
    chmod 600 "$ENV_BACKUP"
    echo "✓ 已备份 .env -> $ENV_BACKUP"
  fi
fi

# 3. 删除前先读出需手工清理的外部配置值（目录删除后无法再查）
SERVICE_INFO=""
if [ -f "$ROOT_DIR/.env" ]; then
  PUBLIC_BASE_URL="$(sed -n 's/^PUBLIC_BASE_URL=//p' "$ROOT_DIR/.env" | head -1 || true)"
  LOGIN_PATH="$(sed -n 's/^LOGIN_PATH=//p' "$ROOT_DIR/.env" | head -1 || true)"
  if [ -n "${PUBLIC_BASE_URL:-}" ]; then
    SERVICE_INFO="${PUBLIC_BASE_URL}${LOGIN_PATH:-/login}"
  fi
fi

# 4. 停止并移除容器 / 网络
cd "$ROOT_DIR"
echo "==> 停止并移除容器..."
docker compose down 2>/dev/null || true

# 5. 删除镜像
echo "==> 删除 mailcas-go 镜像..."
for img in mailcas-go:latest mailcas-go:prev; do
  if docker image inspect "$img" >/dev/null 2>&1; then
    docker rmi "$img" || echo "! 删除 $img 失败（可能被其他容器引用），可稍后手动处理"
  fi
done
echo "✓ 镜像处理完成"

# 5. 可选清理 Nginx 反代配置
if command -v nginx >/dev/null 2>&1; then
  NGINX_CONFS=()
  for pat in /etc/nginx/conf.d/mailcas*.conf /etc/nginx/sites-enabled/mailcas*; do
    if [ -f "$pat" ]; then
      NGINX_CONFS+=("$pat")
    fi
  done
  if [ "${#NGINX_CONFS[@]}" -gt 0 ]; then
    echo "==> 发现 Nginx 配置："
    printf '  %s\n' "${NGINX_CONFS[@]}"
    read -r -p "是否删除这些 Nginx 配置并 reload？[y/N] " DEL_NGINX
    if [ "${DEL_NGINX:-N}" = "y" ] || [ "${DEL_NGINX:-N}" = "Y" ]; then
      rm -f "${NGINX_CONFS[@]}"
      nginx -t && systemctl reload nginx
      echo "✓ Nginx 配置已清理"
    fi
  fi
fi

# 6. 删除项目目录（先切出目录，避免删除当前工作目录）
cd /
echo "==> 删除项目目录 $ROOT_DIR ..."
rm -rf "$ROOT_DIR"
echo "✓ 项目目录已删除"

# 7. 最终核验与后续提醒
echo "======================================================================"
echo "卸载完成。请核验："
echo "  docker ps -a | grep mailcas        # 应无输出"
echo "  docker images | grep mailcas      # 应无输出"
echo "  ss -lntp | grep $PORT             # 端口 $PORT 应未监听"
echo "  ls $ROOT_DIR                      # 应提示不存在"
echo ""
echo "别忘了清理外部白名单（删除服务不会自动移除）："
echo "  - CAS / Casdoor 登记的 service：${SERVICE_INFO:-（见 .env 的 PUBLIC_BASE_URL + LOGIN_PATH）}"
echo "  - 企业微信自建应用「企业可信 IP」：移除本机出口公网 IP"
echo "  - 若 secret 专为测试生成，可在企业微信 / 企业邮后台作废"
echo "======================================================================"
