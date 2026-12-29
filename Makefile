.PHONY: build dist test vet fmt run check-env docker-build docker-up docker-down ssl-setup ssl-renew clean

APP := mailcas
GO ?= go
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

## 编译二进制（纯标准库，零外部依赖，注入版本信息）
build:
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(APP) .

## 组装离线部署包（当前平台），产物在 dist/ 下，无需编译环境即可部署
## 与 .github/workflows/release.yml 的打包内容保持一致
dist:
	@rm -rf dist
	@mkdir -p dist
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o dist/mailcas .
	@NAME="mailcas-go_$(VERSION)_$$($(GO) env GOOS)_$$($(GO) env GOARCH)"; \
	  mkdir -p "dist/$$NAME/deploy/certs" "dist/$$NAME/deploy/certbot-webroot"; \
	  cp dist/mailcas "dist/$$NAME/" && chmod +x "dist/$$NAME/mailcas"; \
	  cp .env.example README.md CHANGELOG.md LICENSE docker-compose.yml Dockerfile "dist/$$NAME/"; \
	  cp -r scripts docs "dist/$$NAME/"; \
	  cp -r deploy/nginx "dist/$$NAME/deploy/"; \
	  touch "dist/$$NAME/deploy/certs/.gitkeep" "dist/$$NAME/deploy/certbot-webroot/.gitkeep"; \
	  rm -f dist/mailcas; \
	  ( cd dist && tar -czf "$$NAME.tar.gz" "$$NAME" && sha256sum "$$NAME.tar.gz" > "$$NAME.tar.gz.sha256" ); \
	  echo "离线部署包已生成: dist/$$NAME.tar.gz"

## 运行全部单元测试
test:
	$(GO) test -v ./...

## 静态检查
vet:
	$(GO) vet ./...

## 格式化源码
fmt:
	$(GO) fmt ./...

## 本地运行（需先准备 .env）
run:
	@test -f .env || { echo "缺少 .env，请先 cp .env.example .env 并填写真实值"; exit 1; }
	set -a; . ./.env; set +a; $(GO) run .

## 构建 Docker 镜像（注入版本信息）
docker-build:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t $(APP):latest .

## 启动容器（需先准备 .env）
docker-up:
	docker compose up -d

## 停止容器
docker-down:
	docker compose down

## 一键申请 Let's Encrypt 证书并启用 Nginx/Certbot 自动 HTTPS（见 docs/02）
ssl-setup:
	./scripts/ssl-setup.sh

## 手动触发证书续期并 reload nginx（常驻容器已自动续期）
ssl-renew:
	./scripts/ssl-renew.sh

## 检查 .env 必填项是否已填写（按当前 MAIL_TARGET / MAIL_RESOLVER 分支，不含真实密钥校验）
check-env:
	@test -f .env || { echo "缺少 .env，请先 cp .env.example .env"; exit 1; }
	@set -a; . ./.env; set +a; \
	  check_key() { \
	    val=$$(printenv "$$1"); \
	    if [ -z "$$val" ]; then echo "缺少必填项 $$1"; exit 1; fi; \
	    case "$$val" in \
	      请填写*|ww_xxxxxxxxxxxx) echo ".env 中 $$1 仍为占位符，请填写真实值"; exit 1 ;; \
	    esac; \
	  }; \
	  for k in PUBLIC_BASE_URL CAS_BASE_URL FALLBACK_URL; do check_key "$$k"; done; \
	  case "$${MAIL_TARGET:-tencent}" in \
	    tencent) for k in EXMAIL_CORPID EXMAIL_LOGIN_SECRET; do check_key "$$k"; done ;; \
	    netease) for k in NETEASE_APP_ID NETEASE_AUTH_CODE NETEASE_ORG_OPEN_ID; do check_key "$$k"; done ;; \
	    *) echo "不支持的 MAIL_TARGET=$${MAIL_TARGET}（仅支持 tencent / netease）"; exit 1 ;; \
	  esac; \
	  case "$${MAIL_RESOLVER:-wecom}" in \
	    wecom) for k in WXWORK_CORPID WXWORK_CONTACT_SECRET; do check_key "$$k"; done ;; \
	    cas) grep -qE '^CAS_VALIDATE_PATH=.*p3/serviceValidate' .env || \
	      echo "提示：cas 模式建议使用 CAS 3.0 属性端点 CAS_VALIDATE_PATH=.../p3/serviceValidate 以返回 email 属性" ;; \
	    *) echo "不支持的 MAIL_RESOLVER=$${MAIL_RESOLVER}（仅支持 wecom / cas）"; exit 1 ;; \
	  esac; \
	  echo "必填项检查通过"

## 清理编译产物
clean:
	rm -f $(APP)
	rm -rf dist
