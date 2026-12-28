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

## 检查 .env 必填项是否已填写（不含真实密钥校验）
check-env:
	@test -f .env || { echo "缺少 .env，请先 cp .env.example .env"; exit 1; }
	@for k in PUBLIC_BASE_URL CAS_BASE_URL FALLBACK_URL EXMAIL_CORPID EXMAIL_LOGIN_SECRET; do \
	  grep -qE "^$$k=.+" .env || { echo "缺少必填项 $$k"; exit 1; }; \
	done
	@resolver=$$(grep -E '^MAIL_RESOLVER=' .env | cut -d= -f2 | tr '[:upper:]' '[:lower:]'); \
	  resolver=$${resolver:-wecom}; \
	  if [ "$$resolver" = "wecom" ]; then \
	    for k in WXWORK_CORPID WXWORK_CONTACT_SECRET; do \
	      grep -qE "^$$k=.+" .env || { echo "wecom 模式缺少必填项 $$k"; exit 1; }; \
	    done; \
	  elif [ "$$resolver" = "cas" ]; then \
	    grep -qE '^CAS_VALIDATE_PATH=.*p3/serviceValidate' .env || \
	      echo "提示：cas 模式建议使用 CAS 3.0 属性端点 CAS_VALIDATE_PATH=.../p3/serviceValidate 以返回 email 属性"; \
	  else \
	    echo "不支持的 MAIL_RESOLVER=$$resolver（仅支持 wecom / cas）"; exit 1; \
	  fi
	@if grep -qE '^([A-Z_]+)=请填写' .env; then echo ".env 中仍有「请填写」占位符，请先填真实值"; exit 1; fi
	@if grep -qE '^EXMAIL_CORPID=ww_xxxx' .env; then echo ".env 中 EXMAIL_CORPID 仍为占位符 ww_xxxxxxxxxxxx，请填写真实 corpid"; exit 1; fi
	@resolver=$$(grep -E '^MAIL_RESOLVER=' .env | cut -d= -f2 | tr '[:upper:]' '[:lower:]'); \
	  if [ "$${resolver:-wecom}" = "wecom" ] && grep -qE '^WXWORK_CORPID=ww_xxxx' .env; then \
	    echo ".env 中 WXWORK_CORPID 仍为占位符 ww_xxxxxxxxxxxx，请填写真实 corpid（或改用 MAIL_RESOLVER=cas 免企业微信）"; exit 1; \
	  fi
	@echo "必填项检查通过"

## 清理编译产物
clean:
	rm -f $(APP)
	rm -rf dist
