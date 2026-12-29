# mailcas-go

[![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

配置驱动的 **CAS → 企业邮（腾讯企业邮 / 网易企业邮箱）** 单点登录网关（Go 标准库实现）。

> 用户点击单点链接 → 校验学校 CAS 票据拿到身份 → 按配置解析邮箱账号（查企业微信通讯录 `biz_mail`，或直接从 CAS 3.0 属性取「电子邮箱」）→ 按 `MAIL_TARGET` 换取腾讯企业邮或网易企业邮箱的一次性免密链接 → 302 跳转进邮箱。

**适用场景**：任何使用 CAS 统一身份认证、并使用腾讯企业邮或网易企业邮箱的学校。无论是否部署了企业微信，均可通过 `MAIL_RESOLVER` 切换映射来源；目标邮箱平台通过 `MAIL_TARGET` 切换。每所学校下载本项目后，在**自己的一台服务器**上用 `docker compose` 独立部署一个实例，只需改 `.env`、不需要改代码。

## 核心特性

- **零代码接入**：全部学校差异（CAS 地址与路径、回调路由、身份→邮箱映射、兜底地址、超时）都通过环境变量配置，代码不含任何学校专属默认值。
- **三层可插拔架构**：认证层 `Authenticator` / 来源层 `MailResolver` / 目标层 `LoginTarget` 各有接口与工厂，接入新认证协议、新邮箱来源、新登录目标均无需改动主流程；配套契约测试让第三方实现可自证合规。
- **两种邮箱映射来源**：`MAIL_RESOLVER=cas`（**推荐**）直接从 CAS 3.0 属性端点取「电子邮箱」，无需任何 `WXWORK_*` 密钥，适配新建企业微信应用及无企业微信场景；`MAIL_RESOLVER=wecom` 按工号查企业微信通讯录 `biz_mail`，**仅适用于 2022-06-20 前创建的存量自建应用**（新建应用 `user/get` 已不再返回 `biz_mail` 等敏感字段，无法服务端静默读取）。
- **两种登录目标**：`MAIL_TARGET=tencent`（腾讯企业邮 `get_login_url`）/ `MAIL_TARGET=netease`（网易企业邮箱三步换签名 `ssoAuthToken` + `ssoSign` + 拼一次性 URL，邮箱拆分与动态 `endpoint` 自动处理）。无论目标是谁，企业邮箱账号统一取 `biz_mail`。
- **纯标准库**：`go.mod` 无任何第三方依赖，单二进制 + 单容器，适合学校内网离线编译与部署。
- **无状态、不落库**：token 仅缓存在进程内存，无 MySQL / Redis 依赖；重启即重新取 token（启动时主动预热一次，避免首个请求冷启动）。
- **离线部署**：打 tag 自动发布多平台预编译二进制与离线部署包（含 arm64，适配国产化服务器），内网无需编译环境即可运行。
- **安全基线**：只读根文件系统、非 root 运行、丢弃全部 capabilities、TLS 证书校验、结构化脱敏日志（日志中的客户端 IP 亦脱敏）、`Cache-Control: no-store` 防重放、`/login` 按 IP 令牌桶限流防刷票（默认不信任可伪造的 `X-Forwarded-For`，桶表满时 LRU 淘汰而非拒绝新 IP）、登录链接域名白名单防开放重定向、CAS XML 解析 fuzz 测试、GitHub Action 固定 SHA、容器镜像固定版本。
- **可观测性**：`/healthz` 存活探活、`/readyz` 深度就绪探测（CAS / 企业微信 / 企业邮，带结果缓存与并发合并）、`/metrics` Prometheus 指标（整链路与**分环节**耗时 histogram、限流器淘汰计数）、构建版本注入。
- **一键 HTTPS**：可选 `tls` profile 内置 Nginx + Certbot 容器，自动申请与续期 Let's Encrypt 证书、80 跳 443、`/metrics` 与 `/readyz` 不对外暴露，无需宿主机 cron 或挂载 `docker.sock`。
- **工程规范**：单元测试（含接口契约测试与 fuzz 测试）、`go vet`、`make check-env`、GitHub Actions CI + Release、Gitee Go CI。

## 快速开始（一校一份，三步上线）

> **有对外公网域名时，建议首次部署即一步到位 HTTPS**（`.env` 直接填 `PUBLIC_BASE_URL=https://<域名>`，先 `TLS_STAGING=true` 验证、再切正式证书），不要先用裸 IP / HTTP 上线再迁移，避免 `.env`、`CAS service`、门户入口三处地址二次改动引发 `INVALID_SERVICE`。直接走 [docs/02-部署指南.md](docs/02-部署指南.md) 第 3.1 节；无公网域名 / 内网测试才用下面的纯 8080 方式。

```bash
# 1. 复制并填写配置（把本校必填项填真实值，见 docs/00-配置参考.md）
cp .env.example .env
vim .env && chmod 600 .env
make check-env            # 校验必填项已填、无「请填写」占位符

# 2. 一键构建并启动
docker compose up -d --build

# 3. 验证健康检查与版本
curl http://127.0.0.1:8080/healthz   # 返回 ok
curl http://127.0.0.1:8080/metrics   # 查看指标与 mailcas_build_info
```

前置 Nginx 反代（HTTPS、域名绑定、保护 `/metrics`）：手工配置或用内置一键 HTTPS（`./scripts/ssl-setup.sh`）见 [docs/02-部署指南.md](docs/02-部署指南.md) 第 3 节。

## 单点登录流程

```
浏览器访问 /login
  │
  ├─ 无 ticket 参数
  │     └─ 302 -> <CAS_BASE_URL><CAS_LOGIN_PATH>?service=<PUBLIC_BASE_URL><LOGIN_PATH>
  │
  └─ 带 ticket=ST-xxx（CAS 登录完成后回调）
        │
        ├─ 1. 校验 CAS 票据，取得身份标识（UID）与 CAS 3.0 属性
        ├─ 2. 按 MAIL_RESOLVER 解析邮箱账号：
        │       wecom = 用 UID 查企业微信通讯录 biz_mail（仅存量自建应用）
        │       cas   = 直接从 CAS 属性取 email（推荐：新建应用 / 无企业微信场景）
        ├─ 3. 校验账号状态（wecom 模式已禁用/已退出成员直接兜底拦截）
        ├─ 4. 按 MAIL_TARGET 换取一次性免密登录链接：
        │       tencent = 企业邮 get_login_url（约 300 秒有效）
        │       netease = ssoAuthToken -> ssoSign -> 拼 {endpoint}?sso_token=...
        └─ 5. 302 跳转进入企业邮
```

任一环节失败，都 302 到 `FALLBACK_URL`，用户不会看到 500 错误页。

## 目录结构

```
mailcas-go/
├── main.go               # 入口、路由、优雅退出、panic 恢复、启动预热、日志初始化
├── config.go             # 配置加载、校验、service/CAS URL 构造、脱敏配置摘要
├── identity.go           # Identity（认证结果，与协议无关）+ 属性查找
├── auth.go               # Authenticator 接口与认证协议工厂（可插拔）
├── resolver.go           # MailResolver 接口与映射来源工厂（可插拔）
├── target.go             # LoginTarget 接口与登录目标工厂（可插拔）
├── wecom.go              # wecomResolver：企业微信通讯录 gettoken + user/get
├── cas_resolver.go       # casAttrResolver：直接从 CAS 3.0 属性取邮箱（无企业微信）
├── cas.go                # CAS 2.0/3.0 ST 票据校验（XML，含 attributes 解析）
├── exmail.go             # 腾讯企业邮：gettoken + get_login_url（实现 LoginTarget）
├── netease_exmail.go     # 网易企业邮箱：ssoAuthToken + ssoSign + 拼一次性 URL（实现 LoginTarget / targetProber）
├── httpclient.go         # 带超时与 TLS 校验的 HTTP 客户端（getJSON / postJSON）
├── token.go              # 并发安全的 token 缓存
├── handler.go            # /login 主流程编排 + /healthz
├── readyz.go             # /readyz 深度就绪探测（CAS / 企业微信 / 企业邮）+ 结果缓存
├── warmup.go             # 启动时预热 token 缓存，消除首个请求冷启动
├── ratelimit.go          # /login 按 IP 令牌桶限流中间件（信任模型 / LRU 淘汰 / IP 脱敏）
├── metrics.go            # /metrics Prometheus 指标（整链路 + 分环节耗时）
├── contract_test.go      # MailResolver / LoginTarget 契约测试
├── cas_fuzz_test.go      # CAS XML 解析模糊测试
├── hardening_test.go     # 安全加固回归测试（白名单 / panic 兜底 / ctx 锁 / 新配置项）
├── *_test.go             # 单元测试
├── Makefile              # build / dist / test / vet / fmt / check-env / docker-*
├── Dockerfile            # 多阶段构建，静态二进制，版本注入
├── docker-compose.yml    # 单实例编排 + 安全加固 + 可选 tls profile（nginx/certbot）
├── .env.example          # 配置模板（每校复制一份 .env）
├── deploy/               # HTTPS 运行时挂载目录（证书/ACME 验证/Nginx 配置模板）+ prometheus/alerts.yml 告警规则
├── .github/workflows/ci.yml      # GitHub Actions CI：vet / test / build / docker build
├── .github/workflows/release.yml # GitHub Actions Release：多平台二进制 + 离线部署包
├── .github/dependabot.yml        # 定期提示更新已固定 SHA 的 Action 与基础镜像
├── .workflow/ci.yml      # Gitee Go CI：gofmt / vet / test / build
├── go.mod
├── README.md             # 本文件
├── ROADMAP.md            # 演进路线与扩展点说明
├── CHANGELOG.md          # 版本变更记录
├── LICENSE               # MIT 许可证
├── CONTRIBUTING.md       # 贡献指南
├── SECURITY.md           # 安全漏洞报告策略
├── CODE_OF_CONDUCT.md    # 贡献者行为准则
└── docs/
    ├── 00-配置参考.md          # 全部配置项、校验规则、三层扩展点
    ├── 01-开发指南.md          # 代码结构、业务流程、本地运行与测试
    ├── 02-部署指南.md          # 环境准备、凭据获取、Docker/Nginx、离线部署、升级回滚
    ├── 03-接入验收清单.md      # 部署上线前的检查清单与验收用例
    └── 04-运维与故障排查.md    # 日常维护、监控指标、告警（含告警规则与迁移对照表）、错误码速查
```

## 文档导航

- [配置参考](docs/00-配置参考.md) — 全部配置项、校验规则、三层扩展点
- [开发指南](docs/01-开发指南.md) — 代码结构、业务流程、本地运行与测试
- [部署指南](docs/02-部署指南.md) — 环境准备、凭据获取、Docker/Nginx 与一键 HTTPS、离线部署、升级回滚
- [接入验收清单](docs/03-接入验收清单.md) — 上线前检查清单与端到端验收用例
- [运维与故障排查](docs/04-运维与故障排查.md) — 日常维护、监控指标、告警、错误码速查
- [演进路线](ROADMAP.md) — 三层扩展点、已完成能力（含网易企业邮箱）、规划方向（LDAP / OIDC / SAML）与「明确不做」清单
- [贡献指南](CONTRIBUTING.md) — 如何参与开发、提交规范与代码约定
- [安全策略](SECURITY.md) — 安全漏洞报告渠道与已知安全基线

## 安全提示

- `.env` 含明文密钥，**不要提交到 Git**，权限设为 `600`。
- 上线前轮换从旧服务器拷贝出的全部密钥（企业微信自建应用 secret、腾讯企业邮 login_secret、网易 `NETEASE_AUTH_CODE`）。
- CAS 的 `service` URL（即 `PUBLIC_BASE_URL + LOGIN_PATH`）需在 CAS 服务端登记为可信；`CAS_BASE_URL`、`CAS_LOGIN_PATH`、`CAS_VALIDATE_PATH` 务必与本校 CAS 实际部署一致。
- `/metrics` 与 `/readyz` 建议用 Nginx 拒绝外网访问，仅对内网监控开放（`/readyz` 每次探测都会真实请求上游）。
- 建议配置 `TARGET_URL_ALLOW_HOSTS`（登录链接域名白名单），防止上游被劫持时发生开放重定向。
- 若前置 Nginx 并希望按真实客户端 IP 限流，需确认 8080 仅对 Nginx 可达、Nginx 用 `$remote_addr` **覆盖**写入 `X-Forwarded-For`，再设 `TRUST_PROXY=true`；否则保持默认 `false`。

## 许可证

本项目采用 [MIT License](LICENSE) 开源，可自由使用、修改、商用与再分发，仅需保留版权声明。欢迎学校、集成商直接部署，也欢迎提交 issue 与 PR。
