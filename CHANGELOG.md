# 变更记录

## v3.9.3 — P1/P2 安全加固与依赖维护

> 承接 v3.9.2 的 P0 修复，继续处理诊断出的 P1（依赖 EOL、审计拒绝启动、限流 fail-open）
> 与 P2（文档失实、测试盲区、死字段、打包不一致）。**不改架构、不新增配置项、不引入第三方依赖**。

### P1-1：升级已 EOL 的 Go 与 Alpine 基础镜像

- **问题**：`go.mod`、`Dockerfile`、CI 三处均锁在 Go 1.23（2025-08-12 EOL）与
  Alpine 3.20（2026-04-01 EOL），镜像内标准库与基础系统拿不到任何安全补丁；
  本地工具链已是 go1.27.5，说明声明与实际构建环境严重漂移。
- **修复**：builder 升为 `golang:1.27-alpine3.24`、运行阶段升为 `alpine:3.24`
  （支持至 2028-06-01）；`go.mod` 的 `go` 指令升为 `1.26`（当前受支持的最早版本，
  允许 1.26 / 1.27 两个工具链构建）；GitHub Actions 与 Gitee 流水线同步升至 `1.27`。
- **CI 补安全扫描**：新增独立 `security` job 跑 `govulncheck`（标准库/依赖 CVE）
  与 `staticcheck`（扩展静态检查）。工具用 `go install` 装到临时目录，**不写入 `go.mod`**，
  不破坏「零第三方依赖」特征。刻意未纳入 gosec（本地无法稳定安装验证，避免流水线长期变红）。

### P1-2：只读文件系统下审计日志导致拒绝启动

- **问题**：compose 设 `read_only: true` 且无任何 volumes，而 `newAuditor` 打不开文件
  即返回 error → `newServer` 失败 → `os.Exit(1)`。运维照文档配
  `AUDIT_LOG_PATH=/var/log/mailcas/audit.jsonl` 会直接起不来。
- **修复**：`newServer` 改为记录 WARN 并降级为 nil 审计器（常规 INFO/WARN 日志仍完整
  记录登录结果），不再阻塞启动；`--check-config` 新增 `checkAuditWritable` 显式探测
  并输出 `[OK] audit_log: <路径>` / `[WARN] 独立审计日志不可写（启动时将降级为仅常规日志）`，
  把「配了却没生效」在部署前暴露出来；`docker-compose.yml` 内置挂载
  `${AUDIT_LOG_DIR:-./audit} → /var/log/mailcas`（需 `chown 10001:10001`）。

### P1-3：限流配置非法值静默关闭（fail-open）

- **问题**：`parseNonNegativeInt` 解析失败回退 0，`RATE_LIMIT_RPS` 与 `RATE_LIMIT_BURST`
  同时非法（如 `2O` / `1OO`）时双双变成 0，恰好通过「必须同时为 0」的校验，
  限流被静默关闭且只剩一条 WARN——与 `parseBool` 的「安全开关不能静默忽略」原则自相矛盾。
- **修复**：`parseNonNegativeInt` 改为返回 `(int, error)`，三项限流配置非法即拒绝启动
  （fail fast）。显式双 0 仍是合法的「关闭限流」并保留启动告警。

### P2：文档失实、测试盲区、死字段与打包一致性

- `SECURITY.md` 删除 v3.9.0 已随企业微信路线移除的「账号管控：已禁用/已退出成员被拦截」
  失实承诺，补「敏感信息不入日志」「配置 fail fast」两条实际基线。
- `MailInfo.Status` 死字段移除（恒为 0、无生产者、主流程不读、契约测试不校验）。
- `handleLogin` 限制为 `GET` / `HEAD`，其余方法返回 `405` + `Allow` 头
  （此前 POST/PUT 也会走完限流与认证链路）。405 属协议层响应，与其他内建端点一致。
- `startupWarnings` 新增「`LISTEN_ADDR` 监听所有网卡」告警：`/metrics` 暴露构建版本与
  commit、`/readyz` 的 `checks[].detail` 暴露上游主机名，二者均无鉴权。
- 新增 `assembly_test.go`（10 个用例）覆盖此前 0% 的依赖装配层：`newServer` 全量装配、
  网易目标装配、限流关闭、审计启用与降级、未注册协议拒绝、网易 `probeToken`
  （成功/缓存命中/上游失败/ctx 取消）、`metrics.setLimiter` 淘汰计数暴露。
- 新增 `TestLoadConfigRateLimitFailFast`（11 组非法值 + 显式双 0 + 正常值）、
  `TestLoginMethodNotAllowed`、`TestCheckAuditWritable`、`TestStartupWarningListenAddr`。
- `Makefile dist` 与 `release.yml` 打包内容对齐：只带 `docs/00~04`（排除被 gitignore 的
  `docs/05`、`docs/06`），并补上此前遗漏的 `.env.tencent.example`。
- `.gitignore` 新增 `audit/` 与 `*.jsonl`（审计日志含 uid 等身份标识，不入库）。

### 验证

- `gofmt -l .` 无输出、`go vet ./...`、`go build`、`go test -race ./...` 全绿；
  覆盖率 86.4% → **88.9%**（`newServer` 0%→88.9%、`setLimiter` 0%→100%、
  网易 `probeToken` 0%→100%、`parseNonNegativeInt` 0%→100%）。
- `govulncheck ./...` 报 `No vulnerabilities found.`；`staticcheck ./...` 无输出。
- 已用「临时还原修复」反向验证：限流 fail-open、审计拒绝启动、登录方法不限制三处
  在缺陷态下对应新测试全部变红，恢复后全绿。
- 4 个 YAML（CI / Release / Gitee 流水线 / compose）语法校验通过；`make dist` 打包范围
  实测只含 `docs/00~04`。
- 文档同步 `.env.example`、`docs/00`、`docs/02`、`docs/03`、`docs/04`（新增 6.4 迁移对照表）、
  `SECURITY.md`。

## v3.9.2 — 修复 /readyz 缓存污染与属性候选回退 / PII 泄露

> 两处 P0 缺陷修复，**不改架构、不新增配置、不引入依赖**，现有部署升级即可受益。

### 修复 1：/readyz 探测结果被请求取消污染缓存

- **问题**：`readyzResult` 用请求 ctx 派生探测超时，探测失败后仍无条件 `finish`
  写入 TTL 缓存。客户端一旦断开（K8s readinessProbe 超时、LB 探活中断、巡检脚本
  Ctrl-C、浏览器刷新），探测即中途失败并把「不就绪」缓存，导致实例在**整整一个 TTL
  内对所有后续请求持续返回 503**，可能触发摘流量甚至重启循环。
- **修复**：探测改用 `context.WithoutCancel(ctx)` + 独立固定超时 `readyProbeTimeout`
  （5 秒），探测结果只反映上游真实状态，与「谁在问、问的人还在不在」完全无关。
- **回归测试**：`TestReadyzClientCancelDoesNotPolluteCache`（还原修复后必失败）。

### 修复 2：属性候选不回退 + 属性原值泄露进日志与审计

- **问题 A**：`attrResolver` 遇到第一个非空但不含 `@` 的属性就报错终止，不再尝试
  后续候选，与 `docs/00-配置参考.md` 承诺的「按顺序取第一个非空且含 `@` 的值」不符。
  认证中心同时释放 `email`（个人邮箱/工号）与 `mail`（企业邮账号）时会直接登录失败。
- **问题 B**：错误信息 `认证属性 %s=%q 不是合法邮箱地址` 把属性原值带进 WARN 日志与
  审计 `reason`（`safeErr` 只脱 URL query，脱不到这里），造成 PII 泄露。
- **修复**：不含 `@` 的候选记入 `invalid` 后 `continue` 尝试下一个，全部候选失败才报错；
  错误信息只保留属性**名**、不含属性**值**。
- **回归测试**：`TestAttrResolverFallbackSkipsInvalidCandidate`、
  `TestAttrResolverErrorNoAttrValueLeak`（还原修复后均失败）。

### 验证

- `gofmt -l .` 无输出、`go vet ./...`、`go build`、`go test -race ./...` 全绿。
- 已用「临时还原修复」反向验证三个新测试均能捕获原缺陷。
- `docs/04-运维与故障排查.md` 同步更新属性映射排查表与 `/readyz` 缓存说明。

## v3.9.1 — 认证层扩展地基（零协议改动，现有 CAS 部署行为不变）

> 承接 `ROADMAP.md`「二、企业侧兼容」第 0 步：为后续接入 OIDC / SAML / 前置网关
> Header 透传铺路，本版**不新增认证协议、不改变 CAS 登录链路、不引入第三方依赖**。
> 现有 `.env` 无需改动即可继续使用；仅建议把 `CAS_MAIL_ATTRIBUTE` 逐步迁移为
> `MAIL_ATTRIBUTE`（旧别名保留兼容，两者同时设置时以正式名为准）。

### 认证中心可达性探测下沉（authProber）

- `auth.go` 新增可选接口 `authProber`；`casAuthenticator.probeAuth` 封装原有的
  「不带 ticket 的 GET 探测 CAS 校验端点」逻辑（收到任意 HTTP 响应即就绪，
  连接失败/超时才判不就绪，错误经 `sanitizeReqErr` 脱敏）。
- `readyz.go` 删除硬编码 CAS URL 的 `checkCASReady`，改为通用 `checkAuthReady`：
  通过类型断言调用 `authProber`，未实现的认证实现直接判为就绪（与 `checkTargetReady`
  对 `targetProber` 的处理对称）。`/readyz`、`--check-config`、启动预热统一复用
  `readyChecks` / `checkAuthReady`；`warmup.go` 新增认证中心探测（失败仅 WARN、不阻塞启动）。

### 邮箱属性配置与来源层命名泛化

- 正式配置名改为 `MAIL_ATTRIBUTE`，`CAS_MAIL_ATTRIBUTE` 保留为兼容别名；
  `Config.CASMailAttributes` → `MailAttributes`，`summary()` 摘要键
  `cas_mail_attribute` → `mail_attribute`。
- `cas_resolver.go` → `attr_resolver.go`，`casAttrResolver` → `attrResolver`：
  只认协议中立的 `Identity.Attributes`，错误提示同步泛化为「认证属性/认证响应」，
  CAS 场景仍给出 `CAS_VALIDATE_PATH` 指向 CAS 3.0 属性端点的排查指引。

### AUTH_PROVIDER 协议注册表

- `auth.go` 新增唯一注册表 `authProviders`（当前仅 `cas`）与
  `isRegisteredAuthProvider` / `registeredAuthProviderNames` / `newAuthenticator` 工厂。
  `config.go` 的白名单校验改为查表，消除「工厂 switch」与「配置白名单」两处漂移；
  新增协议只需登记一个 `authFactory` 构造函数。错误提示改为列出已注册协议。

### 验证与文档

- 新增 `auth_test.go`（注册表、空值兜底、`probeAuth` 可达/不可达/ctx 取消、
  `checkAuthReady` 跳过非 prober 与失败透传、`readyz` 使用 `authProber`）；
  更新 `config_test.go`（默认值、正式名、别名兼容、正式名优先、空值拒绝、注册表白名单）
  及全部引用旧命名的测试。
- 同步 `.env.example`、`.env.tencent.example`、`README.md`、`ROADMAP.md`（第 0 步标记完成）、
  `docs/00`、`docs/01`、`docs/02`、`docs/03`、`docs/04`、`deploy/prometheus/alerts.yml`。
- `gofmt -l .` 无输出、`go vet ./...`、`go test -race ./...` 全绿。

## 文档修订（不升版本）— 明确企业侧兼容迭代顺序 + 同机双实例分流

> 仅文档与配置模板修订，代码、默认值与版本号均不变（仍为 v3.9.0）。

- `ROADMAP.md` 新增「二、企业侧兼容：背景与建议迭代顺序」：澄清 AD/LDAP 是目录底座、CAS/SAML/OIDC 是 SSO 协议（上下游关系而非竞品）；明确兼容企业侧的门槛在**认证层**，给出「第 0 步地基（`authProber` 下沉 / `MAIL_ATTRIBUTE` 泛化 / `AUTH_PROVIDER` 白名单）→ Header 透传 → OIDC → SAML 桥接 → LDAP 兜底」的迭代顺序；据此把认证层扩展由 P3 提升为 P2、LDAP/AD 下调为 P3（条件性兜底）。
- `ROADMAP.md`「明确不做」补充「自研 SAML XMLDSig」「为兼容企业侧改成多租户单实例」；章节编号顺延，`docs/00-配置参考.md` 扩展点引用同步改指新章节。
- 补记 `61e989d` 的交付：`docs/02-部署指南.md` 新增第 9 节「同机多实例分流」；`docker-compose.yml` 容器名与宿主端口改为可覆盖（`MAILCAS_CONTAINER_NAME` / `MAILCAS_HOST_PORT`），新增 `.env.tencent.example`，落地网易 8080 / 腾讯 8081 双实例分流。

## v3.9.0 — 彻底移除企业微信路线 + 部署自检 CLI + 独立审计日志

> 本版本为**架构收敛与运维增强**版本：来源层固定为 CAS 3.0 属性直取，彻底移除企业微信通讯录路线。源于真实环境实测——企业微信 `biz_mail` 在新老自建应用均无法服务端静默读取，而 CAS 属性取邮箱可正常单点登录腾讯企业邮与网易企业邮箱。既有腾讯/网易目标层与全部 Prometheus 指标、告警约定保持不变，仅需确认 `.env` 不再包含任何 `WXWORK_*` / `MAIL_RESOLVER` 变量。

### 移除企业微信通讯录路线

- 删除 `wecom.go` / `wecom_test.go`，移除 `MAIL_RESOLVER` 与全部 `WXWORK_*` 配置项；来源层固定为 `casAttrResolver`（CAS 3.0 属性直取邮箱），`newMailResolver(cfg)` 不再按配置分支。`MailResolver` 接口与契约测试保留，供未来接入 LDAP/AD 等来源。
- 将 `isTokenExpired` 从 `wecom.go` 迁入 `token.go`（`exmail.go` 仍复用），`TestIsTokenExpired` 迁入 `token_test.go`。
- 删除 `handler.go` 中企业微信账号状态（`status=2/5`）禁用拦截逻辑；`/readyz` 与启动预热移除企业微信通讯录 token 探测，检查项由 3 项收敛为 2 项（CAS / 目标层）。
- `CAS_VALIDATE_PATH` 默认值由 `/serviceValidate` 对齐为 `/p3/serviceValidate`，与 `.env.example`、`docs/00`、Makefile 提示一致（来源层现固定要求能返回属性的 CAS 3.0 端点）。

### 新增能力

- **【运维】部署前自检 CLI `mailcas-go --check-config` / `make check-config`**：不起 HTTP 服务、不打开审计文件，仅加载配置、打印脱敏摘要与启动告警，并复用 `/readyz` 的上游探测逻辑试连 CAS 与目标层，输出 `[OK]` / `[FAIL]`；任一失败以非零码退出，便于部署前发现配置与上游连通性问题。详见 `checkconfig.go`、`checkconfig_test.go`。
- **【合规】独立审计日志 `AUDIT_LOG_PATH`（可选）**：设置后以 JSON Lines 追加写独立文件，记录每次登录成功与各阶段失败事件（`time` / `school` / `uid` / `event` / `stage` / `target` / `reason` / `elapsed_ms`），严格脱敏，不含完整邮箱、密钥、票据或一次性登录链接；写失败仅忽略，不影响登录主流程。详见 `audit.go`、`handler_test.go`。

### 文档与配置

- 重写 `.env.example`、`README.md`、`docs/00`、`docs/01`、`docs/02`、`docs/03`、`docs/04`、`ROADMAP.md`，清除全部企业微信通讯录、`MAIL_RESOLVER`、`WXWORK_*`、`biz_mail` 来源表述与错误码速查；同步更新 `Makefile`、`Dockerfile`、`scripts/healthcheck.sh`、`scripts/uninstall.sh`、`deploy/prometheus/alerts.yml`。
- `ROADMAP.md` 标注网易企业邮箱已实测联调通过、P4 审计日志与配置校验 CLI 已完成，并在「明确不做」补记企业微信通讯录路线结论。

### 验证

- `gofmt -l .` 无输出、`go vet ./...` 通过、`go test -race ./...` 全绿。

## 文档修订（不升版本）— 对齐企业微信 biz_mail 新建应用限制与 CAS 推荐结论

> 仅文档与配置注释修订，代码、默认值与版本号均不变（仍为 v3.8.1）。源于真实环境实测：腾讯企业邮走 CAS 属性取邮箱可单点登录通过，走企业微信 `biz_mail` 走不通。

- 补记企业微信权限收紧的第二条限制：**2022-06-20 起新建自建应用 / 代开发应用调用 `user/get` 不再返回 `biz_mail` 等敏感字段**（须 OAuth2 `snsapi_privateinfo` 手工授权 + `user_ticket`，无法服务端按工号静默读取）；此前的「通讯录同步 secret 48009」是另一条独立限制。
- 明确选型结论：`MAIL_RESOLVER=wecom` 仅适用于 2022-06-20 前创建的存量自建应用；**新建部署推荐 `MAIL_RESOLVER=cas`**，由 CAS 3.0 `p3/serviceValidate` 属性端点直接释放邮箱。
- 同步修订 `.env.example`、`README.md`、`docs/00`、`docs/02`、`docs/03`、`docs/04` 的相关注释、选型说明、验收清单与故障排查表。

## v3.8.1 — 修复网易 ssoAuthTokenExpiredTime 字符串类型

> 联调修复版本：网易企业邮箱开放平台实际把 `ssoAuthTokenExpiredTime` 以 JSON 字符串返回（如 `"1799120703"`），而 v3.8.0 按 `int64` 解析，导致 `json.Unmarshal` 失败、整条登录链路在换取 `ssoAuthToken` 阶段即中断。既有腾讯企业邮部署行为不变。

- `netease_exmail.go`：新增 `flexibleInt64` 类型，兼容 JSON 数字与数字字符串；无法解析为整数时回退为 0，交由 `neteaseTokenTTL` 走保守 TTL，确保过期时间字段格式差异不会阻断已成功签发的 token。
- `netease_exmail_test.go`：新增 `TestNeteaseFlexibleInt64`（数字/相对秒数/秒与毫秒时间戳字符串/空串/null/日期格式兜底）与 `TestNeteaseGetLoginURLStringExpiry`（字符串型过期时间端到端三步链路）。
- 验证：`gofmt` / `go vet` / `go test -race` 全绿，覆盖率 87.1%。

## v3.8.0 — 网易企业邮箱接入（目标层）

> 本版本为**功能扩展**版本：既有腾讯企业邮部署行为与全部指标完全不变，仅需把 `MAIL_TARGET` 切到 `netease` 并填写网易三件套即可启用网易企业邮箱单点登录。

### 新增能力

- **【目标层】新增网易企业邮箱实现 `neteaseExmailClient`**：依据《网易企业邮箱对外开放平台技术白皮书 V1.17》实现三步免密登录：
  1. `POST /api/pub/token/ssoAuthToken`（公共头 `qiye-app-id` / `qiye-org-open-id` / `qiye-timestamp` / `qiye-nonce`，请求体 `appId` + `authCode` + `orgOpenId`）→ 换取 `ssoAuthToken`，复用 `tokenCache`（skew 提前过期 + singleflight 并发收敛）；
  2. `POST /api/sso/ssoSign`（请求头 `qiye-sso-auth-token`，请求体 `accountName` + `domain`）→ 换取一次性 `sign` 与动态 `endpoint`；
  3. 拼 `{endpoint}?sso_token={sign}&account_name={前缀}&domain={域名}` 并 302 跳转。
  - `httpclient.go` 新增通用 `postJSON`（与 `getJSON` 共用 `doJSONRequest`，同样限制响应体大小、脱敏网络错误，请求头/请求体凭据绝不入错误日志）。
  - 邮箱拆分 `strings.SplitN(mail, "@", 2)` 在 client 内部完成，对来源层与主流程透明；`ssoAuthTokenExpiredTime` 兼容毫秒/秒时间戳与相对秒数。
  - `endpoint` 动态下发、不硬编码，纯主机名自动补 `https://`，拒绝非法 scheme / userinfo；最终仍由主流程 `validateLoginURL` + `TARGET_URL_ALLOW_HOSTS` 白名单把关。
  - 实现 `targetProber`，`/readyz`（探测项名 `netease`）与启动预热自动探测 `ssoAuthToken`。
  - `ssoSign` 首次业务失败时自动强制刷新 `ssoAuthToken` 重试 1 次（待真实凭据联调后可按网易错误码收敛重试条件）。

### 配置与文档

- 新增 `MAIL_TARGET=netease` 分支及 `NETEASE_APP_ID` / `NETEASE_AUTH_CODE` / `NETEASE_ORG_OPEN_ID` / 可选 `NETEASE_API_BASE`（默认 `https://api.qiye.163.com`）；必填项按 `MAIL_TARGET` 分支校验，`summary()` 脱敏展示网易应用标识、绝不输出 `authCode`。
- **字段映射（已实测确认）**：企业微信 `biz_mail` 同时承载腾讯企业邮与外部网易企业邮箱账号，`WXWORK_MAIL_FIELD=biz_mail` 默认值无需改动；`email` 为个人邮箱，不参与 SSO。
- `Makefile` `check-env` 按 `MAIL_TARGET` / `MAIL_RESOLVER` 分支精准校验必填项与占位符。
- 同步更新 `.env.example`、`docs/00`（网易接入专节）、`docs/01`、`docs/02`（凭据准备）、`docs/03`（验收项）、`docs/04`（网易错误码速查）、`README.md`、`ROADMAP.md`（P1 标记完成）。`docs/05`、`docs/06` 仍仅留本地、不入库。

### 验证

- `gofmt -l .` 无输出、`go vet ./...` 通过、`go test -race ./...` 全绿、覆盖率 **87.0%**（v3.7.0 为 86.9%）。
- 新增 `netease_exmail_test.go`：三步链路参数/请求头/请求体校验、token 缓存命中、失效刷新重试、并发首刷收敛、邮箱拆分、动态 endpoint 补协议与非法拒绝、TTL 三种单位、错误脱敏、以及 `runLoginTargetContract` 契约测试。

## v3.7.0 — 安全加固与可观测性补全

> 本版本为**安全加固**版本：所有既有 Prometheus 指标名与 `stage` 取值保持不变，但有若干**行为变化**（限流超限由 `429` 改为 `302` 兜底、默认不再信任转发头、`/readyz` 增加缓存等），升级前请阅读 `docs/04` 的「6.3 v3.7.0 告警与行为迁移对照表」。

### P0（可被直接利用 / 影响可用性）

- **【安全】修复限流可被伪造 `X-Forwarded-For` 绕过**：`clientIP` 原无条件取 XFF **最左侧**地址，而该头是明文请求头、客户端可任意伪造——攻击者每次换一个伪造值即可①绕过限流（每次落到新桶、满桶放行）；②用伪造 IP 填满 `RATE_LIMIT_MAX_IPS` 桶表。现新增 `TRUST_PROXY`（默认 `false`）：默认只用 `RemoteAddr`，完全忽略转发头；显式信任时取 XFF **最右侧**（最近一跳可信代理写入）而非可伪造的最左侧。Nginx 模板同步由 `$proxy_add_x_forwarded_for`（追加客户端自带值）改为 `$remote_addr` **覆盖**写入。
- **【可用性】修复「填满 IP 表 = 全站拒绝服务」**：桶表达到 `maxIPs` 时原实现**直接拒绝新 IP**，攻击者只需用大量伪造 IP 填满桶表，之后所有真实师生都会因「新建桶被拒」而失败。现改为淘汰最久未访问的桶（LRU），淘汰次数计入新指标 `mailcas_sso_limiter_evicted_total`。
- **【安全】`/readyz` 不再对外暴露与反复打上游**：`/readyz` 每次探测都会真实请求 CAS 与上游 token 接口，原先既未被 Nginx 拦截、又无限流与缓存，等于给攻击者一个「免费打上游」的放大器。现新增结果缓存（`READYZ_CACHE_SEC`，默认 5 秒）与并发合并（同一时刻只有一个探测真正执行），响应头 `X-Readyz-Cache: hit|miss` 标明来源；Nginx 模板新增 `location = /readyz { return 403; }`。
- **【体验】限流超限不再返回裸 `429` 错误页**：与项目「绝不向用户暴露错误页」的原则冲突。现改为 `302` 到 `FALLBACK_URL`（保留 `Retry-After` 头、`mailcas_sso_rejected_total` 指标与 WARN 日志）。

### P1（限流粒度、清理策略、死代码、覆盖率）

- **【限流】无凭据请求不再消耗令牌**：未携带 `ticket` 的请求只会 302 到认证中心登录页、不触发任何上游调用，原先却与真实登录请求共用同一令牌桶，误点入口/爬虫扫描会挤占真实登录额度。新增可选接口 `credentialDetector`（`casAuthenticator` 已实现），未实现的第三方认证仍退回「全部限流」的旧行为。
- **【限流】`reap` 阈值与扫描周期分离**：原实现两者都是 1 分钟，「刚过期就扫描」的无效清理偏多，且桶过期后仍占用内存直到下一轮扫描。现改为 `idleTTL=10 分钟` / `reapInterval=5 分钟`。
- **【可维护】删除死代码 `validateCASTicket`**：该薄封装自 v3.6.0 起已无生产调用方（仅测试引用），已删除并把相关测试改为直接验证 `validateCASIdentity`；XML 解析逻辑抽取为独立的 `parseCASResponse`，便于 fuzz 覆盖。
- **【测试】补齐零覆盖路径**：新增三个工厂函数（`newAuthenticator` / `newMailResolver` / `newLoginTarget`）的合法与非法分支、`reap` 清理、桶表 LRU 淘汰、无凭据请求放行、限流 302 兜底、`maskIP` 脱敏等用例。

### P2（传输层与可观测性）

- **【性能】启用 HTTP/2 并放大连接池**：自定义 `http.Transport` 未开启 `ForceAttemptHTTP2`，即使上游支持也会退化为 HTTP/1.1；`MaxIdleConnsPerHost` 仅 20，而所有上游调用都集中在企业微信/企业邮两个 host 上，连接无法复用会显著放大 TLS 握手成本。现开启 HTTP/2，`MaxIdleConns=100` / `MaxIdleConnsPerHost=64`。
- **【并发】token 刷新锁支持 ctx 取消**：`lockRefresh` 原用 `sync.Mutex`，等待锁的 goroutine 无法响应请求取消/超时——上游 `gettoken` 一旦卡住，后续所有请求会一直排队。改为容量 1 的信号量，ctx 已取消时确定性返回错误（显式先判 `ctx.Err()`，避免 select 随机命中）。
- **【可观测性】新增分环节耗时指标**：`mailcas_sso_stage_duration_ms{stage="authenticate|resolve|get_login_url"}`（histogram，含成功与失败请求），用于定位「整链路慢到底慢在哪一环」。`stage` 使用逻辑环节名而非实现名，切换认证协议不会让曲线断档。

### P3（供应链与纵深防御）

- **【供应链】GitHub Action 固定到完整 commit SHA**：`ci.yml` / `release.yml` 中 `actions/checkout`、`actions/setup-go`、`actions/upload-artifact`、`actions/download-artifact`、`softprops/action-gh-release` 全部固定 SHA（版本号写在注释），防止上游 tag 被移动/劫持导致在 CI 中执行恶意代码；新增 `.github/dependabot.yml` 定期提示更新。
- **【供应链】容器镜像固定版本**：`certbot/certbot:latest` 改为 `certbot/certbot:v5.12.1`（可用 `CERTBOT_IMAGE` 覆盖），`nginx` 改为 `${NGINX_IMAGE:-nginx:1.27-alpine}`。证书续期是无人值守的常驻任务，浮动标签可能在毫无感知的情况下引入破坏性变更。
- **【安全】新增登录链接域名白名单**：主流程会把登录目标返回的 `login_url` 直接 302 给浏览器，上游被劫持即构成开放重定向。新增 `TARGET_URL_ALLOW_HOSTS`（支持子域后缀匹配，不会被 `exmail.qq.com.evil.com` 这类后缀伪造绕过），校验不通过时跳兜底并计入 `get_login_url` 失败；未配置时只做「绝对 http(s) URL + 非空主机」基本校验并在启动时告警。
- **【安全】弱安全姿态启动告警**：`PUBLIC_BASE_URL` / `CAS_BASE_URL` / `FALLBACK_URL` 使用 `http://`、未配置链接白名单、关闭应用层限流时，启动日志打印 WARN（不阻断启动），避免运维长期无感运行在弱安全姿态。
- **【隐私】日志中的客户端 IP 脱敏**：限流日志原记录完整 IP，现脱敏为 `203.0.113.x`（IPv6 保留前 3 组），保留「是否同一网段/同一出口」的排障能力。
- **【安全】限制请求头大小**：`http.Server` 设置 `MaxHeaderBytes: 64 KiB`（Go 默认 1 MiB），本服务只接受浏览器 302 跳转，超大头部只会消耗内存与解析时间。
- **【健壮性】panic 不再向用户暴露 500**：登录入口（`LOGIN_PATH` 与根路径）panic 时 302 到 `FALLBACK_URL`；`/healthz` / `/readyz` / `/metrics` 仍如实返回 500（掩盖故障会误导监控）。
- **【测试】新增 CAS XML 模糊测试**：`cas_fuzz_test.go` 锁定「任意输入不得 panic / 不得 XXE / 解析失败不得返回半成品身份」三条属性（本地 25 秒约 300 万次执行通过）。

### 验证

- `gofmt -l .` 无输出、`go vet ./...` 通过、`go test -race ./...` 全绿、覆盖率 **86.9%**（v3.6.0 为 82.8%）。
- `go test -run=^$ -fuzz=FuzzParseCASResponse -fuzztime=25s` 通过（约 305 万次执行，无 panic / 无 XXE / 无半成品身份）。
- 全部 YAML（Prometheus 告警规则、compose、workflows、dependabot）语法校验通过。

### 文档

- `.env.example`、`docs/00`（新增 `TRUST_PROXY` / `READYZ_CACHE_SEC` / `TARGET_URL_ALLOW_HOSTS`、限流信任模型、启动告警、链接白名单）、`docs/01`（流程图补链接校验、文件职责表、fuzz 用法）、`docs/02`（Nginx 覆盖式 XFF、`/readyz` 拦截、自检清单）、`docs/04`（新指标、`/readyz` 缓存、v3.7.0 迁移对照表）、`deploy/prometheus/alerts.yml`（限流器淘汰、分环节 P99）、`README.md` 全部同步。

## v3.6.0 — 三层接口化 + 启动预热 + 离线发布

- **【架构】补齐三层可插拔点**：新增 `identity.go`（`Identity` 认证结果，与协议无关）、`auth.go`（`Authenticator` 接口 + `casAuthenticator`）、`target.go`（`LoginTarget` 接口 + `targetProber` 可选接口）。`handler.go` 的 `server` 三层依赖均改为接口注入，主流程不再硬编码 CAS 与腾讯企业邮。新增配置项 `AUTH_PROVIDER`（默认 `cas`）与 `MAIL_TARGET`（默认 `tencent`），均带白名单校验。
- **【架构】`casIdentity` 中立化为 `Identity`**：原类型定义在 `cas.go` 且命名为 `casIdentity`，使来源层 `MailResolver` 接口签名直接依赖 CAS 协议类型。现移至 `identity.go` 并改为中立的 `Identity`，`lookupCASAttr` 同步改为 `lookupAttr`。零行为变化，但认证层可替换后来源层实现与测试无需改动。
- **【稳定性】启动预热 token 缓存**：新增 `warmup.go`，服务开始接收流量后主动预热一次企业微信与登录目标 token，消除重启后首个请求的冷启动惊群（整校集中登录叠加刚重启时，首批用户会集体卡在 token 刷新锁上）。预热失败**仅告警不阻塞启动**，5 秒超时保护；目标未实现 `targetProber` 时自动跳过。
- **【交付】多平台预编译产物与离线部署包**：新增 `.github/workflows/release.yml`，打 tag 时构建 linux / darwin / windows（amd64 / arm64）静态二进制，打包离线部署包（含配置模板、编排文件、脚本、全部文档）并附 SHA256 校验和，发布到 GitHub Releases。解决学校内网无法拉取 Docker Hub / Go 模块代理导致 `docker compose up --build` 卡住的问题，arm64 同时覆盖鲲鹏/飞腾等国产化服务器。新增 `make dist` 目标可在本地生成同内容离线包。
- **【测试】接口契约测试**：新增 `contract_test.go`，把 `MailResolver` / `LoginTarget` 的行为约定（合法输入、未知输入、空输入、ctx 取消、幂等性、凭据不泄露）固化为可复用的 `runMailResolverContract` / `runLoginTargetContract`，第三方实现新扩展点时调用即可自证合规。现有 `wecomResolver` / `casAttrResolver` / `exmailClient` 均已通过。
- **【文档】新增 `ROADMAP.md`**：说明三层架构、已完成能力、规划方向（网易企业邮 / LDAP / OIDC / SAML）与「明确不做」清单，避免社区重复投入。
- **【文档】修正文档漂移**：`docs/01` 技术栈 Go 版本 1.21 → 1.23，文件职责表补齐 `cas_resolver.go` / `readyz.go` / `ratelimit.go` 及新增文件，`metrics.go` 描述由「平均耗时」改为 histogram；`docs/00` 扩展指引由「仅映射来源」扩为三层扩展点，接口签名更新为 `Identity`；`docs/02` 第 5 节由「离线构建」扩为完整离线部署方案（三种方案 + 国内镜像加速 + Gitee 产物校验）。
- **【修复】`incFailure` 未知环节被静默丢弃**：`metrics.go` 原用硬编码 `switch` 只记录 `cas` / `resolve` / `get_login_url` 三个环节，而 v3.6.0 起认证环节的 stage 取自 `Authenticator.Name()`——一旦接入 OIDC 等新协议，未知 stage 会被静默丢弃，导致**告警漏报且极难排查**。现改为按环节名动态记录（`map` + 原子计数），已知环节仍按固定顺序输出（保证输出稳定、含 0 值），动态环节按字典序追加，环节名按 Prometheus 规范转义。新增 `metrics_test.go` 固化该行为（已知环节恒输出、未知环节不丢弃、空环节名忽略、标签转义）。
- **【可观测性】开箱即用告警规则**：新增 `deploy/prometheus/alerts.yml`，覆盖实例不可达、各环节失败激增、限流拒绝、P99 耗时过高，附抓取配置示例与 `promtool` 校验指引；`docs/04` 新增「6.1 开箱即用告警规则」与「6.2 v3.6.0 告警迁移对照表」，逐项列出必须调整与无需调整的告警条件。
- **【运维】`scripts/healthcheck.sh` 增加 `/readyz` 巡检**：只判断顶层 `"ready"` 字段、**刻意不硬编码 `checks[].name`**，避免检查项名称随三层实现变化后巡检静默失效；不就绪时打印完整 JSON 便于定位具体依赖。
- **【文档】扩展方向统一收敛到 `ROADMAP.md`**：`ROADMAP.md` 补充网易企业邮三步机制（`ssoAuthToken` → `ssoSign` → 拼 URL）、邮箱拆分、`endpoint` 动态下发、命名建议（`neteaseExmailClient`，用官方英文名而非拼音 `wangyi`）与**已实测确认的 `biz_mail` 字段映射结论**；`config.go` 错误提示、`docs/00`、`docs/01`、`README.md` 中原先指向 `docs/05` / `docs/06` 的引用统一改指 `ROADMAP.md`。
- **【行为变化】`/readyz` 检查项命名**：`exmail` 检查项改为由 `LoginTarget.Name()` 决定（腾讯场景仍为 `tencent`），认证项同理由 `Authenticator.Name()` 决定。若已有告警规则按 `exmail` 匹配，需同步调整。
- **【行为变化】认证失败日志与指标标签去 CAS 化**：`handler.go` 认证失败分支的日志 `msg` 由 `cas validate failed` 改为 `authenticate failed`（新增 `auth` 字段标明协议），`mailcas_sso_failure_total` 的认证环节 `stage` 由硬编码 `cas` 改为 `Authenticator.Name()`。当前 `AUTH_PROVIDER=cas` 时 `stage` 值仍为 `cas`、指标不变；但**按日志关键词 `cas validate failed` 配置的告警规则需同步改为 `authenticate failed`**。
- **【健壮性】退出信号注册提前到启动预热之前**：原实现先预热（最长 5 秒）再 `signal.Notify`，预热期间收到 SIGTERM/SIGINT 会走默认行为直接终止进程、无法优雅关闭（限流器后台协程与连接不会被清理）。现改为先注册信号再预热。
- **【可维护性】`checkCASReady` 标注已知局限**：该方法直接用 CAS 配置构造探测 URL，仅适用于 CAS 实现；接入 OIDC / SAML 时应把「认证中心可达性探测」下沉为 `Authenticator` 的可选接口（类似 `targetProber`），已写入代码注释与 `ROADMAP.md`。

## v3.5.0 — 请求限流 + 耗时 histogram + 深度就绪探测 + 版本统一

- **【安全】`/login` 按 IP 令牌桶限流**：新增 `ratelimit.go`，纯标准库实现按客户端 IP 分片的令牌桶限流器，保护登录入口免遭恶意刷票反复触发 CAS 校验与上游 `gettoken` / `get_login_url` 调用。支持短时突发（`burst`）与长期平均速率（`rate`），分片上限（`maxIPs`）防内存膨胀，后台协程周期清理过期桶；`nil` 限流器表示完全关闭。新增 `RATE_LIMIT_RPS` / `RATE_LIMIT_BURST` / `RATE_LIMIT_MAX_IPS` 三个配置项（默认 20 rps / 突发 100 / 1 万 IP），`RPS` 与 `BURST` 须同时为 0（关闭）或同时为正。超限返回 `429 Too Many Requests` 并计入 `mailcas_sso_rejected_total`，同时记录 `Retry-After` 与脱敏日志。`clientIP` 优先取 `X-Forwarded-For` 首个地址、次取 `X-Real-Ip`、最后回退 `RemoteAddr`。
- **【可观测性】耗时指标由平均值 gauge 升级为 histogram**：`mailcas_sso_duration_ms_avg` 移除，新增 `mailcas_sso_duration_ms`（histogram，分桶 `50/100/200/400/800/1500/3000/5000/10000/+Inf` 毫秒，含 `_sum` / `_count`），支持 PromQL `histogram_quantile` 计算 P50 / P90 / P99，替代原「平均值」这一易被长尾掩盖的度量。
- **【可观测性】新增 `/readyz` 深度就绪探测**：`readyz.go` 实现，探测 `cas`（校验端点可达性）、`wecom`（仅 wecom 模式，通讯录 token 获取）、`exmail`（企业邮 token 获取）三项依赖；全就绪返回 `200`、任一异常返回 `503`，JSON 响应含逐项 `ok` 与脱敏 `detail`。探测复用 `accessToken`（命中缓存/串行化刷新，不额外打上游），单次探测 5 秒超时。`/healthz` 保持轻量存活探活不变，二者分工：存活 vs 就绪。
- **【语义澄清】账号状态拦截边界**：`handler.go` 中 `status==2/5` 拦截明确注释为「企业微信通讯录特有，仅 wecomResolver 返回非零值；cas 模式 Status 恒为 0，此拦截为空操作（有意为之）」。
- **【构建链】版本统一**：`go.mod` 的 `go` 指令由 `1.21` 升至 `1.23`，与 `Dockerfile`（`golang:1.23-alpine`）、GitHub Actions 与 Gitee Go 流水线（均 `1.23`）对齐，消除最低版本声明与实际构建环境漂移。
- **测试**：新增 `ratelimit_test.go`（令牌桶基本行为、nil 关闭、限流中间件 429 与 `rejected` 打点、`clientIP` 优先级）、`TestReadyzAllHealthy` / `TestReadyzUnhealthy`；同步更新 `TestMetricsAndNoStoreHeaders` 断言 histogram 输出。`go test -race` / `go vet` / `gofmt` 全绿，覆盖率 83.6%。
- **文档**：`docs/00`（限流配置项、校验规则、NAT 集中出口调参指引）、`docs/04`（2.1 指标表、2.2 就绪探测、告警建议）、`.env.example`、`README.md`（特性与目录结构）同步更新。限流默认值取 `20 rps / 突发 100`，兼顾常规部署的防刷票与学校 NAT 集中出口的突发容纳；文档明确给出集中出口下的调参公式。

## v3.4.0 — 支持无企业微信的 CAS 属性直取邮箱 + 修正脚本可执行权限

- **【新功能】`MAIL_RESOLVER=cas`：直接从 CAS 3.0 属性取「电子邮箱」**：面向没有部署企业微信的老版本腾讯企业邮，无需 `WXWORK_CORPID` / `WXWORK_CONTACT_SECRET` 及可信 IP 配置。`cas.go` 扩展解析 `<cas:attributes>` 任意属性（local name 匹配、兼容带/无 `cas:` 前缀），新增 `casIdentity`（UID + Attributes）；`validateCASIdentity` 供主流程使用，保留 `validateCASTicket` 薄封装兼容既有调用。新增 `casAttrResolver`（`cas_resolver.go`），按 `CAS_MAIL_ATTRIBUTE`（默认 `email,mail`，逗号分隔、大小写不敏感、按优先级）取邮箱并做 `@` 格式校验。
- **【重构】`MailResolver` 接口统一接收 `casIdentity`**：`Resolve(ctx, casIdentity)` 同时携带 UID 与 CAS 属性，`wecomResolver` 使用 `identity.UID`，主流程 `handler.go` 无需按 resolver 分支；后续新增数据源仍只需实现接口并注册。
- **【配置】条件必填与 `check-env` 分支**：`WXWORK_CORPID` / `WXWORK_CONTACT_SECRET` 仅在 `wecom` 模式必填，`cas` 模式不再要求；`summary()` 按 resolver 输出对应字段（cas 模式显示 `cas_mail_attribute`，不显示企业微信字段）；`Makefile check-env` 按 `MAIL_RESOLVER` 分支校验并提示 cas 模式使用 p3 属性端点。同步更新 `.env.example`、`docs/00`、`docs/02`、`docs/04`、`README.md`。
- **【修复】`scripts/*.sh` 的 Git 可执行权限位**：Windows 下 `core.filemode=false` 导致 `chmod +x` 未被 Git 记录，克隆/拉取到 Linux 服务器后脚本为 644、`./deploy.sh` 报 `Permission denied`。用 `git update-index --chmod=+x` 将全部 7 个脚本由 `100644` 改为 `100755`。
- **测试**：新增 `cas_attr_test.go`（CAS 属性解析、大小写查找、casAttrResolver、parseAttrList）、`TestLoadConfigCASResolver` 系列、`TestLoginFlowCASResolver` 端到端（验证全程不调用企业微信接口）；同步更新接口签名相关测试。`go test -race` / `go vet` 全绿，覆盖率 81.9% → 83.6%。
- **文档**：明确「有公网域名时首次部署即一步到位 HTTPS」的推荐路径——`.env` 直接填最终 `https://<域名>`、先 `TLS_STAGING=true` 验证再切正式证书，避免先裸 IP / HTTP 上线再迁移引发 `INVALID_SERVICE`；同步更新 `README.md`、`docs/00`、`docs/02`（2 节路径选择、3.1 节、自检清单）、`docs/03`。

## v3.3.0 — 一键部署 Nginx + Certbot 自动 HTTPS

- **【新功能】内置可选 `tls` profile**：`docker-compose.yml` 新增 `nginx`（`nginx:1.27-alpine`）与 `certbot`（`certbot/certbot`）两个服务，仅在 `COMPOSE_PROFILES=tls` 时启动，默认不影响现有 8080 直连部署。mailcas 端口映射改为 `${MAILCAS_BIND_IP:-0.0.0.0}:8080:8080`，启用 HTTPS 时可收紧为回环、只由 nginx 经内网 `mailcas:8080` 反代。
- **【新功能】自动申请与续期 Let's Encrypt 证书**：`scripts/ssl-setup.sh` 一键完成域名校验（含 `TLS_DOMAIN` 与 `PUBLIC_BASE_URL` 主机一致性检查，避免 `INVALID_SERVICE`）、webroot 申请证书、由模板生成 `deploy/nginx/conf.d/10-https.conf` 并 reload nginx、启动 certbot 常驻续期容器；支持 `TLS_STAGING` 测试环境与 `--force` 重签。certbot 每 12h `renew --webroot`，nginx 每 12h 平滑 reload，无需宿主机 cron、不挂载 `docker.sock`。
- **【新功能】Nginx 配置**：`deploy/nginx/conf.d/00-http.conf` 仅 80 端口（ACME HTTP-01 验证 + 301 跳 HTTPS，不依赖证书故可先启动）；`deploy/nginx/templates/10-https.conf.tmpl` 为 HTTPS 模板，含 TLSv1.2/1.3、HSTS、HTTP/2、`/metrics` 拒绝外网、超时与转发头。证书、验证文件与生成的 `10-https.conf` 加入 `.gitignore` / `.dockerignore`，不入库。
- **【运维】配套脚本与文档**：新增 `scripts/ssl-renew.sh`（手动续期）、Makefile `ssl-setup` / `ssl-renew` 目标；`deploy.sh` 在启用 tls 但未签发证书时给出提示；`.env.example`、`docs/00-配置参考.md`、`docs/02-部署指南.md`（3.1 节）、`README.md` 同步更新。

## v3.2.5 — `/healthz` 响应补换行，消除探活误判

- **【体验】`/healthz` 响应由 `ok` 改为 `ok\n`**：原响应无换行符，交互式执行 `curl http://127.0.0.1:8080/healthz` 时输出与 shell 提示符粘连在同一行，容易被误判为「无返回」。补末尾换行后输出单独成行，HTTP 状态码、响应头与 `Content-Length` 语义不变，容器健康检查与文档约定不受影响。
- `TestHealthz` 断言收紧：精确校验 body 为 `"ok\n"`，并断言 `Cache-Control: no-store` 与 `Content-Type: text/plain; charset=utf-8` 的具体值（原仅判非空）。

## v3.2.4 — 修复 token 并发惊群与嵌套 URL 泄密 + 测试体系加固

- **【安全】修复嵌套 `url.Error` 导致内层 URL 泄密**：v3.2.3 的 `sanitizeReqErr` 只脱敏最外层 `*url.Error`，而 `http.Client` 失败时常返回多层嵌套（`Get "外层": Get "内层": dial tcp ...`），内层 URL 仍完整携带 `ticket` / `access_token`。改为递归脱敏内层 `*url.Error`。该缺陷由本轮新增的 `TestValidateCASTicketNoTicketLeak` 实际捕获。
- **【并发】修复 token 失效瞬间的并发惊群**：`accessToken` 原 `force=true` 路径跳过两次 `cache.get()` 检查，`lockRefresh` 只串行化不收敛——N 个并发请求同时收到 `42001` 后各自强制刷新，实测 **20 并发 → 20 次上游 `gettoken`**（与 `token.go` 注释承诺的"最多一个 goroutine 请求上游"矛盾）。改为传递「被拒绝的 stale token」：首个 goroutine 刷新写入新 token 后，其余 goroutine 发现缓存 token 已不同于自己的 stale 即直接复用，收敛为 **1 次**上游调用。同时覆盖企业微信与企业邮两条链路。
- **【排障】消除误导性错误提示**：`wecomErrHint` 对 `40001/40014/42001` 原提示"将自动刷新重试"，但重试在返回该错误前已发生并失败，会误导运维以为系统还会重试；改为中性描述，并在 `lookupMail` / `getLoginURL` 重试失败后显式追加"已自动刷新 token 重试 1 次仍失败"。
- **【可维护】删除死代码**：`wecom.go` / `exmail.go` 的 `attempt` 循环兜底 `return`（"重试后仍失败"）不可达——`attempt=1` 时必然在循环内 return；改为在循环外汇总 `lastErr` 并按是否重试过给出准确文案。
- **测试体系加固**（覆盖率 77.7% → **81.9%**）：
  - 修复 3 个恒真/重复测试：`TestLoadConfigNoSchoolDefaults`（原断言的是自己刚注入的值，改为清空环境变量后验证 fail-fast）、`TestWecomErrHint`（原只断言非空，改为断言具体可操作关键词）、删除与 `wecom_test.go` 重复的 `TestIsTokenExpiredCodes`。
  - 补齐 `handleLogin` 主流程此前零覆盖的两个失败分支（resolve 失败、get_login_url 失败），并**首次断言 metrics 打点**（`resolveFail` / `exmailFail` / `success`），防止告警指错环节。
  - `TestLoginFlowAccountDisabled` 改为表驱动，补上注释声称但实际零覆盖的 `status=5`（退出企业）。
  - 补 `Config.summary()` 不泄露 secret 的断言、`validateCASTicket` 非 200 响应分支、CAS XML 的 XXE 防护锁定、`Cache-Control` 具体值断言。
  - `TestTokenCacheConcurrentRefresh` 改为调用**真实的** `wecomResolver.accessToken`（旧版在测试里重新实现一遍刷新逻辑并断言自己那遍实现，掩盖了上述惊群缺陷），新增 `TestAccessTokenStaleConverges` 与 `TestAccessTokenStaleRefreshesWhenCacheUnchanged`（确认收敛不等于跳过刷新）。
  - wecom / exmail 测试改用生产同款 `newHTTPClient`（原用无超时的 `http.DefaultClient`，验证的是与生产不一致的行为）。
- 修正 `main.go` 中 `errCh` 分支的过时注释（端口占用已在 `net.Listen` 处直接退出）。

## v3.2.3 — 修复网络错误日志泄密 + 构建链版本升级

- **【安全】修复上游不可达时密钥写入日志**：`gettoken` 等接口把 `corpsecret` / `access_token` 放在查询参数中，而 `net/http` 在请求失败时会把**完整 URL** 写入 `*url.Error`；此前 `getJSON` 与 `validateCASTicket` 用 `%w` 原样包装该错误，导致网络抖动或企业微信 / 企业邮不可达时，明文密钥会随 `cas validate failed` 等日志落到日志文件与采集系统。新增 `redactURL` / `sanitizeReqErr`，在包装前把查询串替换为 `xxx`，同时保留主机、路径与错误类别（超时 / 连接拒绝等）以便排障。新增回归测试 `TestGetJSONNetworkErrorNoSecret`、`TestRedactURL`、`TestSanitizeReqErr`。
- **构建链升级至维护期内版本**：`Dockerfile` 由 `golang:1.21-alpine` / `alpine:3.19`（均已 EOL）升级为 `golang:1.23-alpine` / `alpine:3.20`；GitHub Actions 与 Gitee Go 流水线的 Go 版本同步升至 `1.23`。`go.mod` 的 `go 1.21` 作为最低版本声明保持不变。
- **CI 测试启用竞态检测**：GitHub Actions 的测试步骤改为 `go test -race`，用于提前暴露 token 缓存等并发路径的数据竞争。
- **`/metrics` 方法限制**：与 `/healthz` 对齐，仅响应 `GET` / `HEAD`，其余方法返回 `405` 并带 `Allow` 头。
- **启动日志顺序修正**：改为先 `net.Listen` 绑定端口、成功后再打印「启动」与「配置摘要」，端口被占用时直接输出 `监听端口失败` 并以非零码退出，不再先打出误导性的启动成功日志。

## v3.2.2 — 修复配置校验 fail-fast 盲区 + CI 验证闭环

- **修复 `LOGIN_PATH` 无斜杠输入被静默纠正**：`loadConfig()` 在加载时即对 `LOGIN_PATH` / `CAS_LOGIN_PATH` / `CAS_VALIDATE_PATH` 调用 `normalizePath` 自动补斜杠，导致后续路径校验读到的已是规范化后的值，`LOGIN_PATH=login` 这类非法输入被静默纠正成 `/login`、绕过 fail-fast。改为校验原始环境变量值，将「校验」与「规范化」分离，恢复 fail-fast 语义。
- **CI 验证闭环**：新增 Gitee Go 流水线（`.workflow/ci.yml`，`step: build@golang` 语法），在远端完成 `gofmt` / `go vet` / `go test` / `go build` 的实测验证，抓出上述静态审查未暴露的 bug；所有单元测试通过。
- 补充 `.gitattributes`（统一 LF 换行符）与 `.gitignore`（排除 `.workbuddy/`）。

## v3.2.1 — 消除包级可变状态与启动错误处理规范化

- **API 基址改为依赖注入**：删除 `wecomAPIBase` / `exmailAPIBase` 两个包级可变全局变量，改为常量 `defaultWecomAPIBase` / `defaultExmailAPIBase`，通过 `wecomResolver.apiBase` / `exmailClient.apiBase` 字段注入。消除「将来测试加 `t.Parallel()` 会触发数据竞争」的技术债；`exmailClient` 结构体同时封装企业邮的 client / cfg / cache 依赖。
- **启动错误处理规范化**：`main.go` 中 `ListenAndServe` 失败不再在 goroutine 内 `os.Exit(1)`，改为通过 `errCh` 回传主流程，由 `select` 统一处理，保证 `defer` 清理逻辑不被跳过。
- **测试重构**：`withWecomServer` / `withExmailServer` 等基于全局变量注入的 helper 改为返回 `apiBase` 字符串，测试通过结构体字段注入 mock 地址。
- **check-env 加固**：识别 corpid 占位符 `ww_xxxxxxxxxxxx` 未被填写，实现真正的 fail-fast。

## v3.2.0 — 安全边界加固与并发刷新收敛

- **账号禁用拦截**：`handleLogin` 在换取一次性登录链接前校验账号状态，`status=2`（已禁用）/`5`（退出企业）直接兜底跳转，不再为失效账号发放登录凭据；未激活（`4`）与未知（`0`）暂不拦截，避免通讯录未回填 status 的学校误伤正常成员。
- **并发刷新 singleflight**：`tokenCache` 新增 `lockRefresh` 刷新锁，企业微信与企业邮的 `accessToken` 均在「二次 get 检查 + 串行刷新」模式下收敛并发刷新，避免 token 失效瞬间高并发请求各自刷 token 造成上游惊群与限流。
- **健康检查方法校验**：`/healthz` 仅响应 `GET` / `HEAD`，其余方法返回 `405`。
- **Prometheus 指标转义修正**：`mailcas_build_info` 的 label 输出由 `%q` 改为 `promLabel`，只做 Prometheus 认可的三类转义（`\\`、`\"`、`\n`），避免 version/commit 含特殊字符时产生不符合规范的输出。
- **CI 格式检查强制化**：gofmt 检查由「仅提示」改为未格式化即 `exit 1`，阻止格式问题进入主干。
- **测试覆盖**：新增 `TestTokenCacheConcurrentRefresh`（并发刷新只请求上游一次）、`TestLoginFlowAccountDisabled`（禁用账号拦截）、`TestHealthzMethodNotAllowed`、`TestPromLabel`。

## v3.1.0 — 企业微信映射链路实战优化（真实部署踩坑沉淀）

- **错误码可操作化**：新增 `wecomErrHint`，把企业微信常见错误码（`60020` IP 白名单、`48009` 权限、`60111` userid 不存在等）翻译成可直接照做的中文排查提示，直接写入日志，降低学校运维排查门槛。
- **secret 选型纠正**：文档与配置注释全面纠正——读取 `biz_mail` 应使用**「自建应用」secret**，而非「通讯录同步」secret（企业微信自 2022 年起已禁止通讯录同步 secret 从新增 IP 读通讯录，报 `48009`）。
- **上线前自检清单**：`docs/02-部署指南.md` 新增第 7 节「上线前自检清单」，把端口绑定（`127.0.0.1` vs `0.0.0.0`）、安全组、域名/IP 拼写、Casdoor service 登记、企业微信可信 IP 等高频坑逐项列出。
- **测试覆盖**：新增 `TestWecomErrHint`，固化关键错误码必须有可操作提示的约束。
- **安全**：`.env.test` 移除真实明文 secret，并在 `.gitignore` 中排除，避免凭据泄露。

## v3.0.0 — 面向任意学校交付的重设计版本

- **代码健壮性与安全加固**：
  - 新增 panic 恢复中间件（`recoverMiddleware`），单个请求异常不再拖垮进程；
  - 修复 `LOGIN_PATH="/"` 时的路由丢失问题，根路径与登录入口统一处理；
  - 新增 `LOGIN_PATH` 与内建端点（`/healthz`、`/metrics`）的冲突校验；
  - CAS XML 改用 `xml.Decoder` 严格模式解析，并显式说明 Go 标准库对 XXE 的天然免疫；
  - URL 校验改用 `url.Parse`，彻底拒绝 `http://` 这类残缺值；
  - `healthz` 响应补充 `Cache-Control: no-store`。
- **部署与工程规范**：
  - `docker-compose.yml` healthcheck 明确使用 busybox 自带的 `wget`，避免额外依赖；
  - `Makefile` 的 `run` 目标增加 `.env` 存在性检查；
  - `.gitignore` / `.dockerignore` 规范化。
- **文档重写（通用化）**：
  - 去除所有特定学校（华南农大 / NFU）与旧 PHP 系统专属内容；
  - 新增 `docs/03-接入验收清单.md`，替换原「旧服务器切换方案」，面向新学校接入；
  - README、配置参考、开发指南、部署指南、运维排障统一为通用表述。

## v2.2.0 — 定位收敛为单校独立部署 + 轻量化与可观测性优化

- **部署形态收敛**：明确定位为「每校下载项目、在自己服务器用 docker compose 单实例部署」，不实现多校共用服务器。
- **安全加固**：只读根文件系统、tmpfs、cap_drop、no-new-privileges、非 root 运行。
- **可观测性**：构建版本注入、`mailcas_build_info` 指标。

## v2.1.0 — 生产就绪加固与可观测性

- **安全加固**：302 统一加 `Cache-Control: no-store`，脱敏配置摘要。
- **可观测性**：新增 `/metrics`。

## v2.0.0 — 通用化与工程规范化

- **去硬编码**：移除学校专属默认值，全部配置驱动。
- **可插拔映射**：`MailResolver` 接口与工厂。
- **单元测试**：配置、CAS、映射、企业邮、完整链路测试。

## v1.0.0 — 初版

- 用 Go 标准库实现 CAS 2.0 登录、企业微信通讯录取 `biz_mail`、腾讯企业邮 `get_login_url`、302 跳转、token 缓存、健康检查与 Docker 部署。
