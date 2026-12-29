# 演进路线

本项目定位是**配置驱动的 CAS → 企业邮单点登录网关**，核心主张是「一校一份、零代码接入」。
本文件说明已落地能力、当前架构的扩展点，以及规划中的方向，供贡献者判断「往哪使劲」。

> 本文件是扩展方向的**唯一入库文档**。实现前建议先读 `docs/01-开发指南.md`「三层扩展点速查」。

---

## 一、架构现状：三层可插拔

```
① 认证层 Authentication   ② 来源层 Source       ③ 目标层 Target
┌─────────────────┐      ┌────────────────┐    ┌────────────────┐
│ Authenticator    │ ─uid─▶│ MailResolver    │ ─mail▶│ LoginTarget     │
│ cas（已实现）     │      │ cas 属性（固定） │    │ tencent / netease│
└─────────────────┘      └────────────────┘    └────────────────┘
```

三层各有接口与工厂，认证层与目标层通过配置项切换，新增实现**不需要改动 `handler.go` 主流程**：

| 层 | 接口 | 配置项 | 契约测试 |
| --- | --- | --- | --- |
| 认证层 | `Authenticator` | `AUTH_PROVIDER` | — |
| 来源层 | `MailResolver` | 固定 CAS 属性直取（`CAS_MAIL_ATTRIBUTE`） | `runMailResolverContract` |
| 目标层 | `LoginTarget` | `MAIL_TARGET` | `runLoginTargetContract` |

> **v3.9.0 起来源层固定为 CAS 3.0 属性直取**：企业微信通讯录路线已彻底移除（敏感字段 `biz_mail` 在新老应用均不可服务端静默读取，实测不可行）。`MailResolver` 接口与契约测试保留，便于未来扩展 LDAP/AD 等来源；届时需重新引入来源层选择配置与工厂分支。

新增实现的步骤：实现接口 → 注册工厂 → 放宽 `config.go` 白名单 → 跑契约测试。
详见 `docs/01-开发指南.md`「三层扩展点速查」。

---

## 二、已完成

### 稳定性与防护

- [x] `/login` 按 IP 令牌桶限流（默认 20 rps / burst 100），防恶意刷票
- [x] 启动时预热 token 缓存，消除重启后首个请求的冷启动惊群
- [x] token 缓存 singleflight 收敛（并发只打 1 次上游 gettoken）
- [x] 完整脱敏链路：密钥、票据、一次性登录链接均不入日志
- [x] 容器加固：只读根文件系统、非 root、`cap_drop: ALL`、`no-new-privileges`

### 可观测性

- [x] `/healthz` 存活探活 + `/readyz` 深度就绪探测（认证 / 目标两类上游）
- [x] `/metrics` Prometheus 指标，含耗时 histogram（可看 P50/P90/P99）
- [x] 构建版本注入（`mailcas_build_info`）、JSON 结构化日志、优雅退出
- [x] 独立审计日志（`AUDIT_LOG_PATH`，JSON Lines 追加写、严格脱敏，v3.9.0）
- [x] 部署前自检 CLI（`--check-config` / `make check-config`，不起服务校验配置并试连上游，v3.9.0）

### 架构

- [x] `Identity` 中立化：来源层不再依赖 CAS 协议类型
- [x] 抽象 `Authenticator` / `LoginTarget` 接口，补齐三层扩展点
- [x] 接口契约测试，第三方实现可自证合规
- [x] 来源层固定 CAS 3.0 属性直取邮箱，彻底移除企业微信通讯录路线（v3.9.0）
- [x] 目标层实现网易企业邮箱（`neteaseExmailClient`，`MAIL_TARGET=netease`，见下方 P1）

### 交付

- [x] 打 tag 自动发布多平台预编译二进制与离线部署包（linux/darwin/windows，amd64/arm64）
- [x] `make dist` 本地生成离线包
- [x] 一键 HTTPS（Nginx + Certbot 自动续期）

---

## 三、规划中（按优先级）

### P1：目标层扩展 — 网易企业邮箱 ✅ 已实现并完成联调（v3.8.0 / v3.8.1）

已新增 `netease_exmail.go`（`neteaseExmailClient`），配置 `MAIL_TARGET=netease` 即可启用。
机制为「换签名 + 拼 URL」三步（依据《网易企业邮箱对外开放平台技术白皮书 V1.17》）：

1. `POST /api/pub/token/ssoAuthToken`（入参 `appId` + `authCode` + `orgOpenId`）
   → 换取 `ssoAuthToken`（复用 `tokenCache`，skew + singleflight）
2. `POST /api/sso/ssoSign`（请求头 `qiye-sso-auth-token`，入参 `accountName` + `domain`）
   → 返回 `sign` + `endpoint`
3. 拼免密登录 URL：`{endpoint}?sso_token={sign}&account_name={前缀}&domain={域名}`
   （`sign` 一次性、短时有效，**不得缓存复用**）

适配要点（均已落地）：

- **邮箱需拆分**：腾讯传完整邮箱，网易要 `accountName`（前缀）+ `domain`，用
  `strings.SplitN(mail, "@", 2)` 在 client 内部完成，对主流程透明。
- **`endpoint` 动态下发**：以接口返回值为准，纯主机名自动补 `https://`，**不硬编码**；
  主流程仍做 `TARGET_URL_ALLOW_HOSTS` 白名单校验。
- **命名**：`neteaseExmailClient`、配置 `NETEASE_*`，用网易官方英文名 NetEase，
  不使用拼音 `wangyi`。
- **邮箱来源**：由 CAS 3.0 属性直接释放（`CAS_MAIL_ATTRIBUTE`），腾讯与网易两套目标层共用同一来源层。
- **可观测性**：实现 `targetProber`，`/readyz` 与启动预热自动探测 `ssoAuthToken`（探测项 `netease`）。

联调结论（真实环境已验证通过）：

- `NETEASE_APP_ID` / `NETEASE_ORG_OPEN_ID` / `NETEASE_AUTH_CODE` 三件套就绪即可启用；
- `ssoAuthTokenExpiredTime` 以 JSON 字符串返回，v3.8.1 已用 `flexibleInt64` 兼容；
- `ssoSign` 返回的 `endpoint` 域名填入 `TARGET_URL_ALLOW_HOSTS`；
- 详见 `docs/00-配置参考.md`「网易企业邮箱接入」。

### P2：来源层扩展 — LDAP / AD

**状态**：`MailResolver` 接口已就绪，但 v3.9.0 起来源层固定为 CAS 属性直取，接入 LDAP 需同时恢复来源层选择能力（重新引入配置项与工厂分支）。

高校与企业常用 OpenLDAP / 微软 AD 作目录服务。加一个 `ldapResolver` 即可接入。

需要留意四点：

1. LDAP 是长连接，需自建连接池（现有 `http.Client` 自带连接池，LDAP 需自己管）
2. **首次引入第三方依赖** `go-ldap/ldap`，会打破「纯标准库」特征——需明确接受这一取舍
3. 搜索过滤器必须用 `ldap.EscapeFilter` 转义，防 LDAP 注入
4. `LDAP_BIND_PASSWORD` 须纳入现有日志脱敏链路

### P3：认证层扩展 — OIDC / SAML

**状态**：接口已就绪，工作量与风险差异大。

- **OIDC**：工作量中等、风险低、生态成熟，**优先考虑**。若前置已有认证网关，
  用 Header 透传（`headerAuthenticator`）即可收工，无需实现完整协议。
- **SAML**：工作量大、风险中高。XML 签名校验（XMLDSig）、绑定方式适配、
  元数据与证书管理都是易错点，除非对接方明确要求，否则不优先。
- **配套改造**：`readyz.go` 的 `checkCASReady` 目前直接用 CAS 配置构造探测 URL，
  仅适用于 CAS 实现。接入新协议时需把「认证中心可达性探测」下沉为
  `Authenticator` 的可选接口（类似目标层的 `targetProber`），避免在就绪探测里硬编码协议细节。

### P4：运维与规模化

- [x] 审计日志：`AUDIT_LOG_PATH` 独立 JSON Lines 输出、严格脱敏（v3.9.0）
- [x] 配置校验 CLI：`mailcas-go --check-config` / `make check-config` 在不起服务的情况下校验配置并试连上游（v3.9.0）
- [ ] OpenTelemetry 追踪：跨上游调用的 trace，便于定位「慢在哪一环」
- [ ] K8s manifest / Helm chart：服务多校时降低批量部署成本

---

## 四、明确不做

为保持「小而精、零依赖、一校一份」的定位，以下方向**不建议**引入主干：

- **多租户单实例服务多校**：当前「一校一实例」是正确的隔离选择，改多租户会显著增加复杂度与故障面。
- **配置文件（YAML/TOML）替代环境变量**：三层都扩展后变量会变多，但引入配置解析依赖会打破「零依赖」卖点。倾向于保持环境变量 + 分组命名规范化。
- **Go plugin / WASM 动态插件**：破坏单二进制与离线部署优势，编译期注册（当前做法）已足够。
- **用 LDAP 替代 CAS 做认证**：LDAP 做认证涉及密码托管与传输安全，复杂度远高于现有 CAS 方案。
- **数据库 / Redis 依赖**：会破坏无状态与零依赖特征；当前内存缓存对单实例部署已足够。
- **企业微信通讯录作为邮箱来源**：2022-06-20 起新建自建应用 / 代开发应用调用 `user/get` 不再返回 `biz_mail` 等敏感字段，且获取敏感字段须成员本人 OAuth2 `snsapi_privateinfo` 手工授权，与服务侧按工号静默换邮箱模型冲突；实测新老应用均不可用，v3.9.0 已彻底移除，邮箱统一由 CAS 3.0 属性提供。

---

## 五、参与贡献

- 扩展点实现请附带契约测试（`contract_test.go`）
- 新增配置项须同步更新 `docs/00-配置参考.md` 与 `.env.example`
- 涉及密钥的改动请确认脱敏链路覆盖（参考 `sanitizeReqErr` / `redactURL`）
- 提交前跑 `go vet ./...`、`go test -race ./...`、`gofmt -l .`
