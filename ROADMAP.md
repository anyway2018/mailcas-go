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
| 认证层 | `Authenticator` | `AUTH_PROVIDER`（`authProviders` 注册表） | — |
| 来源层 | `MailResolver` | 认证属性直取（`MAIL_ATTRIBUTE`） | `runMailResolverContract` |
| 目标层 | `LoginTarget` | `MAIL_TARGET` | `runLoginTargetContract` |

> **v3.9.0 起来源层固定为 CAS 3.0 属性直取**：企业微信通讯录路线已彻底移除（敏感字段 `biz_mail` 在新老应用均不可服务端静默读取，实测不可行）。`MailResolver` 接口与契约测试保留，便于未来扩展 LDAP/AD 等来源；届时需重新引入来源层选择配置与工厂分支。
>
> **v3.9.1 起来源层与认证层协议解耦**：`attrResolver` 只认 `Identity.Attributes`，认证层探测下沉为 `authProber` 可选接口、`AUTH_PROVIDER` 由注册表驱动，新增认证协议不再需要改动就绪探测或配置白名单（见「二、企业侧兼容」第 0 步）。

新增实现的步骤：实现接口 → 注册工厂 → 放宽 `config.go` 白名单 → 跑契约测试。
详见 `docs/01-开发指南.md`「三层扩展点速查」。

---

## 二、企业侧兼容：背景与建议迭代顺序

### 背景：CAS 与 AD/LDAP 不是同一层

AD/LDAP 是**目录与账号底座**（存账号、组织、邮箱，校验账号密码），CAS 是
**浏览器 SSO 协议**，两者是上下游关系而非竞品——CAS Server 自身往往调用 LDAP/AD
校验密码。真正与 CAS 并列竞争的是 SAML 2.0 / OIDC。

- **企业侧**：AD 几乎是具规模企业的事实身份底座，但它不讲 SAML/OIDC；浏览器 SSO
  由 Entra ID / AD FS / Okta / Keycloak 等 IdP 承担，主流协议为 SAML 2.0 + OIDC，
  **CAS 基本缺席**。
- **高校侧**：国内统一身份认证大量基于 CAS 二次开发，CAS 3.0 `/p3/serviceValidate`
  释放工号/姓名/邮箱属性是标配，与本项目 `MAIL_ATTRIBUTE` 完全对口。

> 定性结论（行业技术文章与厂商资料的共识，非严格第三方统计）：「企业 SSO 用
> SAML/OIDC、高校用 CAS、AD/LDAP 是底座」各来源高度一致。

**对项目的结论**：面向高校选 CAS 是对的；要兼容企业侧，门槛不在目标层或来源层，
而在**认证层**——企业 IdP 说的是 OIDC/SAML，不是 CAS。好消息是
`Identity{UID, Attributes}` 已中立化、来源层本质是「从属性集合里找含 `@` 的值」，
因此只要新认证实现把 claims / 断言属性填进 `Identity.Attributes`，
`attrResolver` 与目标层**零改动**即可复用。企业微信 `biz_mail` 路线走不通，
本质也是同一道理：企业侧身份/邮箱的权威源在 AD + IdP，而非通讯录敏感字段。

### 建议迭代顺序（按 ROI / 风险排序）

| 顺序 | 迭代 | 覆盖面 | 成本 / 风险 |
| --- | --- | --- | --- |
| 0 | 认证层探测下沉 + 邮箱属性配置泛化 ✅ 已完成（v3.9.1） | 地基 | 低 / 低 |
| 1 | `headerAuthenticator`（前置网关透传） | 已有 IdP/SSO 网关的企业 | 低 / 中（可信来源） |
| 2 | `oidcAuthenticator`（Authorization Code + PKCE） | 原生对接企业 IdP | 中 / 中 |
| 3 | SAML 2.0 或前置网关桥接 | 明确要求 SAML 的对接方 | 高 / 中高 |
| 4 | `ldapResolver` / AD 兜底 | IdP 不释放邮箱属性时 | 中 / 中（首个第三方依赖） |

**第 0 步：地基 ✅ 已完成（v3.9.1，零协议改动、现有 CAS 部署行为不变）**

1. `authProber` 可选接口（对标 `targetProber`）：`casAuthenticator.probeAuth` 封装
   CAS 端点探测，`readyz.go` 的 `checkAuthReady` 只做类型断言，不再硬编码协议 URL；
   `/readyz`、`--check-config`、启动预热统一复用 `readyChecks` / `checkAuthReady`。
   未实现该接口的认证实现直接判为就绪。
2. `MAIL_ATTRIBUTE` 为正式配置名（`CAS_MAIL_ATTRIBUTE` 保留兼容别名、正式名优先）；
   `Config.MailAttributes` 与 `attr_resolver.go` 的 `attrResolver` 均为协议中立命名，
   只认 `Identity.Attributes`。
3. `auth.go` 的 `authProviders` 为唯一注册表，`newAuthenticator` 与 `loadConfig`
   的 `AUTH_PROVIDER` 白名单共用；新增协议只需登记一个构造函数。

**第 1 步：`headerAuthenticator`（最低成本覆盖企业）**

企业通常已有 Entra ID / AD FS / Okta / Keycloak 或自研 SSO 网关，让网关完成协议、
本项目只信任透传的身份 Header 即可，无需实现协议栈、不引入依赖。硬性前提：

- 服务只监听回环/内网（复用 `MAILCAS_BIND_IP`，前置 Nginx 反代），Header 不可被外部直接伪造；
- 配置共享密钥或 mTLS 校验网关身份，Header 名与属性映射可配；
- 新增 Header 值纳入现有脱敏链路，实现 `credentialDetector.HasCredential` 让限流准确。

**第 2 步：`oidcAuthenticator`（原生对接，企业侧主力）**

Authorization Code + PKCE，纯标准库可实现（JWKS 拉取与缓存、ID Token 签名校验、
`iss`/`aud`/`exp`/`nonce`/`state` 校验），符合「零依赖」卖点。claims 直接映射进
`Identity.Attributes`，来源层零改动。新增 `OIDC_ISSUER` / `OIDC_CLIENT_ID` /
`OIDC_CLIENT_SECRET` / `OIDC_REDIRECT_URI` / `OIDC_SCOPES` 等配置并纳入脱敏；
`state`/`nonce` 用内存一次性存储即可（单实例无状态定位），回调地址须与
`PUBLIC_BASE_URL` 一致。做完这一步可覆盖企业侧绝大多数场景。

**第 3 步：SAML 优先桥接，不自研 XMLDSig**

XMLDSig 校验、元数据与证书轮换、绑定方式适配都是易错点。除非对接方明确要求，
更推荐由 Keycloak / AD FS 做 SAML → OIDC / Header 桥接，本项目只吃下游协议。

**第 4 步：LDAP/AD 降为条件性兜底**

企业邮箱的权威源在 IdP 断言或目录；认证层已能拿到属性时通常不需要 LDAP。
仅当 IdP 不释放邮箱属性才需要 `ldapResolver`，且会**首次引入第三方依赖**
`go-ldap/ldap`，打破纯标准库特征，故优先级低于认证层扩展。

**配套（非协议，企业侧价值上升）**：审计日志 `school` 字段泛化为中立租户标识；
HTTPS 强制与可信来源校验（Header 透传必需）；K8s/Helm 在多企业批量部署时价值上升；
`--check-config` 复用 `readyChecks`，新增协议后自动受益。**仍不做多租户单实例**。

---

## 三、已完成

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
- [x] 认证层扩展地基：`authProber` 可选接口、`MAIL_ATTRIBUTE` 泛化、`authProviders` 协议注册表（v3.9.1，见「二、企业侧兼容」第 0 步）
- [x] 目标层实现网易企业邮箱（`neteaseExmailClient`，`MAIL_TARGET=netease`，见下方 P1）

### 交付

- [x] 打 tag 自动发布多平台预编译二进制与离线部署包（linux/darwin/windows，amd64/arm64）
- [x] `make dist` 本地生成离线包
- [x] 一键 HTTPS（Nginx + Certbot 自动续期）

---

## 四、规划中（按优先级）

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
- **邮箱来源**：由 CAS 3.0 属性直接释放（`MAIL_ATTRIBUTE`），腾讯与网易两套目标层共用同一来源层。
- **可观测性**：实现 `targetProber`，`/readyz` 与启动预热自动探测 `ssoAuthToken`（探测项 `netease`）。

联调结论（真实环境已验证通过）：

- `NETEASE_APP_ID` / `NETEASE_ORG_OPEN_ID` / `NETEASE_AUTH_CODE` 三件套就绪即可启用；
- `ssoAuthTokenExpiredTime` 以 JSON 字符串返回，v3.8.1 已用 `flexibleInt64` 兼容；
- `ssoSign` 返回的 `endpoint` 域名填入 `TARGET_URL_ALLOW_HOSTS`；
- 详见 `docs/00-配置参考.md`「网易企业邮箱接入」。

### P2：认证层扩展 — 企业侧兼容主线（Header 透传 / OIDC）

**状态**：第 0 步地基已完成（v3.9.1），按「二、企业侧兼容」的第 1→2 步继续；
这是兼容企业侧的真正门槛，优先级高于来源层扩展。详见第二章。

- [x] **第 0 步地基**：`authProber` 下沉认证中心可达性探测、`MAIL_ATTRIBUTE` 泛化、
  `AUTH_PROVIDER` 注册表，零协议改动、现有 CAS 行为不变。
- [ ] **Header 透传**：工作量低、生态适配好，前置已有 IdP/SSO 网关时用
  `headerAuthenticator` 即可收工，无需实现完整协议；但必须校验可信来源。
- [ ] **OIDC**：工作量中等、风险低、生态成熟，纯标准库可实现，**企业侧主力**。
  登记 `authProviders` 后按需实现 `authProber`（discovery / JWKS 可达性）即可，
  就绪探测与自检自动复用，无需改动 `readyz.go` 或 `config.go`。
- [ ] **SAML**：工作量大、风险中高。XML 签名校验（XMLDSig）、绑定方式适配、
  元数据与证书管理都是易错点，优先由前置网关桥接，除非对接方明确要求否则不优先。

### P3：来源层扩展 — LDAP / AD（企业侧条件性兜底，优先级下调）

**状态**：`MailResolver` 接口已就绪，但 v3.9.0 起来源层固定为 CAS 属性直取，接入 LDAP 需同时恢复来源层选择能力（重新引入配置项与工厂分支）。企业侧邮箱权威源通常在 IdP 断言，认证层扩展完成后本项仅作「IdP 不释放邮箱属性」时的兜底，故排在 P2 之后。

高校与企业常用 OpenLDAP / 微软 AD 作目录服务。加一个 `ldapResolver` 即可接入。

需要留意四点：

1. LDAP 是长连接，需自建连接池（现有 `http.Client` 自带连接池，LDAP 需自己管）
2. **首次引入第三方依赖** `go-ldap/ldap`，会打破「纯标准库」特征——需明确接受这一取舍
3. 搜索过滤器必须用 `ldap.EscapeFilter` 转义，防 LDAP 注入
4. `LDAP_BIND_PASSWORD` 须纳入现有日志脱敏链路

### P4：运维与规模化

- [x] 审计日志：`AUDIT_LOG_PATH` 独立 JSON Lines 输出、严格脱敏（v3.9.0）
- [x] 配置校验 CLI：`mailcas-go --check-config` / `make check-config` 在不起服务的情况下校验配置并试连上游（v3.9.0）
- [ ] OpenTelemetry 追踪：跨上游调用的 trace，便于定位「慢在哪一环」
- [ ] K8s manifest / Helm chart：服务多校（或企业侧批量部署）时降低部署成本

---

## 五、明确不做

为保持「小而精、零依赖、一校一份」的定位，以下方向**不建议**引入主干：

- **多租户单实例服务多校**：当前「一校一实例」是正确的隔离选择，改多租户会显著增加复杂度与故障面。
- **配置文件（YAML/TOML）替代环境变量**：三层都扩展后变量会变多，但引入配置解析依赖会打破「零依赖」卖点。倾向于保持环境变量 + 分组命名规范化。
- **Go plugin / WASM 动态插件**：破坏单二进制与离线部署优势，编译期注册（当前做法）已足够。
- **用 LDAP 替代 CAS 做认证**：LDAP 做认证涉及密码托管与传输安全，复杂度远高于现有 CAS 方案；企业侧认证应由 IdP（OIDC/SAML）或前置网关承担。
- **自研 SAML XMLDSig**：签名校验、证书/元数据轮换、绑定适配易错，优先由 Keycloak / AD FS 等前置网关桥接为 OIDC 或 Header 透传，本项目只吃下游协议。
- **为兼容企业侧改成多租户单实例**：企业侧同样维持「一组织一实例」，用配置与部署形态（见 `docs/02-部署指南.md` 第 9 节同机多实例分流）解决多目标问题，而非引入租户隔离层。
- **数据库 / Redis 依赖**：会破坏无状态与零依赖特征；当前内存缓存对单实例部署已足够。
- **企业微信通讯录作为邮箱来源**：2022-06-20 起新建自建应用 / 代开发应用调用 `user/get` 不再返回 `biz_mail` 等敏感字段，且获取敏感字段须成员本人 OAuth2 `snsapi_privateinfo` 手工授权，与服务侧按工号静默换邮箱模型冲突；实测新老应用均不可用，v3.9.0 已彻底移除，邮箱统一由 CAS 3.0 属性提供。

---

## 六、参与贡献

- 扩展点实现请附带契约测试（`contract_test.go`）
- 新增配置项须同步更新 `docs/00-配置参考.md` 与 `.env.example`
- 涉及密钥的改动请确认脱敏链路覆盖（参考 `sanitizeReqErr` / `redactURL`）
- 提交前跑 `go vet ./...`、`go test -race ./...`、`gofmt -l .`
