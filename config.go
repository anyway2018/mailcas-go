package main

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config 保存服务运行所需的全部配置，均来自环境变量。
// 设计原则：代码里不含任何学校专属默认值，学校差异全部通过配置注入；
// 敏感凭据不写入代码、不写入日志，仅通过环境变量或 .env 注入。
type Config struct {
	SchoolName string // 学校标识，仅用于日志区分（可选，例如 "example"）

	ListenAddr    string // HTTP 监听地址，如 ":8080"
	PublicBaseURL string // 本服务对外基址，如 https://mailcas.example.edu.cn（构造 CAS service 用）
	LoginPath     string // 本服务登录/回调路由，同时作为 CAS service URL 的路径后缀，如 "/login"

	CASBaseURL      string // CAS 认证中心基址，如 https://auth.example.edu.cn
	CASLoginPath    string // CAS 登录路径，如 "/login" 或 "/cas/login"
	CASValidatePath string // CAS 票据校验路径，如 "/serviceValidate" 或 "/cas/serviceValidate"

	MailResolver string // 身份->邮箱映射来源，支持 "wecom"（企业微信通讯录）与 "cas"（CAS 属性直取）

	MailTarget string // 登录目标，支持 "tencent"（腾讯企业邮）与 "netease"（网易企业邮箱）

	AuthProvider string // 身份认证协议，支持 "cas"；预留 oidc / saml

	CASMailAttributes []string // cas 模式下候选邮箱属性名，按优先级尝试（大小写不敏感）

	WecomCorpID         string // 企业微信 corpid（仅 wecom 模式需要）
	WecomSecret         string // 企业微信 secret（仅 wecom 模式需要，建议用「自建应用」secret）
	WecomUserIDTemplate string // 工号到企业微信 userid 的模板，'{uid}' 代表 CAS 工号
	WecomMailField      string // 从通讯录成员取哪个邮箱字段：biz_mail / email

	ExmailCorpID string // 腾讯企业邮 corpid（仅 MAIL_TARGET=tencent 需要）
	ExmailSecret string // 企业邮 login_secret（用于 get_login_url，仅 MAIL_TARGET=tencent 需要）

	NeteaseAppID     string // 网易开放平台 appId（仅 MAIL_TARGET=netease 需要）
	NeteaseAuthCode  string // 网易开放平台 authCode（仅 MAIL_TARGET=netease 需要）
	NeteaseOrgOpenID string // 网易开放平台 orgOpenId（仅 MAIL_TARGET=netease 需要）
	NeteaseAPIBase   string // 网易开放平台 API 基址，空值用默认 defaultNeteaseAPIBase

	FallbackURL    string        // 任何环节失败时的兜底跳转地址
	HTTPTimeout    time.Duration // 单次上游 HTTP 请求超时
	TokenCacheSkew time.Duration // token 提前过期时间，避免临界失效
	LogLevel       string        // debug / info / warn / error

	RateLimitRPS    int // /login 每 IP 限流平均速率（令牌/秒），0 表示不限流
	RateLimitBurst  int // /login 每 IP 限流桶容量（允许的突发量）
	RateLimitMaxIPs int // 限流器最多跟踪的 IP 数，超出后淘汰最久未访问的桶（保护内存）

	// TrustProxy 表示本服务是否部署在可信反向代理（如 Nginx）之后。
	// 默认 false：完全不读取 X-Forwarded-For / X-Real-Ip，只用 RemoteAddr，
	// 避免客户端伪造请求头绕过限流（详见 ratelimit.go clientIP）。
	// 仅当确认前置代理会覆盖式写入 XFF（而非追加客户端自带值）时才设为 true。
	TrustProxy bool

	// ReadyCacheTTL 是 /readyz 探测结果的缓存时长，避免高频探测反复打上游。
	ReadyCacheTTL time.Duration

	// TargetURLAllowHosts 是登录目标返回的一次性链接的域名白名单（支持后缀匹配）。
	// 为空时只做「绝对 http(s) URL + 非空主机」的基本校验，并在启动时告警。
	TargetURLAllowHosts []string
}

// serviceURL 返回注册给 CAS 的服务地址。
// 固定为 PUBLIC_BASE_URL + LOGIN_PATH，保证 login 跳转与 serviceValidate 校验
// 使用完全一致的 service 参数（CAS 协议要求二者严格相等）。
func (c *Config) serviceURL() string {
	return c.PublicBaseURL + c.LoginPath
}

// casLoginRedirect 返回将浏览器重定向到 CAS 登录页的 URL。
func (c *Config) casLoginRedirect() string {
	return c.CASBaseURL + c.CASLoginPath + "?service=" + url.QueryEscape(c.serviceURL())
}

// loadConfig 从环境变量加载并校验全部配置。
// 任何必填项缺失或非法值都会返回错误，调用方据此 fail fast 拒绝启动。
func loadConfig() (*Config, error) {
	cfg := &Config{
		SchoolName:          getEnv("SCHOOL_NAME", ""),
		ListenAddr:          getEnv("LISTEN_ADDR", ":8080"),
		PublicBaseURL:       strings.TrimRight(getEnv("PUBLIC_BASE_URL", ""), "/"),
		LoginPath:           normalizePath(getEnv("LOGIN_PATH", "/login")),
		CASBaseURL:          strings.TrimRight(getEnv("CAS_BASE_URL", ""), "/"),
		CASLoginPath:        normalizePath(getEnv("CAS_LOGIN_PATH", "/login")),
		CASValidatePath:     normalizePath(getEnv("CAS_VALIDATE_PATH", "/serviceValidate")),
		MailResolver:        strings.ToLower(getEnv("MAIL_RESOLVER", "wecom")),
		MailTarget:          strings.ToLower(getEnv("MAIL_TARGET", "tencent")),
		AuthProvider:        strings.ToLower(getEnv("AUTH_PROVIDER", "cas")),
		CASMailAttributes:   parseAttrList(getEnv("CAS_MAIL_ATTRIBUTE", "email,mail")),
		WecomCorpID:         getEnv("WXWORK_CORPID", ""),
		WecomSecret:         getEnv("WXWORK_CONTACT_SECRET", ""),
		WecomUserIDTemplate: getEnv("WXWORK_USERID_TEMPLATE", "{uid}"),
		WecomMailField:      strings.ToLower(getEnv("WXWORK_MAIL_FIELD", "biz_mail")),
		ExmailCorpID:        getEnv("EXMAIL_CORPID", ""),
		ExmailSecret:        getEnv("EXMAIL_LOGIN_SECRET", ""),
		NeteaseAppID:        getEnv("NETEASE_APP_ID", ""),
		NeteaseAuthCode:     getEnv("NETEASE_AUTH_CODE", ""),
		NeteaseOrgOpenID:    getEnv("NETEASE_ORG_OPEN_ID", ""),
		NeteaseAPIBase:      strings.TrimRight(getEnv("NETEASE_API_BASE", ""), "/"),
		FallbackURL:         getEnv("FALLBACK_URL", ""),
		LogLevel:            strings.ToLower(getEnv("LOG_LEVEL", "info")),
	}

	// 数值项解析
	skewSec, err := strconv.Atoi(getEnv("TOKEN_CACHE_SKEW_SEC", "200"))
	if err != nil || skewSec < 0 {
		return nil, fmt.Errorf("TOKEN_CACHE_SKEW_SEC 必须是非负整数")
	}
	cfg.TokenCacheSkew = time.Duration(skewSec) * time.Second

	timeoutSec, err := strconv.Atoi(getEnv("HTTP_TIMEOUT_SEC", "10"))
	if err != nil || timeoutSec <= 0 {
		return nil, fmt.Errorf("HTTP_TIMEOUT_SEC 必须是正整数")
	}
	cfg.HTTPTimeout = time.Duration(timeoutSec) * time.Second

	// 限流配置：0 表示关闭该维度的限制
	cfg.RateLimitRPS = parseNonNegativeInt("RATE_LIMIT_RPS", getEnv("RATE_LIMIT_RPS", "20"))
	cfg.RateLimitBurst = parseNonNegativeInt("RATE_LIMIT_BURST", getEnv("RATE_LIMIT_BURST", "100"))
	cfg.RateLimitMaxIPs = parseNonNegativeInt("RATE_LIMIT_MAX_IPS", getEnv("RATE_LIMIT_MAX_IPS", "10000"))
	// RPS 与 burst 需同时开启或同时关闭，避免只设一个导致语义混乱
	if (cfg.RateLimitRPS == 0) != (cfg.RateLimitBurst == 0) {
		return nil, fmt.Errorf("RATE_LIMIT_RPS 与 RATE_LIMIT_BURST 必须同时为 0（关闭限流）或同时为正数")
	}
	if cfg.RateLimitRPS > 0 && cfg.RateLimitMaxIPs <= 0 {
		return nil, fmt.Errorf("RATE_LIMIT_MAX_IPS 必须为正整数")
	}

	// 是否信任前置代理写入的转发头（默认不信任，只用 RemoteAddr）
	trustProxy, err := parseBool("TRUST_PROXY", getEnv("TRUST_PROXY", "false"))
	if err != nil {
		return nil, err
	}
	cfg.TrustProxy = trustProxy

	// /readyz 结果缓存时长：0 表示不缓存（每次探测都真实打上游）
	readyCacheSec, err := strconv.Atoi(getEnv("READYZ_CACHE_SEC", "5"))
	if err != nil || readyCacheSec < 0 {
		return nil, fmt.Errorf("READYZ_CACHE_SEC 必须是非负整数")
	}
	cfg.ReadyCacheTTL = time.Duration(readyCacheSec) * time.Second

	// 登录目标链接域名白名单（逗号分隔，支持后缀匹配，如 exmail.qq.com）
	cfg.TargetURLAllowHosts = parseAttrList(getEnv("TARGET_URL_ALLOW_HOSTS", ""))
	for _, h := range cfg.TargetURLAllowHosts {
		if strings.ContainsAny(h, "/:@ \t") {
			return nil, fmt.Errorf("TARGET_URL_ALLOW_HOSTS 只能填域名（不含协议、端口与路径），非法项：%q", h)
		}
	}

	// 登录目标与认证协议白名单校验（先于必填项校验，避免非法目标被误报为缺少凭据）
	switch cfg.MailTarget {
	case "tencent", "netease":
	default:
		return nil, fmt.Errorf("不支持的 MAIL_TARGET=%q，仅支持 tencent / netease", cfg.MailTarget)
	}
	switch cfg.AuthProvider {
	case "cas":
	default:
		return nil, fmt.Errorf("不支持的 AUTH_PROVIDER=%q，目前仅支持 cas（OIDC / SAML 扩展分析见 ROADMAP.md）", cfg.AuthProvider)
	}

	// 必填项校验：缺失则启动失败（fail fast），避免带着空密钥或误连默认学校上线。
	// 凭据按「映射来源」与「登录目标」分支要求：
	//   - 企业微信密钥仅在 MAIL_RESOLVER=wecom 时必填；cas 模式由 CAS 属性直接提供邮箱；
	//   - 腾讯企业邮密钥仅在 MAIL_TARGET=tencent 时必填；
	//   - 网易开放平台三件套仅在 MAIL_TARGET=netease 时必填。
	required := map[string]string{
		"PUBLIC_BASE_URL": cfg.PublicBaseURL,
		"CAS_BASE_URL":    cfg.CASBaseURL,
		"FALLBACK_URL":    cfg.FallbackURL,
	}
	if cfg.MailResolver == "wecom" {
		required["WXWORK_CORPID"] = cfg.WecomCorpID
		required["WXWORK_CONTACT_SECRET"] = cfg.WecomSecret
	}
	switch cfg.MailTarget {
	case "tencent":
		required["EXMAIL_CORPID"] = cfg.ExmailCorpID
		required["EXMAIL_LOGIN_SECRET"] = cfg.ExmailSecret
	case "netease":
		required["NETEASE_APP_ID"] = cfg.NeteaseAppID
		required["NETEASE_AUTH_CODE"] = cfg.NeteaseAuthCode
		required["NETEASE_ORG_OPEN_ID"] = cfg.NeteaseOrgOpenID
	}
	for name, val := range required {
		if val == "" {
			return nil, fmt.Errorf("缺少必填环境变量 %s", name)
		}
	}

	// URL 格式校验：必须是可解析的绝对 http/https URL
	urlFields := map[string]string{
		"PUBLIC_BASE_URL": cfg.PublicBaseURL,
		"CAS_BASE_URL":    cfg.CASBaseURL,
		"FALLBACK_URL":    cfg.FallbackURL,
	}
	if cfg.NeteaseAPIBase != "" {
		urlFields["NETEASE_API_BASE"] = cfg.NeteaseAPIBase
	}
	for name, val := range urlFields {
		if err := validateHTTPURL(name, val); err != nil {
			return nil, err
		}
	}

	// 路径校验：三个路径项必须以 / 开头。
	// 注意：loadConfig 顶部已对它们做过 normalizePath（会自动补斜杠），
	// 因此这里必须校验「原始环境变量值」而非规范化后的值，否则像
	// LOGIN_PATH=login 这样的非法输入会被静默纠正成 /login，绕过 fail-fast。
	for name, val := range map[string]string{
		"LOGIN_PATH":        getEnv("LOGIN_PATH", "/login"),
		"CAS_LOGIN_PATH":    getEnv("CAS_LOGIN_PATH", "/login"),
		"CAS_VALIDATE_PATH": getEnv("CAS_VALIDATE_PATH", "/serviceValidate"),
	} {
		if !strings.HasPrefix(val, "/") {
			return nil, fmt.Errorf("%s 必须以 / 开头", name)
		}
	}

	// LOGIN_PATH 不能与内建端点冲突
	if cfg.LoginPath == "/healthz" || cfg.LoginPath == "/readyz" || cfg.LoginPath == "/metrics" {
		return nil, fmt.Errorf("LOGIN_PATH 不能为内建端点 %s", cfg.LoginPath)
	}

	// 映射来源与字段白名单校验
	switch cfg.MailResolver {
	case "wecom":
		if cfg.WecomMailField != "biz_mail" && cfg.WecomMailField != "email" {
			return nil, fmt.Errorf("不支持的 WXWORK_MAIL_FIELD=%q，仅支持 biz_mail / email", cfg.WecomMailField)
		}
		if !strings.Contains(cfg.WecomUserIDTemplate, "{uid}") {
			return nil, fmt.Errorf("WXWORK_USERID_TEMPLATE 必须包含占位符 {uid}")
		}
	case "cas":
		if len(cfg.CASMailAttributes) == 0 {
			return nil, fmt.Errorf("CAS_MAIL_ATTRIBUTE 不能为空，请指定 CAS 中承载邮箱的属性名（如 email）")
		}
	default:
		return nil, fmt.Errorf("不支持的 MAIL_RESOLVER=%q，仅支持 wecom / cas", cfg.MailResolver)
	}
	if !isValidLogLevel(cfg.LogLevel) {
		return nil, fmt.Errorf("不支持的 LOG_LEVEL=%q", cfg.LogLevel)
	}

	return cfg, nil
}

// parseAttrList 解析逗号分隔的 CAS 属性名候选列表，去空白、去空项、去重（保留顺序）。
func parseAttrList(s string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(s, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, name)
	}
	return out
}

// validateHTTPURL 校验 URL 必须是 http/https 绝对地址，且主机名非空。
// 相比仅检查前缀，这里用 url.Parse 彻底拒绝 "http://" 这类残缺值。
func validateHTTPURL(name, val string) error {
	u, err := url.Parse(val)
	if err != nil {
		return fmt.Errorf("%s 不是合法的 URL: %v", name, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s 必须以 http:// 或 https:// 开头", name)
	}
	if u.Host == "" {
		return fmt.Errorf("%s 缺少主机名", name)
	}
	return nil
}

// parseNonNegativeInt 解析非负整数配置项，非法值返回 0（调用方据此关闭或报错）。
// 相比在 loadConfig 中逐个 strconv.Atoi + 判错，这里统一收敛，非法时回退为 0。
func parseNonNegativeInt(name, val string) int {
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// parseBool 解析布尔配置项，仅接受 true/false/1/0/yes/no（大小写不敏感）。
// 非法值直接报错而非静默回退默认值——安全相关开关一旦被静默忽略，
// 运维会以为已生效，实则仍处于不安全状态。
func parseBool(name, val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s 必须是布尔值（true/false/1/0/yes/no），实际为 %q", name, val)
	}
}

// isValidLogLevel 判断日志级别是否在允许范围内。
func isValidLogLevel(lv string) bool {
	switch lv {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}

// normalizePath 保证路径以 / 开头，并去掉尾部斜杠（根路径 "/" 除外）。
func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

// summary 返回脱敏后的关键配置摘要，供启动日志核对"是否填对了学校"。
// 绝不输出任何 secret，corpid 仅显示前后各 4 位。
func (c *Config) summary() []any {
	fields := []any{
		"school", c.SchoolName,
		"service_url", c.serviceURL(),
		"auth_provider", c.AuthProvider,
		"cas_login", c.CASBaseURL + c.CASLoginPath,
		"cas_validate", c.CASBaseURL + c.CASValidatePath,
		"resolver", c.MailResolver,
		"mail_target", c.MailTarget,
		"fallback_url", c.FallbackURL,
		"http_timeout", c.HTTPTimeout.String(),
		"token_cache_skew", c.TokenCacheSkew.String(),
		"log_level", c.LogLevel,
	}
	if c.RateLimitRPS > 0 {
		fields = append(fields, "rate_limit", fmt.Sprintf("%d rps / burst %d", c.RateLimitRPS, c.RateLimitBurst))
	} else {
		fields = append(fields, "rate_limit", "off")
	}
	fields = append(fields,
		"trust_proxy", c.TrustProxy,
		"readyz_cache", c.ReadyCacheTTL.String(),
	)
	if len(c.TargetURLAllowHosts) > 0 {
		fields = append(fields, "target_url_allow_hosts", strings.Join(c.TargetURLAllowHosts, ","))
	}
	// 目标侧凭据仅输出脱敏后的应用标识，绝不输出 secret / authCode
	switch c.MailTarget {
	case "netease":
		fields = append(fields,
			"netease_app_id", maskID(c.NeteaseAppID),
			"netease_org_open_id", maskID(c.NeteaseOrgOpenID),
		)
		if c.NeteaseAPIBase != "" {
			fields = append(fields, "netease_api_base", c.NeteaseAPIBase)
		}
	default: // tencent 或空（兜底）
		fields = append(fields, "exmail_corpid", maskID(c.ExmailCorpID))
	}
	if c.MailResolver == "cas" {
		fields = append(fields, "cas_mail_attribute", strings.Join(c.CASMailAttributes, ","))
	} else {
		fields = append(fields,
			"userid_template", c.WecomUserIDTemplate,
			"mail_field", c.WecomMailField,
			"wxwork_corpid", maskID(c.WecomCorpID),
		)
	}
	return fields
}

// maskID 对 corpid 做脱敏，仅保留前后各 4 位，避免完整标识出现在日志中。
func maskID(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// startupWarnings 返回启动时需要提示运维的安全/配置风险（不阻断启动）。
//
// 设计原则：这些都不是「配置错误」（否则应 fail fast），而是「可运行但不推荐」
// 的状态——例如内网测试用 HTTP、尚未配置登录链接域名白名单。启动时明确告警，
// 避免运维在毫无察觉的情况下长期运行在弱安全姿态上。
func (c *Config) startupWarnings() []string {
	var warns []string
	if strings.HasPrefix(c.PublicBaseURL, "http://") {
		warns = append(warns, "PUBLIC_BASE_URL 使用 http://：CAS 票据（ST）将以明文在浏览器与本服务之间传输，"+
			"生产环境请改为 https://（仅内网测试可忽略）")
	}
	if strings.HasPrefix(c.CASBaseURL, "http://") {
		warns = append(warns, "CAS_BASE_URL 使用 http://：票据校验请求与 ST 将以明文传输，生产环境请改为 https://")
	}
	if strings.HasPrefix(c.FallbackURL, "http://") {
		warns = append(warns, "FALLBACK_URL 使用 http://：兜底跳转为明文，建议改为 https://")
	}
	if c.MailTarget == "netease" && strings.HasPrefix(c.NeteaseAPIBase, "http://") {
		warns = append(warns, "NETEASE_API_BASE 使用 http://：网易 ssoAuthToken / ssoSign 请求与辅助凭证将以明文传输")
	}
	if len(c.TargetURLAllowHosts) == 0 {
		warns = append(warns, "未配置 TARGET_URL_ALLOW_HOSTS：登录目标返回的 login_url 只做基本 URL 校验，"+
			"未做域名白名单限制；建议按本校企业邮域名配置以防上游被劫持时发生开放重定向"+
			"（网易模式下 endpoint 由 ssoSign 动态下发，请先把实际返回的入口域名加入白名单）")
	}
	if c.RateLimitRPS == 0 {
		warns = append(warns, "已关闭应用层限流（RATE_LIMIT_RPS=0）：请确认已由前置 Nginx 或网络层提供等效防护")
	}
	return warns
}

func getEnv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return def
}
