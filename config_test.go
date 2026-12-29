package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// setValidConfig 注入一套通用（非任何真实学校）的合法必填配置，
// 并清空可选变量以避免宿主机环境变量干扰测试。
func setValidConfig(t *testing.T) {
	t.Helper()
	required := map[string]string{
		"PUBLIC_BASE_URL":       "https://mailcas.example.edu.cn",
		"CAS_BASE_URL":          "https://auth.example.edu.cn",
		"FALLBACK_URL":          "https://mail.example.edu.cn/",
		"WXWORK_CORPID":         "ww_example",
		"WXWORK_CONTACT_SECRET": "contact_secret_example",
		"EXMAIL_CORPID":         "ww_example",
		"EXMAIL_LOGIN_SECRET":   "login_secret_example",
	}
	for k, v := range required {
		t.Setenv(k, v)
	}
	for _, k := range []string{
		"SCHOOL_NAME", "LISTEN_ADDR", "LOGIN_PATH", "CAS_LOGIN_PATH",
		"CAS_VALIDATE_PATH", "MAIL_RESOLVER", "MAIL_TARGET", "WXWORK_USERID_TEMPLATE",
		"WXWORK_MAIL_FIELD", "HTTP_TIMEOUT_SEC", "TOKEN_CACHE_SKEW_SEC", "LOG_LEVEL",
		"TRUST_PROXY", "READYZ_CACHE_SEC", "TARGET_URL_ALLOW_HOSTS",
		"NETEASE_APP_ID", "NETEASE_AUTH_CODE", "NETEASE_ORG_OPEN_ID", "NETEASE_API_BASE",
	} {
		t.Setenv(k, "")
	}
}

func TestLoadConfigValid(t *testing.T) {
	setValidConfig(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("期望加载成功，实际失败: %v", err)
	}
	if cfg.LoginPath != "/login" || cfg.CASLoginPath != "/login" || cfg.CASValidatePath != "/serviceValidate" {
		t.Fatalf("默认路径不符: %+v", cfg)
	}
	if cfg.MailResolver != "wecom" || cfg.WecomMailField != "biz_mail" || cfg.WecomUserIDTemplate != "{uid}" {
		t.Fatalf("默认映射配置不符: %+v", cfg)
	}
	if cfg.serviceURL() != "https://mailcas.example.edu.cn/login" {
		t.Fatalf("serviceURL 不符: %s", cfg.serviceURL())
	}
}

// TestLoadConfigNoSchoolDefaults 验证「代码中不含任何学校专属默认值」。
//
// 关键：必须**清空**相关环境变量后再断言，才能真正验证 fail-fast。
// 旧版先注入 example.edu.cn 再断言这些「刚注入的值」不含 nfu.edu.cn，
// 属于恒真断言——即使 config.go 硬编码了学校默认值也测不出来。
func TestLoadConfigNoSchoolDefaults(t *testing.T) {
	// 不调用 setValidConfig：完全清空，模拟「学校什么都没配」的场景
	for _, k := range []string{
		"PUBLIC_BASE_URL", "CAS_BASE_URL", "FALLBACK_URL",
		"WXWORK_CORPID", "WXWORK_CONTACT_SECRET", "EXMAIL_CORPID", "EXMAIL_LOGIN_SECRET",
		"SCHOOL_NAME", "LISTEN_ADDR", "LOGIN_PATH", "CAS_LOGIN_PATH",
		"CAS_VALIDATE_PATH", "MAIL_RESOLVER", "WXWORK_USERID_TEMPLATE",
		"WXWORK_MAIL_FIELD", "HTTP_TIMEOUT_SEC", "TOKEN_CACHE_SKEW_SEC", "LOG_LEVEL",
		"TRUST_PROXY", "READYZ_CACHE_SEC", "TARGET_URL_ALLOW_HOSTS",
		"MAIL_TARGET", "NETEASE_APP_ID", "NETEASE_AUTH_CODE", "NETEASE_ORG_OPEN_ID", "NETEASE_API_BASE",
	} {
		t.Setenv(k, "")
	}

	// 任何一项缺失都必须拒绝启动，而不是回落到某个内置的默认学校地址
	cfg, err := loadConfig()
	if err == nil {
		t.Fatalf("必填项全为空时应拒绝启动，却加载成功: %+v", cfg)
	}

	// 逐项缺失也都必须报错（防止某一项被硬编码默认值兜底）
	for _, key := range []string{"PUBLIC_BASE_URL", "CAS_BASE_URL", "FALLBACK_URL"} {
		t.Run("missing_"+key, func(t *testing.T) {
			for _, k := range []string{
				"PUBLIC_BASE_URL", "CAS_BASE_URL", "FALLBACK_URL",
				"WXWORK_CORPID", "WXWORK_CONTACT_SECRET", "EXMAIL_CORPID", "EXMAIL_LOGIN_SECRET",
			} {
				t.Setenv(k, "")
			}
			// 只补齐除 key 之外的必填项
			fill := map[string]string{
				"PUBLIC_BASE_URL":       "https://a.example.edu.cn",
				"CAS_BASE_URL":          "https://cas.example.edu.cn",
				"FALLBACK_URL":          "https://mail.example.edu.cn/",
				"WXWORK_CORPID":         "ww1",
				"WXWORK_CONTACT_SECRET": "s1",
				"EXMAIL_CORPID":         "ww2",
				"EXMAIL_LOGIN_SECRET":   "s2",
			}
			for k, v := range fill {
				if k != key {
					t.Setenv(k, v)
				}
			}
			if _, err := loadConfig(); err == nil {
				t.Fatalf("缺少 %s 时应拒绝启动（不得回落默认值）", key)
			}
		})
	}
}

// TestConfigSummaryNoSecret 验证启动日志摘要绝不输出任何 secret。
func TestConfigSummaryNoSecret(t *testing.T) {
	const wecomSecret = "WXWORK_SECRET_SHOULD_NOT_LEAK"
	const exmailSecret = "EXMAIL_SECRET_SHOULD_NOT_LEAK"

	cfg := &Config{
		SchoolName:          "example",
		PublicBaseURL:       "https://mailcas.example.edu.cn",
		LoginPath:           "/login",
		CASBaseURL:          "https://auth.example.edu.cn",
		CASLoginPath:        "/login",
		CASValidatePath:     "/serviceValidate",
		MailResolver:        "wecom",
		WecomCorpID:         "ww1234567890abcdef",
		WecomSecret:         wecomSecret,
		WecomUserIDTemplate: "{uid}",
		WecomMailField:      "biz_mail",
		ExmailCorpID:        "wwabcdef1234567890",
		ExmailSecret:        exmailSecret,
		FallbackURL:         "https://mail.example.edu.cn/",
		HTTPTimeout:         10 * time.Second,
		TokenCacheSkew:      200 * time.Second,
		LogLevel:            "info",
	}

	// summary() 返回 []any，拼接成日志文本后检查
	parts := cfg.summary()
	var sb strings.Builder
	for i, p := range parts {
		if i > 0 {
			sb.WriteString(" ")
		}
		sb.WriteString(fmt.Sprint(p))
	}
	text := sb.String()

	if strings.Contains(text, wecomSecret) {
		t.Fatalf("配置摘要泄露了企业微信 secret: %s", text)
	}
	if strings.Contains(text, exmailSecret) {
		t.Fatalf("配置摘要泄露了企业邮 secret: %s", text)
	}
	// corpid 必须被脱敏，不得出现完整值
	if strings.Contains(text, cfg.WecomCorpID) {
		t.Fatalf("配置摘要泄露了完整 corpid: %s", text)
	}
	// 但关键排障字段应保留
	for _, want := range []string{"mailcas.example.edu.cn", "auth.example.edu.cn", "biz_mail"} {
		if !strings.Contains(text, want) {
			t.Errorf("配置摘要缺少关键字段 %q: %s", want, text)
		}
	}
}

func TestLoadConfigMissingRequired(t *testing.T) {
	for _, key := range []string{
		"PUBLIC_BASE_URL", "CAS_BASE_URL", "FALLBACK_URL",
		"WXWORK_CORPID", "WXWORK_CONTACT_SECRET", "EXMAIL_CORPID", "EXMAIL_LOGIN_SECRET",
	} {
		t.Run(key, func(t *testing.T) {
			setValidConfig(t)
			t.Setenv(key, "")
			if _, err := loadConfig(); err == nil {
				t.Fatalf("缺少 %s 应启动失败", key)
			}
		})
	}
}

func TestLoadConfigInvalidValues(t *testing.T) {
	cases := []struct {
		name, key, val string
	}{
		{"URL 无协议", "PUBLIC_BASE_URL", "mailcas.example.edu.cn"},
		{"URL 缺主机", "PUBLIC_BASE_URL", "https://"},
		{"CAS 无协议", "CAS_BASE_URL", "auth.example.edu.cn"},
		{"兜底无协议", "FALLBACK_URL", "mail.example.edu.cn"},
		{"路径无斜杠", "LOGIN_PATH", "login"},
		{"未知映射来源", "MAIL_RESOLVER", "ldap"},
		{"未知邮箱字段", "WXWORK_MAIL_FIELD", "mail"},
		{"模板缺占位符", "WXWORK_USERID_TEMPLATE", "stu001"},
		{"未知日志级别", "LOG_LEVEL", "trace"},
		{"超时非法", "HTTP_TIMEOUT_SEC", "0"},
		{"超时非数字", "HTTP_TIMEOUT_SEC", "abc"},
		{"skew 负数", "TOKEN_CACHE_SKEW_SEC", "-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setValidConfig(t)
			t.Setenv(tc.key, tc.val)
			if _, err := loadConfig(); err == nil {
				t.Fatalf("%s=%q 应校验失败", tc.key, tc.val)
			}
		})
	}
}

func TestLoadConfigReservedPath(t *testing.T) {
	for _, p := range []string{"/healthz", "/metrics"} {
		t.Run(p, func(t *testing.T) {
			setValidConfig(t)
			t.Setenv("LOGIN_PATH", p)
			if _, err := loadConfig(); err == nil {
				t.Fatalf("LOGIN_PATH=%s 与内建端点冲突，应校验失败", p)
			}
		})
	}
}

func TestConfigurablePaths(t *testing.T) {
	setValidConfig(t)
	t.Setenv("LOGIN_PATH", "/sso")
	t.Setenv("CAS_LOGIN_PATH", "/cas/login")
	t.Setenv("CAS_VALIDATE_PATH", "/cas/serviceValidate")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if cfg.serviceURL() != "https://mailcas.example.edu.cn/sso" {
		t.Fatalf("serviceURL 未跟随 LOGIN_PATH: %s", cfg.serviceURL())
	}
	want := "https://auth.example.edu.cn/cas/login?service=https%3A%2F%2Fmailcas.example.edu.cn%2Fsso"
	if got := cfg.casLoginRedirect(); got != want {
		t.Fatalf("casLoginRedirect 不符: got=%s want=%s", got, want)
	}
}

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"":            "/",
		"/":           "/",
		"login":       "/login",
		"/login/":     "/login",
		"/cas/login/": "/cas/login",
	}
	for in, want := range cases {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q)=%q, want %q", in, got, want)
		}
	}
}

// TestLoadConfigCASResolver 验证 cas 模式不要求企业微信密钥，且默认属性列表正确。
func TestLoadConfigCASResolver(t *testing.T) {
	setValidConfig(t)
	t.Setenv("MAIL_RESOLVER", "cas")
	t.Setenv("WXWORK_CORPID", "")
	t.Setenv("WXWORK_CONTACT_SECRET", "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("cas 模式不应要求企业微信密钥，实际失败: %v", err)
	}
	if cfg.MailResolver != "cas" || len(cfg.CASMailAttributes) != 2 ||
		cfg.CASMailAttributes[0] != "email" || cfg.CASMailAttributes[1] != "mail" {
		t.Fatalf("cas 默认属性列表不符: %+v", cfg)
	}
	// summary 应包含 cas_mail_attribute，且不包含企业微信相关字段
	text := summaryText(cfg)
	if !strings.Contains(text, "cas_mail_attribute") || !strings.Contains(text, "email,mail") {
		t.Errorf("summary 缺少 cas_mail_attribute: %s", text)
	}
	if strings.Contains(text, "wxwork_corpid") || strings.Contains(text, "userid_template") {
		t.Errorf("cas 模式 summary 不应含企业微信字段: %s", text)
	}

	// 自定义属性名
	t.Setenv("CAS_MAIL_ATTRIBUTE", "mail,user_email")
	cfg, err = loadConfig()
	if err != nil || len(cfg.CASMailAttributes) != 2 || cfg.CASMailAttributes[1] != "user_email" {
		t.Fatalf("自定义 CAS_MAIL_ATTRIBUTE 失败: cfg=%+v err=%v", cfg, err)
	}

	// 空属性名列表应拒绝启动
	t.Setenv("CAS_MAIL_ATTRIBUTE", " , , ")
	if _, err := loadConfig(); err == nil {
		t.Fatalf("CAS_MAIL_ATTRIBUTE 为空应拒绝启动")
	}
}

func TestLoadConfigCASResolverStillRequiresExmail(t *testing.T) {
	setValidConfig(t)
	t.Setenv("MAIL_RESOLVER", "cas")
	t.Setenv("WXWORK_CORPID", "")
	t.Setenv("WXWORK_CONTACT_SECRET", "")
	t.Setenv("EXMAIL_LOGIN_SECRET", "")
	if _, err := loadConfig(); err == nil {
		t.Fatalf("cas 模式仍须企业邮 login_secret，缺失应拒绝启动")
	}
}

func summaryText(cfg *Config) string {
	var sb strings.Builder
	for i, p := range cfg.summary() {
		if i > 0 {
			sb.WriteString(" ")
		}
		sb.WriteString(fmt.Sprint(p))
	}
	return sb.String()
}

func TestMaskID(t *testing.T) {
	if got := maskID("short"); got != "****" {
		t.Fatalf("短 id 应整体脱敏，实际 %q", got)
	}
	got := maskID("ww0123456789abcdef")
	if got != "ww01"+"****"+"cdef" {
		t.Fatalf("长 id 脱敏不符: %q", got)
	}
}

// TestLoadConfigNeteaseTarget 验证网易目标模式的条件必填项与校验。
func TestLoadConfigNeteaseTarget(t *testing.T) {
	setValidConfig(t)
	t.Setenv("MAIL_TARGET", "netease")
	t.Setenv("EXMAIL_CORPID", "")
	t.Setenv("EXMAIL_LOGIN_SECRET", "")
	t.Setenv("NETEASE_APP_ID", "netease_app_1234")
	t.Setenv("NETEASE_AUTH_CODE", "netease_auth_secret")
	t.Setenv("NETEASE_ORG_OPEN_ID", "netease_org_5678")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("netease 模式不应要求腾讯企业邮密钥，实际失败: %v", err)
	}
	if cfg.MailTarget != "netease" || cfg.NeteaseAPIBase != "" {
		t.Fatalf("netease 配置加载不符: %+v", cfg)
	}

	// summary 必须脱敏，不含 authCode 与完整 appId/orgOpenId
	text := summaryText(cfg)
	for _, s := range []string{"netease_auth_secret", "netease_app_1234", "netease_org_5678"} {
		if strings.Contains(text, s) {
			t.Fatalf("配置摘要泄露了网易凭据 %q: %s", s, text)
		}
	}
	if !strings.Contains(text, "netease_app_id") || !strings.Contains(text, "netease_org_open_id") {
		t.Errorf("摘要应包含脱敏后的网易标识: %s", text)
	}
	if strings.Contains(text, "exmail_corpid") {
		t.Errorf("netease 模式摘要不应含 exmail_corpid: %s", text)
	}

	// 三件套任一缺失都必须拒绝启动
	for _, key := range []string{"NETEASE_APP_ID", "NETEASE_AUTH_CODE", "NETEASE_ORG_OPEN_ID"} {
		t.Run("missing_"+key, func(t *testing.T) {
			setValidConfig(t)
			t.Setenv("MAIL_TARGET", "netease")
			t.Setenv("EXMAIL_CORPID", "")
			t.Setenv("EXMAIL_LOGIN_SECRET", "")
			t.Setenv("NETEASE_APP_ID", "netease_app_1234")
			t.Setenv("NETEASE_AUTH_CODE", "netease_auth_secret")
			t.Setenv("NETEASE_ORG_OPEN_ID", "netease_org_5678")
			t.Setenv(key, "")
			if _, err := loadConfig(); err == nil {
				t.Fatalf("缺少 %s 应拒绝启动", key)
			}
		})
	}

	// 自定义 API 基址：合法则去尾斜杠，非法则拒绝
	t.Setenv("NETEASE_API_BASE", "https://qiye.163.com/api/")
	cfg, err = loadConfig()
	if err != nil || cfg.NeteaseAPIBase != "https://qiye.163.com/api" {
		t.Fatalf("合法 NETEASE_API_BASE 处理失败: base=%q err=%v", cfg.NeteaseAPIBase, err)
	}
	t.Setenv("NETEASE_API_BASE", "qiye.163.com")
	if _, err := loadConfig(); err == nil {
		t.Fatalf("NETEASE_API_BASE 缺少协议应拒绝启动")
	}

	// 明文 http API 基址应触发启动告警
	t.Setenv("NETEASE_API_BASE", "http://qiye.163.com/api")
	cfg, err = loadConfig()
	if err != nil {
		t.Fatalf("http 基址仅告警不阻断启动: %v", err)
	}
	found := false
	for _, w := range cfg.startupWarnings() {
		if strings.Contains(w, "NETEASE_API_BASE") {
			found = true
		}
	}
	if !found {
		t.Error("NETEASE_API_BASE=http:// 应产生启动告警")
	}

	// 非法 MAIL_TARGET 必须拒绝启动
	t.Setenv("MAIL_TARGET", "unknown")
	if _, err := loadConfig(); err == nil {
		t.Fatalf("未知 MAIL_TARGET 应拒绝启动")
	}
}
