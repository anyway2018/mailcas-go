package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newNeteaseTestServer 启动 httptest 服务并返回其 API 基址。
// 测试通过 neteaseExmailClient.apiBase 注入该地址，不修改包级全局变量。
func newNeteaseTestServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL
}

func testNeteaseConfig() *Config {
	return &Config{
		NeteaseAppID:     "app_id_example",
		NeteaseAuthCode:  "auth_code_secret_example",
		NeteaseOrgOpenID: "org_open_id_example",
		TokenCacheSkew:   200 * time.Second,
	}
}

func newNeteaseClient(apiBase string) *neteaseExmailClient {
	return &neteaseExmailClient{
		client:  newHTTPClient(5 * time.Second),
		cfg:     testNeteaseConfig(),
		cache:   &tokenCache{},
		apiBase: apiBase,
	}
}

// TestNeteaseGetLoginURLFullFlow 验证三步链路完整正确：
// 请求方法/路径/请求头/请求体，以及最终拼接的免密登录 URL。
func TestNeteaseGetLoginURLFullFlow(t *testing.T) {
	var tokenCalls, signCalls int
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("网易接口应使用 POST，实际 %s", r.Method)
		}
		if got := r.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
			t.Errorf("Content-Type 应为 application/json，实际 %q", got)
		}
		if r.Header.Get("qiye-app-id") != "app_id_example" ||
			r.Header.Get("qiye-org-open-id") != "org_open_id_example" {
			t.Errorf("公共请求头不符: %v", r.Header)
		}
		if len(r.Header.Get("qiye-nonce")) != 12 || r.Header.Get("qiye-timestamp") == "" {
			t.Errorf("防重放头不符: nonce=%q ts=%q",
				r.Header.Get("qiye-nonce"), r.Header.Get("qiye-timestamp"))
		}

		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("解析请求体失败: %v", err)
		}

		switch r.URL.Path {
		case "/api/pub/token/ssoAuthToken":
			tokenCalls++
			if body["appId"] != "app_id_example" || body["authCode"] != "auth_code_secret_example" ||
				body["orgOpenId"] != "org_open_id_example" {
				t.Errorf("ssoAuthToken 请求体不符: %v", body)
			}
			if r.Header.Get("qiye-sso-auth-token") != "" {
				t.Error("ssoAuthToken 阶段不应带 qiye-sso-auth-token")
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"message":"","data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
		case "/api/sso/ssoSign":
			signCalls++
			if r.Header.Get("qiye-sso-auth-token") != "SSO_TOK" {
				t.Errorf("ssoSign 请求头缺少 ssoAuthToken: %q", r.Header.Get("qiye-sso-auth-token"))
			}
			if body["accountName"] != "shi" || body["domain"] != "example.edu.cn" {
				t.Errorf("ssoSign 请求体不符（须拆分邮箱）: %v", body)
			}
			// endpoint 动态下发，且故意给纯主机名（无 https://）
			_, _ = w.Write([]byte(`{"code":0,"success":true,"message":"","data":{"sign":"SIGN_ONCE","endpoint":"entryhz.qiye.163.com"}}`))
		default:
			t.Errorf("未知路径: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	c := newNeteaseClient(apiBase)
	got, err := c.GetLoginURL(context.Background(), "shi@example.edu.cn")
	if err != nil {
		t.Fatalf("GetLoginURL 失败: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("返回链接不是合法 URL: %q (%v)", got, err)
	}
	if u.Scheme != "https" || u.Host != "entryhz.qiye.163.com" {
		t.Fatalf("endpoint 处理不符: %s", got)
	}
	q := u.Query()
	if q.Get("sso_token") != "SIGN_ONCE" || q.Get("account_name") != "shi" || q.Get("domain") != "example.edu.cn" {
		t.Fatalf("免密链接参数不符: %s", got)
	}
	if tokenCalls != 1 || signCalls != 1 {
		t.Fatalf("预期 ssoAuthToken=1, ssoSign=1，实际 %d/%d", tokenCalls, signCalls)
	}
}

// TestNeteaseSSOAuthTokenCached 验证 ssoAuthToken 缓存命中，sign 每次实时换取（不可缓存）。
func TestNeteaseSSOAuthTokenCached(t *testing.T) {
	var tokenCalls, signCalls int
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pub/token/ssoAuthToken":
			tokenCalls++
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
		case "/api/sso/ssoSign":
			signCalls++
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"sign":"SIGN_ONCE","endpoint":"https://entry.qiye.163.com/sso"}}`))
		}
	})

	c := newNeteaseClient(apiBase)
	var first string
	for i := 0; i < 3; i++ {
		got, err := c.GetLoginURL(context.Background(), "shi@example.edu.cn")
		if err != nil {
			t.Fatalf("第 %d 次换取失败: %v", i, err)
		}
		if i == 0 {
			first = got
		} else if got != first {
			t.Errorf("同一 sign 响应下链接应一致: %q vs %q", got, first)
		}
	}
	if tokenCalls != 1 || signCalls != 3 {
		t.Fatalf("预期 ssoAuthToken=1, ssoSign=3，实际 %d/%d", tokenCalls, signCalls)
	}
}

// TestNeteaseTokenRefreshRetry 验证 ssoSign 首次失败时自动强制刷新 ssoAuthToken 并重试 1 次。
func TestNeteaseTokenRefreshRetry(t *testing.T) {
	var tokenCalls, signCalls int
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pub/token/ssoAuthToken":
			tokenCalls++
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
		case "/api/sso/ssoSign":
			signCalls++
			if signCalls == 1 {
				_, _ = w.Write([]byte(`{"code":10001,"success":false,"message":"ssoAuthToken expired"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"sign":"SIGN_ONCE","endpoint":"entry.qiye.163.com"}}`))
		}
	})

	c := newNeteaseClient(apiBase)
	got, err := c.GetLoginURL(context.Background(), "shi@example.edu.cn")
	if err != nil || !strings.Contains(got, "sso_token=SIGN_ONCE") {
		t.Fatalf("刷新重试失败: got=%q err=%v", got, err)
	}
	if tokenCalls != 2 || signCalls != 2 {
		t.Fatalf("预期 ssoAuthToken=2, ssoSign=2，实际 %d/%d", tokenCalls, signCalls)
	}
}

// TestNeteaseSSOAuthTokenRefreshConcurrency 验证并发首刷收敛为一次上游调用（singleflight）。
func TestNeteaseSSOAuthTokenRefreshConcurrency(t *testing.T) {
	var tokenCalls atomic.Int32
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pub/token/ssoAuthToken":
			tokenCalls.Add(1)
			time.Sleep(20 * time.Millisecond) // 放大并发窗口
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
		case "/api/sso/ssoSign":
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"sign":"SIGN_ONCE","endpoint":"entry.qiye.163.com"}}`))
		}
	})

	c := newNeteaseClient(apiBase)
	const n = 12
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, err := c.GetLoginURL(context.Background(), "shi@example.edu.cn")
			errCh <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("并发换取失败: %v", err)
		}
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("并发首刷应收敛为 1 次上游调用，实际 %d", got)
	}
}

func TestSplitNeteaseMail(t *testing.T) {
	cases := []struct {
		in         string
		wantAcc    string
		wantDomain string
		wantErr    bool
	}{
		{"shi@example.edu.cn", "shi", "example.edu.cn", false},
		{"  li@qiye.163.com  ", "li", "qiye.163.com", false},
		{"", "", "", true},
		{"no-at-sign", "", "", true},
		{"@example.edu.cn", "", "", true},
		{"shi@", "", "", true},
		{"a@b@c.com", "a", "b@c.com", false}, // SplitN 保留后续 @
		{"shi@exa mple.com", "", "", true},
		{"shi@example.com?x=1", "", "", true},
	}
	for _, tc := range cases {
		acc, dom, err := splitNeteaseMail(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("splitNeteaseMail(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (acc != tc.wantAcc || dom != tc.wantDomain) {
			t.Errorf("splitNeteaseMail(%q)=(%q,%q) want (%q,%q)", tc.in, acc, dom, tc.wantAcc, tc.wantDomain)
		}
	}
}

func TestBuildNeteaseLoginURL(t *testing.T) {
	// 纯主机名自动补 https://，并保留 endpoint 自带查询参数
	got, err := buildNeteaseLoginURL("entryhz.qiye.163.com", "SIGN", "shi", "example.edu.cn")
	if err != nil || !strings.HasPrefix(got, "https://entryhz.qiye.163.com?") {
		t.Fatalf("纯主机名处理失败: got=%q err=%v", got, err)
	}
	// 完整 URL + 已有 path / query
	got, err = buildNeteaseLoginURL("https://entry.qiye.163.com/sso?from=wx", "SIGN", "shi", "example.edu.cn")
	if err != nil {
		t.Fatalf("完整 URL 处理失败: %v", err)
	}
	u, _ := url.Parse(got)
	if u.Query().Get("from") != "wx" || u.Query().Get("sso_token") != "SIGN" {
		t.Fatalf("endpoint 参数被覆盖或缺失: %s", got)
	}
	// 非法 endpoint 一律拒绝
	for _, bad := range []string{"", "javascript:alert(1)", "https://user:pass@evil.com", "https://", "://bad"} {
		if _, err := buildNeteaseLoginURL(bad, "SIGN", "shi", "example.edu.cn"); err == nil {
			t.Errorf("非法 endpoint %q 应报错", bad)
		}
	}
}

func TestNeteaseTokenTTL(t *testing.T) {
	skew := 200 * time.Second
	now := time.Now()
	cases := []struct {
		name string
		exp  int64
	}{
		{"毫秒时间戳", now.Add(2 * time.Hour).UnixMilli()},
		{"秒时间戳", now.Add(2 * time.Hour).Unix()},
		{"相对秒数", 7200},
		{"缺失有效期", 0},
	}
	for _, tc := range cases {
		ttl := neteaseTokenTTL(tc.exp, skew)
		if ttl < 60*time.Second {
			t.Errorf("%s: ttl=%v 过短", tc.name, ttl)
		}
		if tc.name != "缺失有效期" && ttl > 3*time.Hour {
			t.Errorf("%s: ttl=%v 过长", tc.name, ttl)
		}
	}
}

func TestNeteaseErrorNoSecretLeak(t *testing.T) {
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":40001,"success":false,"message":"invalid authCode"}`))
	})
	c := newNeteaseClient(apiBase)
	_, err := c.GetLoginURL(context.Background(), "shi@example.edu.cn")
	if err == nil || !strings.Contains(err.Error(), "40001") {
		t.Fatalf("应返回含 code 的错误: %v", err)
	}
	for _, secret := range []string{
		testNeteaseConfig().NeteaseAuthCode,
		testNeteaseConfig().NeteaseAppID,
		testNeteaseConfig().NeteaseOrgOpenID,
	} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("错误泄露了敏感凭据 %q: %v", secret, err)
		}
	}
}

// TestNeteaseImplementsInterfaces 锁定 neteaseExmailClient 满足 LoginTarget 与 targetProber。
func TestNeteaseImplementsInterfaces(t *testing.T) {
	var c any = &neteaseExmailClient{}
	if _, ok := c.(LoginTarget); !ok {
		t.Error("neteaseExmailClient 应实现 LoginTarget")
	}
	if _, ok := c.(targetProber); !ok {
		t.Error("neteaseExmailClient 应实现 targetProber")
	}
}

// TestLoginTargetContract_Netease 对 neteaseExmailClient 执行契约检查。
func TestLoginTargetContract_Netease(t *testing.T) {
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pub/token/ssoAuthToken":
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
		case "/api/sso/ssoSign":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["accountName"] == "" || body["domain"] == "" {
				_, _ = w.Write([]byte(`{"code":10002,"success":false,"message":"invalid accountName or domain"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"sign":"SIGN_ONCE","endpoint":"entry.qiye.163.com"}}`))
		}
	})

	cfg := testNeteaseConfig()
	runLoginTargetContract(t, loginTargetContract{
		name: "neteaseExmailClient",
		newTarget: func(t *testing.T) LoginTarget {
			return &neteaseExmailClient{
				client: newHTTPClient(5 * time.Second), cfg: cfg,
				cache: &tokenCache{}, apiBase: apiBase,
			}
		},
		validMail:  "shi@example.edu.cn",
		secrets:    []string{cfg.NeteaseAuthCode, cfg.NeteaseAppID, cfg.NeteaseOrgOpenID},
		wantURLSub: "entry.qiye.163.com",
	})
}

// TestNeteaseFlexibleInt64 锁定 ssoAuthTokenExpiredTime 的数字/字符串双形态兼容。
// 网易线上实测把该字段以 JSON 字符串返回（如 "1799120703"），白皮书示例为数字，
// 解析失败曾导致整个 ssoAuthToken 调用失败、用户无法登录。
func TestNeteaseFlexibleInt64(t *testing.T) {
	cases := []struct {
		name string
		json string
		want int64
	}{
		{"数字", `7200`, 7200},
		{"相对秒数字符串", `"7200"`, 7200},
		{"秒时间戳字符串", `"1799120703"`, 1799120703},
		{"毫秒时间戳字符串", `"1799120703000"`, 1799120703000},
		{"空字符串", `""`, 0},
		{"null", `null`, 0},
		{"日期格式兜底为0", `"2026-12-29 12:00:00"`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var d neteaseSSOAuthTokenData
			if err := json.Unmarshal([]byte(`{"ssoAuthToken":"T","ssoAuthTokenExpiredTime":`+tc.json+`}`), &d); err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if int64(d.SSOAuthTokenExpiredTime) != tc.want {
				t.Fatalf("got=%d want=%d", d.SSOAuthTokenExpiredTime, tc.want)
			}
		})
	}
}

// TestNeteaseGetLoginURLStringExpiry 端到端验证：网易返回字符串型 ssoAuthTokenExpiredTime
// 时整条三步链路仍可正常换取登录链接。
func TestNeteaseGetLoginURLStringExpiry(t *testing.T) {
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pub/token/ssoAuthToken":
			_, _ = w.Write([]byte(`{"code":0,"success":true,"message":"","data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":"1799120703"}}`))
		case "/api/sso/ssoSign":
			_, _ = w.Write([]byte(`{"code":0,"success":true,"message":"","data":{"sign":"SIGN_ONCE","endpoint":"entry.qiye.163.com"}}`))
		}
	})
	c := newNeteaseClient(apiBase)
	got, err := c.GetLoginURL(context.Background(), "shi@renan163.com")
	if err != nil {
		t.Fatalf("字符串型过期时间不应阻断登录: %v", err)
	}
	if !strings.Contains(got, "sso_token=SIGN_ONCE") || !strings.Contains(got, "account_name=shi") {
		t.Fatalf("登录链接不符: %s", got)
	}
}
