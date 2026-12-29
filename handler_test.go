package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// errResolver 是 MailResolver 的测试替身，固定返回错误，
// 用于驱动 handleLogin 的「映射失败」分支。
type errResolver struct{ err error }

func (e *errResolver) Resolve(_ context.Context, _ Identity) (MailInfo, error) {
	return MailInfo{}, e.err
}

// newCASExmailServer 构造一个同时模拟 CAS 3.0 属性端点与腾讯企业邮 API 的 httptest 服务。
func newCASExmailServer(t *testing.T, onLoginURL func(mail string)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p3/serviceValidate":
			if r.URL.Query().Get("ticket") == "ST-BAD" {
				_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">` +
					`<cas:authenticationFailure code="INVALID_TICKET"/>` +
					`</cas:serviceResponse>`))
				return
			}
			_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">` +
				`<cas:authenticationSuccess><cas:user>24548</cas:user><cas:attributes>` +
				`<cas:email>shi@example.edu.cn</cas:email>` +
				`</cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
		case "/serviceValidate":
			if r.URL.Query().Get("ticket") == "ST-BAD" {
				_, _ = w.Write([]byte(`<serviceResponse><authenticationFailure code="INVALID_TICKET"/>` +
					`</serviceResponse>`))
				return
			}
			_, _ = w.Write([]byte(`<serviceResponse><authenticationSuccess><user>24548</user>` +
				`</authenticationSuccess></serviceResponse>`))
		case "/cgi-bin/gettoken":
			if r.URL.Query().Get("corpid") != "ww_exmail" {
				_, _ = w.Write([]byte(`{"errcode":40013,"errmsg":"invalid corpid"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
		case "/cgi-bin/service/get_login_url":
			if r.URL.Query().Get("access_token") != "TOK_EXMAIL" {
				t.Errorf("get_login_url 使用了错误的 token")
			}
			mail := r.URL.Query().Get("userid")
			if onLoginURL != nil {
				onLoginURL(mail)
			}
			if mail == "shi@example.edu.cn" {
				_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"no privilege"}`))
		default:
			http.NotFound(w, r)
		}
	}))
}

// TestLoginFlowEndToEnd 验证 CAS 3.0 属性 -> 腾讯企业邮的最小端到端链路。
func TestLoginFlowEndToEnd(t *testing.T) {
	mock := newCASExmailServer(t, nil)
	defer mock.Close()

	apiBase := mock.URL + "/cgi-bin"
	cfg := &Config{
		SchoolName:      "example",
		PublicBaseURL:   "https://mailcas.example.edu.cn",
		LoginPath:       "/login",
		CASBaseURL:      mock.URL,
		CASLoginPath:    "/p3/login",
		CASValidatePath: "/p3/serviceValidate",
		MailAttributes:  []string{"email", "mail"},
		ExmailCorpID:    "ww_exmail",
		ExmailSecret:    "s2",
		FallbackURL:     "https://mail.example.edu.cn/",
		HTTPTimeout:     5 * time.Second,
		TokenCacheSkew:  200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &attrResolver{mailAttrs: cfg.MailAttributes},
		target:   &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: apiBase},
		metrics:  newMetrics(),
		logger:   newLogger("error"),
		auditor:  nil,
	}

	call := func(target string) string {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		srv.handleLogin(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("期望 302，实际 %d", rec.Code)
		}
		return rec.Header().Get("Location")
	}

	// 场景 1：无 ticket → 重定向到 CAS 登录页
	loc := call("/login")
	want := mock.URL + "/p3/login?service=https%3A%2F%2Fmailcas.example.edu.cn%2Flogin"
	if loc != want {
		t.Fatalf("CAS 跳转不符: got=%s want=%s", loc, want)
	}

	// 场景 2：有效 ticket → 完整链路跳转到一次性登录链接
	loc = call("/login?ticket=ST-OK")
	if loc != "https://exmail.example.edu.cn/sso?code=ONCE" {
		t.Fatalf("成功跳转不符: %s", loc)
	}

	// 场景 3：CAS 校验失败 → 兜底
	if loc = call("/login?ticket=ST-BAD"); loc != cfg.FallbackURL {
		t.Fatalf("CAS 失败应兜底，实际: %s", loc)
	}
	if got := srv.metrics.success.Load(); got != 1 {
		t.Errorf("应计入 success=1，实际 %d", got)
	}
}

func TestHealthz(t *testing.T) {
	cfg := &Config{LoginPath: "/login"}
	srv := &server{cfg: cfg}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.handleHealthz(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("healthz 异常: code=%d body=%q (期望 \"ok\\n\")", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("healthz Cache-Control=%q, 期望 no-store", cc)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("healthz Content-Type=%q, 期望 text/plain; charset=utf-8", ct)
	}
}

func TestHealthzMethodNotAllowed(t *testing.T) {
	srv := &server{cfg: &Config{LoginPath: "/login"}}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/healthz", nil)
		rec := httptest.NewRecorder()
		srv.handleHealthz(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s 应返回 405，实际 %d", method, rec.Code)
		}
	}
	// HEAD 应与 GET 一样被允许
	req := httptest.NewRequest(http.MethodHead, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.handleHealthz(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD 应返回 200，实际 %d", rec.Code)
	}
}

// TestLoginFlowResolveFailure 覆盖 handler.go 的 resolve 失败分支：
// 必须 302 到兜底地址、带 no-store、计入 resolve 失败，且绝不暴露 500。
func TestLoginFlowResolveFailure(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/serviceValidate" {
			_, _ = w.Write([]byte(`<serviceResponse><authenticationSuccess><user>24548</user></authenticationSuccess></serviceResponse>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mock.Close()

	cfg := &Config{
		PublicBaseURL:   "https://mailcas.example.edu.cn",
		LoginPath:       "/login",
		CASBaseURL:      mock.URL,
		CASValidatePath: "/serviceValidate",
		FallbackURL:     "https://mail.example.edu.cn/",
		HTTPTimeout:     5 * time.Second,
		TokenCacheSkew:  200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &errResolver{err: errors.New("CAS 属性解析失败")},
		target:   &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: mock.URL},
		metrics:  newMetrics(),
		logger:   newLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-OK", nil)
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("resolve 失败应 302 兜底，绝不暴露 500，实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != cfg.FallbackURL {
		t.Fatalf("应跳兜底地址，实际: %s", loc)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("兜底跳转必须禁止缓存，实际 Cache-Control=%q", cc)
	}
	if got := srv.metrics.failureCount("resolve"); got != 1 {
		t.Errorf("应计入 resolve 失败=1，实际 %d", got)
	}
	if got := srv.metrics.success.Load(); got != 0 {
		t.Errorf("不得计入 success，实际 %d", got)
	}
	if got := srv.metrics.failureCount("cas"); got != 0 {
		t.Errorf("CAS 阶段成功，不应计入 cas 失败，实际 %d", got)
	}
}

// TestLoginFlowExmailFailure 覆盖 handler.go 的 get_login_url 失败分支。
func TestLoginFlowExmailFailure(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/serviceValidate":
			_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">` +
				`<cas:authenticationSuccess><cas:user>24548</cas:user><cas:attributes>` +
				`<cas:email>shi@example.edu.cn</cas:email>` +
				`</cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
		case "/cgi-bin/gettoken":
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
		case "/cgi-bin/service/get_login_url":
			_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"no privilege"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	apiBase := mock.URL + "/cgi-bin"
	cfg := &Config{
		PublicBaseURL:   "https://mailcas.example.edu.cn",
		LoginPath:       "/login",
		CASBaseURL:      mock.URL,
		CASValidatePath: "/serviceValidate",
		MailAttributes:  []string{"email"},
		ExmailCorpID:    "ww_exmail",
		ExmailSecret:    "s2",
		FallbackURL:     "https://mail.example.edu.cn/",
		HTTPTimeout:     5 * time.Second,
		TokenCacheSkew:  200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &attrResolver{mailAttrs: cfg.MailAttributes},
		target:   &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: apiBase},
		metrics:  newMetrics(),
		logger:   newLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-OK", nil)
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("get_login_url 失败应 302 兜底，绝不暴露 500，实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != cfg.FallbackURL {
		t.Fatalf("应跳兜底地址，实际: %s", loc)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("兜底跳转必须禁止缓存，实际 Cache-Control=%q", cc)
	}
	if got := srv.metrics.failureCount("get_login_url"); got != 1 {
		t.Errorf("应计入 get_login_url 失败=1，实际 %d", got)
	}
	if got := srv.metrics.success.Load(); got != 0 {
		t.Errorf("不得计入 success，实际 %d", got)
	}
}

// TestAuditLog 验证独立审计日志：成功与失败各追加一条 JSON Lines，
// 且不含登录链接、密钥或任何凭据。
func TestAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := newAuditor(path, "example")
	if err != nil {
		t.Fatalf("newAuditor 失败: %v", err)
	}
	defer a.close()

	a.record(auditRecord{UID: "24548", Event: "sso_success", Target: "tencent", ElapsedMS: 12})
	a.record(auditRecord{UID: "24548", Event: "get_login_url_failed", Stage: "get_login_url",
		Reason: safeErr(errors.New(`Get "https://api.exmail.qq.com/cgi-bin/gettoken?corpid=ww1&corpsecret=SECRET": timeout`))})

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取审计文件失败: %v", err)
	}
	text := string(raw)
	for _, want := range []string{"sso_success", "get_login_url_failed", `"school":"example"`, `"uid":"24548"`} {
		if !strings.Contains(text, want) {
			t.Errorf("审计日志缺少 %q: %s", want, text)
		}
	}
	if strings.Contains(text, "SECRET") || strings.Contains(text, "corpsecret=SECRET") {
		t.Errorf("审计日志泄露了密钥: %s", text)
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 2 {
		t.Fatalf("期望 2 条 JSON Lines，实际 %d: %s", len(lines), text)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			t.Errorf("审计行不是合法 JSON 对象: %s", line)
		}
	}
}

func TestSafeErr(t *testing.T) {
	if got := safeErr(nil); got != "" {
		t.Errorf("nil 应返回空串，实际 %q", got)
	}
	got := safeErr(errors.New(`Get "https://api.exmail.qq.com/cgi-bin/gettoken?corpid=ww1&corpsecret=TOPSECRET&access_token=TOK": dial timeout`))
	if strings.Contains(got, "TOPSECRET") || strings.Contains(got, "TOK") {
		t.Errorf("safeErr 未脱敏凭据: %s", got)
	}
	if !strings.Contains(got, "?xxx") {
		t.Errorf("safeErr 应保留脱敏后的 URL 主干: %s", got)
	}
}

func TestRecoverMiddleware(t *testing.T) {
	srv := &server{cfg: &Config{}, logger: newLogger("error")}
	panicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})
	wrapped := recoverMiddleware(srv, panicHandler)

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	rec := httptest.NewRecorder()
	// 不应向上传播 panic
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic 未被 recoverMiddleware 捕获: %v", r)
			}
		}()
		wrapped.ServeHTTP(rec, req)
	}()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("期望 500，实际 %d", rec.Code)
	}
}

// TestLoginMethodNotAllowed 验证登录入口仅接受 GET / HEAD（v3.9.3 加固）。
// 本入口是纯浏览器跳转语义，POST/PUT 等方法没有合法用途，
// 此前不限制方法等于给攻击者多留了一条触发限流与认证链路的路径。
func TestLoginMethodNotAllowed(t *testing.T) {
	srv := &server{
		cfg:      &Config{LoginPath: "/login", FallbackURL: "https://mail.example.edu.cn/"},
		auth:     stubAuth{},
		resolver: &errResolver{err: errors.New("不应被调用")},
		target:   fixedURLTarget{name: "stub", url: "https://stub.example.com/sso"},
		metrics:  newMetrics(),
		logger:   newLogger("error"),
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := httptest.NewRecorder()
		srv.handleLogin(rec, httptest.NewRequest(method, "/login", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /login 应返回 405，实际 %d", method, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
			t.Errorf("%s 应带 Allow: GET, HEAD，实际 %q", method, got)
		}
	}
	// GET 仍应正常进入流程（此处因无凭据而 302 到认证中心登录页）
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("GET /login 应正常进入流程（302），实际 %d", rec.Code)
	}
}
