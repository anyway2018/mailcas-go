package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestLoginFlowEndToEnd(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/serviceValidate":
			if r.URL.Query().Get("ticket") == "ST-BAD" {
				_, _ = w.Write([]byte(`<serviceResponse><authenticationFailure code="INVALID_TICKET"/>` +
					`</serviceResponse>`))
				return
			}
			_, _ = w.Write([]byte(`<serviceResponse><authenticationSuccess><user>24548</user>` +
				`</authenticationSuccess></serviceResponse>`))
		case "/cgi-bin/gettoken":
			switch r.URL.Query().Get("corpid") {
			case "ww_wecom":
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_WECOM","expires_in":7200}`))
			case "ww_exmail":
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
			default:
				_, _ = w.Write([]byte(`{"errcode":40013,"errmsg":"invalid corpid"}`))
			}
		case "/cgi-bin/user/get":
			if r.URL.Query().Get("access_token") != "TOK_WECOM" {
				t.Errorf("user/get 使用了错误的 token")
			}
			if r.URL.Query().Get("userid") == "24548" {
				_, _ = w.Write([]byte(`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","status":1}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":60111,"errmsg":"userid not found"}`))
		case "/cgi-bin/service/get_login_url":
			if r.URL.Query().Get("access_token") != "TOK_EXMAIL" {
				t.Errorf("get_login_url 使用了错误的 token")
			}
			if r.URL.Query().Get("userid") == "shi@example.edu.cn" {
				_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"no privilege"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	apiBase := mock.URL + "/cgi-bin"

	cfg := &Config{
		SchoolName:          "example",
		PublicBaseURL:       "https://mailcas.example.edu.cn",
		LoginPath:           "/login",
		CASBaseURL:          mock.URL,
		CASLoginPath:        "/login",
		CASValidatePath:     "/serviceValidate",
		MailResolver:        "wecom",
		WecomCorpID:         "ww_wecom",
		WecomSecret:         "s1",
		WecomUserIDTemplate: "{uid}",
		WecomMailField:      "biz_mail",
		ExmailCorpID:        "ww_exmail",
		ExmailSecret:        "s2",
		FallbackURL:         "https://mail.example.edu.cn/",
		HTTPTimeout:         5 * time.Second,
		TokenCacheSkew:      200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:    cfg,
		client: client,
		auth:   &casAuthenticator{client: client, cfg: cfg},
		resolver: &wecomResolver{
			client:    client,
			cfg:       cfg,
			cache:     &tokenCache{},
			apiBase:   apiBase,
			userIDTpl: cfg.WecomUserIDTemplate,
			mailField: cfg.WecomMailField,
		},
		target: &exmailClient{
			client:  client,
			cfg:     cfg,
			cache:   &tokenCache{},
			apiBase: apiBase,
		},
		metrics: newMetrics(),
		logger:  newLogger("error"),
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
	want := mock.URL + "/login?service=https%3A%2F%2Fmailcas.example.edu.cn%2Flogin"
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

// TestLoginFlowAccountDisabled 验证 status=2(禁用)/5(退出) 的成员被拦截，
// 不换取一次性登录链接，直接兜底跳转。
// 旧版注释声称覆盖 2 和 5，实际只硬编码了 2，status=5 分支零覆盖。
func TestLoginFlowAccountDisabled(t *testing.T) {
	for _, status := range []int{2, 5} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			var loginURLCalled bool
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/serviceValidate":
					_, _ = w.Write([]byte(`<serviceResponse><authenticationSuccess><user>24548</user></authenticationSuccess></serviceResponse>`))
				case "/cgi-bin/gettoken":
					if r.URL.Query().Get("corpid") == "ww_wecom" {
						_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_WECOM","expires_in":7200}`))
					} else {
						_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
					}
				case "/cgi-bin/user/get":
					_, _ = w.Write([]byte(fmt.Sprintf(
						`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","status":%d}`, status)))
				case "/cgi-bin/service/get_login_url":
					loginURLCalled = true
					_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer mock.Close()

			apiBase := mock.URL + "/cgi-bin"
			cfg := &Config{
				SchoolName:          "example",
				PublicBaseURL:       "https://mailcas.example.edu.cn",
				LoginPath:           "/login",
				CASBaseURL:          mock.URL,
				CASLoginPath:        "/login",
				CASValidatePath:     "/serviceValidate",
				MailResolver:        "wecom",
				WecomCorpID:         "ww_wecom",
				WecomSecret:         "s1",
				WecomUserIDTemplate: "{uid}",
				WecomMailField:      "biz_mail",
				ExmailCorpID:        "ww_exmail",
				ExmailSecret:        "s2",
				FallbackURL:         "https://mail.example.edu.cn/",
				HTTPTimeout:         5 * time.Second,
				TokenCacheSkew:      200 * time.Second,
			}
			client := newHTTPClient(cfg.HTTPTimeout)
			srv := &server{
				cfg:    cfg,
				client: client,
				auth:   &casAuthenticator{client: client, cfg: cfg},
				resolver: &wecomResolver{
					client:    client,
					cfg:       cfg,
					cache:     &tokenCache{},
					apiBase:   apiBase,
					userIDTpl: cfg.WecomUserIDTemplate,
					mailField: cfg.WecomMailField,
				},
				target: &exmailClient{
					client:  client,
					cfg:     cfg,
					cache:   &tokenCache{},
					apiBase: apiBase,
				},
				metrics: newMetrics(),
				logger:  newLogger("error"),
			}

			req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-OK", nil)
			rec := httptest.NewRecorder()
			srv.handleLogin(rec, req)

			if rec.Code != http.StatusFound {
				t.Fatalf("status=%d 应 302，实际 %d", status, rec.Code)
			}
			if loc := rec.Header().Get("Location"); loc != cfg.FallbackURL {
				t.Fatalf("status=%d 应跳兜底，实际: %s", status, loc)
			}
			if loginURLCalled {
				t.Fatalf("status=%d 不应换取一次性登录链接", status)
			}
			// 计入 resolve 失败，且不得计入成功
			if got := srv.metrics.failureCount("resolve"); got != 1 {
				t.Errorf("status=%d 应计入 resolve 失败=1，实际 %d", status, got)
			}
			if got := srv.metrics.success.Load(); got != 0 {
				t.Errorf("status=%d 不得计入 success，实际 %d", status, got)
			}
		})
	}
}

// TestLoginFlowResolveFailure 覆盖 handler.go 的 resolve 失败分支（此前零覆盖）：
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
		resolver: &errResolver{err: errors.New("通讯录不可用")},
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

// TestLoginFlowExmailFailure 覆盖 handler.go 的 get_login_url 失败分支（此前零覆盖）。
func TestLoginFlowExmailFailure(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/serviceValidate":
			_, _ = w.Write([]byte(`<serviceResponse><authenticationSuccess><user>24548</user></authenticationSuccess></serviceResponse>`))
		case "/cgi-bin/gettoken":
			if r.URL.Query().Get("corpid") == "ww_wecom" {
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_WECOM","expires_in":7200}`))
			} else {
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
			}
		case "/cgi-bin/user/get":
			_, _ = w.Write([]byte(`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","status":1}`))
		case "/cgi-bin/service/get_login_url":
			// 企业邮鉴权失败
			_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"no privilege"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	apiBase := mock.URL + "/cgi-bin"
	cfg := &Config{
		PublicBaseURL:       "https://mailcas.example.edu.cn",
		LoginPath:           "/login",
		CASBaseURL:          mock.URL,
		CASValidatePath:     "/serviceValidate",
		WecomCorpID:         "ww_wecom",
		WecomSecret:         "s1",
		WecomUserIDTemplate: "{uid}",
		WecomMailField:      "biz_mail",
		ExmailCorpID:        "ww_exmail",
		ExmailSecret:        "s2",
		FallbackURL:         "https://mail.example.edu.cn/",
		HTTPTimeout:         5 * time.Second,
		TokenCacheSkew:      200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:    cfg,
		client: client,
		auth:   &casAuthenticator{client: client, cfg: cfg},
		resolver: &wecomResolver{
			client: client, cfg: cfg, cache: &tokenCache{},
			apiBase: apiBase, userIDTpl: cfg.WecomUserIDTemplate, mailField: cfg.WecomMailField,
		},
		target:  &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: apiBase},
		metrics: newMetrics(),
		logger:  newLogger("error"),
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

// TestLoginFlowCASResolver 验证 MAIL_RESOLVER=cas 的端到端链路：
// CAS 3.0 p3/serviceValidate 返回 email 属性 -> 直接换取企业邮 login_url，
// 全程不调用企业微信 gettoken / user/get（老版本无企业微信场景）。
func TestLoginFlowCASResolver(t *testing.T) {
	var wecomCalled bool
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p3/serviceValidate":
			_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">` +
				`<cas:authenticationSuccess><cas:user>24548</cas:user><cas:attributes>` +
				`<cas:email>shi@example.edu.cn</cas:email>` +
				`</cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
		case "/cgi-bin/gettoken":
			// 企业邮 gettoken（企业微信通讯录的 gettoken 与本路径相同，但 cas 模式只会请求企业邮的 corpid）
			if r.URL.Query().Get("corpid") == "ww_exmail" {
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
				return
			}
			wecomCalled = true
			_, _ = w.Write([]byte(`{"errcode":40013,"errmsg":"should not be called"}`))
		case "/cgi-bin/user/get":
			// 企业微信通讯录端点：cas 模式绝不应触碰
			wecomCalled = true
			_, _ = w.Write([]byte(`{"errcode":40013,"errmsg":"should not be called"}`))
		case "/cgi-bin/service/get_login_url":
			if r.URL.Query().Get("userid") == "shi@example.edu.cn" {
				_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"no privilege"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	apiBase := mock.URL + "/cgi-bin"
	cfg := &Config{
		SchoolName:        "example",
		PublicBaseURL:     "https://mailcas.example.edu.cn",
		LoginPath:         "/login",
		CASBaseURL:        mock.URL,
		CASLoginPath:      "/p3/login",
		CASValidatePath:   "/p3/serviceValidate",
		MailResolver:      "cas",
		CASMailAttributes: []string{"email", "mail"},
		ExmailCorpID:      "ww_exmail",
		ExmailSecret:      "s2",
		FallbackURL:       "https://mail.example.edu.cn/",
		HTTPTimeout:       5 * time.Second,
		TokenCacheSkew:    200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &casAttrResolver{mailAttrs: cfg.CASMailAttributes},
		target:   &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: apiBase},
		metrics:  newMetrics(),
		logger:   newLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-OK", nil)
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("期望 302，实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://exmail.example.edu.cn/sso?code=ONCE" {
		t.Fatalf("cas 模式成功跳转不符: %s", loc)
	}
	if wecomCalled {
		t.Fatalf("cas 模式不应调用企业微信接口")
	}
	if got := srv.metrics.success.Load(); got != 1 {
		t.Errorf("应计入 success=1，实际 %d", got)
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
