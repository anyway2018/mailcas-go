package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterBasic(t *testing.T) {
	rl := newRateLimiter(10, 10, 100)
	defer rl.stop()

	// 初始 burst 允许 10 次突发
	for i := 0; i < 10; i++ {
		if !rl.allow("1.2.3.4") {
			t.Fatalf("第 %d 次请求应放行（burst=10）", i+1)
		}
	}
	// 第 11 次令牌耗尽，应拒绝
	if rl.allow("1.2.3.4") {
		t.Fatal("burst 耗尽后应立即拒绝")
	}
	// 不同 IP 互不影响
	if !rl.allow("5.6.7.8") {
		t.Fatal("不同 IP 应独立限流")
	}
}

func TestRateLimiterNilDisables(t *testing.T) {
	// rate<=0 应返回 nil，表示不限流
	if newRateLimiter(0, 10, 100) != nil {
		t.Fatal("rate=0 应返回 nil（不限流）")
	}
	if newRateLimiter(10, 0, 100) != nil {
		t.Fatal("burst=0 应返回 nil（不限流）")
	}
	// nil 限流器应始终放行
	var rl *rateLimiter
	if !rl.allow("1.2.3.4") {
		t.Fatal("nil 限流器应放行")
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	cfg := &Config{
		RateLimitRPS:    1,
		RateLimitBurst:  1,
		RateLimitMaxIPs: 100,
	}
	srv := &server{
		cfg:         cfg,
		metrics:     newMetrics(),
		logger:      newLogger("error"),
		rateLimiter: newRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, cfg.RateLimitMaxIPs),
	}
	defer srv.rateLimiter.stop()

	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	wrapped := srv.rateLimitMiddleware(next)

	do := func() int {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = "203.0.113.7:12345"
		rec := httptest.NewRecorder()
		wrapped(rec, req)
		return rec.Code
	}

	if code := do(); code != http.StatusOK {
		t.Fatalf("首次请求应放行，实际 %d", code)
	}
	// burst=1，第二次即应 429
	if code := do(); code != http.StatusTooManyRequests {
		t.Fatalf("超限应返回 429，实际 %d", code)
	}
	if called != 1 {
		t.Fatalf("下游 handler 应只被调用 1 次，实际 %d", called)
	}
	if got := srv.metrics.rejected.Load(); got != 1 {
		t.Errorf("应记录 1 次限流拒绝，实际 %d", got)
	}
}

func TestClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.RemoteAddr = "203.0.113.7:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.1")
	req.Header.Set("X-Real-Ip", "198.51.100.2")
	if got := clientIP(req); got != "198.51.100.1" {
		t.Fatalf("应优先取 X-Forwarded-For 首个 IP，实际 %q", got)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/login", nil)
	req2.RemoteAddr = "203.0.113.7:12345"
	req2.Header.Set("X-Real-Ip", "198.51.100.2")
	if got := clientIP(req2); got != "198.51.100.2" {
		t.Fatalf("无 XFF 时应取 X-Real-Ip，实际 %q", got)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/login", nil)
	req3.RemoteAddr = "203.0.113.7:12345"
	if got := clientIP(req3); got != "203.0.113.7" {
		t.Fatalf("无代理头时应取 RemoteAddr IP，实际 %q", got)
	}
}

func TestReadyzAllHealthy(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/serviceValidate":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<serviceResponse><authenticationFailure code="INVALID_TICKET"/></serviceResponse>`))
		case "/cgi-bin/gettoken":
			if r.URL.Query().Get("corpid") == "ww_wecom" {
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_WECOM","expires_in":7200}`))
			} else {
				_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	apiBase := mock.URL + "/cgi-bin"
	cfg := &Config{
		LoginPath:       "/login",
		CASBaseURL:      mock.URL,
		CASValidatePath: "/serviceValidate",
		MailResolver:    "wecom",
		WecomCorpID:     "ww_wecom",
		WecomSecret:     "s1",
		ExmailCorpID:    "ww_exmail",
		ExmailSecret:    "s2",
		HTTPTimeout:     5 * time.Second,
		TokenCacheSkew:  200 * time.Second,
		RateLimitMaxIPs: 100,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:    cfg,
		client: client,
		auth:   &casAuthenticator{client: client, cfg: cfg},
		resolver: &wecomResolver{
			client: client, cfg: cfg, cache: &tokenCache{}, apiBase: apiBase,
			userIDTpl: "{uid}", mailField: "biz_mail",
		},
		target: &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: apiBase},
		logger: newLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	srv.handleReadyz(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("全部依赖健康时应 200，实际 %d，body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Ready  bool         `json:"ready"`
		Checks []readyCheck `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("readyz 返回非法 JSON: %v", err)
	}
	if !body.Ready || len(body.Checks) != 3 {
		t.Fatalf("期望 ready=true 且 3 项检查，实际 ready=%v checks=%d", body.Ready, len(body.Checks))
	}
}

func TestReadyzUnhealthy(t *testing.T) {
	// CAS 端点不可达 -> readyz 应 503
	cfg := &Config{
		CASBaseURL:      "http://127.0.0.1:1", // 立即连接拒绝
		CASValidatePath: "/serviceValidate",
		MailResolver:    "cas",
		HTTPTimeout:     2 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &casAttrResolver{mailAttrs: []string{"email"}},
		target:   &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: "http://127.0.0.1:1/cgi-bin"},
		logger:   newLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	srv.handleReadyz(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("依赖不可达时应 503，实际 %d，body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Ready  bool         `json:"ready"`
		Checks []readyCheck `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("readyz 返回非法 JSON: %v", err)
	}
	if body.Ready {
		t.Fatal("依赖不可达时 ready 应为 false")
	}
}
