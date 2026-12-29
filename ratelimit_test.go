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
	// nil 限流器的 reap / stop 也不得 panic
	rl.reap(time.Minute)
	rl.stop()
}

// TestRateLimiterEvictsOldestInsteadOfRejecting 锁定 v3.7.0 的关键安全修复：
// 桶表达到 maxIPs 上限时必须淘汰最久未访问的桶，而不是拒绝新 IP。
//
// 旧实现直接返回 false：攻击者只要用大量伪造/代理 IP 填满桶表，
// 之后所有真实师生的请求都会因「新建桶被拒」而失败，等于把一个廉价请求
// 放大成全站拒绝服务。
func TestRateLimiterEvictsOldestInsteadOfRejecting(t *testing.T) {
	rl := newRateLimiter(10, 10, 2)
	defer rl.stop()

	if !rl.allow("1.1.1.1") {
		t.Fatal("第一个 IP 应放行")
	}
	// 让第二个桶的时间戳更晚，保证淘汰顺序确定
	time.Sleep(2 * time.Millisecond)
	if !rl.allow("2.2.2.2") {
		t.Fatal("第二个 IP 应放行")
	}

	// 第三个 IP：桶表已满，必须淘汰最久未访问的 1.1.1.1 并放行，而不是拒绝
	if !rl.allow("3.3.3.3") {
		t.Fatal("桶表已满时新 IP 应放行（淘汰最久未访问的桶），不得硬拒绝")
	}
	if got := rl.evicted.Load(); got != 1 {
		t.Fatalf("应淘汰 1 个桶，实际 %d", got)
	}
	rl.mu.Lock()
	_, oldStillThere := rl.buckets["1.1.1.1"]
	_, newThere := rl.buckets["3.3.3.3"]
	rl.mu.Unlock()
	if oldStillThere {
		t.Error("最久未访问的桶应被淘汰")
	}
	if !newThere {
		t.Error("新 IP 的桶应已建立")
	}
}

// TestRateLimiterReap 覆盖 reap 清理逻辑（此前零覆盖）：
// 超过 idle 未访问的桶必须被删除，未超时的桶必须保留。
func TestRateLimiterReap(t *testing.T) {
	rl := newRateLimiter(10, 10, 100)
	defer rl.stop()

	rl.allow("fresh")
	// 手工构造一个「很久没访问」的桶
	rl.mu.Lock()
	rl.buckets["stale"] = &tokenBucket{tokens: 10, lastRefill: time.Now().Add(-time.Hour)}
	rl.mu.Unlock()

	rl.reap(10 * time.Minute)

	rl.mu.Lock()
	_, freshOK := rl.buckets["fresh"]
	_, staleOK := rl.buckets["stale"]
	rl.mu.Unlock()

	if !freshOK {
		t.Error("未过期的桶不应被清理")
	}
	if staleOK {
		t.Error("超过 idle 未访问的桶应被清理")
	}
}

// newRateLimitTestServer 构造一个仅用于限流中间件测试的 server。
func newRateLimitTestServer(t *testing.T, rps, burst int) *server {
	t.Helper()
	cfg := &Config{
		RateLimitRPS:    rps,
		RateLimitBurst:  burst,
		RateLimitMaxIPs: 100,
		FallbackURL:     "https://mail.example.edu.cn/",
		LoginPath:       "/login",
	}
	client := newHTTPClient(2 * time.Second)
	return &server{
		cfg:         cfg,
		client:      client,
		auth:        &casAuthenticator{client: client, cfg: cfg},
		metrics:     newMetrics(),
		logger:      newLogger("error"),
		rateLimiter: newRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, cfg.RateLimitMaxIPs),
	}
}

// TestRateLimitMiddlewareRedirectsToFallback 验证超限时不再返回裸 429 错误页，
// 而是 302 到兜底地址（与项目「绝不向用户暴露错误页」的原则一致）。
func TestRateLimitMiddlewareRedirectsToFallback(t *testing.T) {
	srv := newRateLimitTestServer(t, 1, 1)
	defer srv.rateLimiter.stop()

	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	wrapped := srv.rateLimitMiddleware(next)

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-1", nil)
		req.RemoteAddr = "203.0.113.7:12345"
		rec := httptest.NewRecorder()
		wrapped(rec, req)
		return rec
	}

	if rec := do(); rec.Code != http.StatusOK {
		t.Fatalf("首次请求应放行，实际 %d", rec.Code)
	}
	rec := do()
	if rec.Code != http.StatusFound {
		t.Fatalf("超限应 302 跳兜底（不暴露错误页），实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != srv.cfg.FallbackURL {
		t.Fatalf("超限应跳兜底地址，实际 %q", loc)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("超限响应应带 Retry-After 头")
	}
	if called != 1 {
		t.Fatalf("下游 handler 应只被调用 1 次，实际 %d", called)
	}
	if got := srv.metrics.rejected.Load(); got != 1 {
		t.Errorf("应记录 1 次限流拒绝，实际 %d", got)
	}
}

// TestRateLimitMiddlewareSkipsCredentialless 验证「未携带凭据」的请求不消耗令牌：
// 它们只会 302 到认证中心登录页，不触发任何上游调用。
func TestRateLimitMiddlewareSkipsCredentialless(t *testing.T) {
	srv := newRateLimitTestServer(t, 1, 1)
	defer srv.rateLimiter.stop()

	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	wrapped := srv.rateLimitMiddleware(next)

	// burst=1，但连续 5 个无 ticket 请求都应放行且不消耗令牌
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = "203.0.113.7:12345"
		rec := httptest.NewRecorder()
		wrapped(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 个无凭据请求应放行，实际 %d", i+1, rec.Code)
		}
	}
	if called != 5 {
		t.Fatalf("下游 handler 应被调用 5 次，实际 %d", called)
	}
	if got := srv.metrics.rejected.Load(); got != 0 {
		t.Errorf("无凭据请求不应被限流，实际拒绝 %d 次", got)
	}

	// 令牌未被消耗：带 ticket 的请求仍应放行
	req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-1", nil)
	req.RemoteAddr = "203.0.113.7:12345"
	rec := httptest.NewRecorder()
	wrapped(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("带凭据请求应放行（令牌未被无凭据请求消耗），实际 %d", rec.Code)
	}
}

// TestClientIP 锁定 v3.7.0 的 IP 提取语义：
//   - trustProxy=false（默认）：完全忽略 XFF / X-Real-Ip，只用 RemoteAddr；
//   - trustProxy=true：取 XFF 最右侧（最近一跳可信代理写入），而非可伪造的最左侧。
func TestClientIP(t *testing.T) {
	newReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = "203.0.113.7:12345"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.1")
		req.Header.Set("X-Real-Ip", "198.51.100.2")
		return req
	}

	// 默认不信任代理头：伪造的 XFF 不得影响限流分片
	if got := clientIP(newReq(), false); got != "203.0.113.7" {
		t.Fatalf("trustProxy=false 时应只用 RemoteAddr，实际 %q", got)
	}

	// 信任代理时取最右侧（10.0.0.1），而不是可被客户端伪造的最左侧
	if got := clientIP(newReq(), true); got != "10.0.0.1" {
		t.Fatalf("trustProxy=true 时应取 XFF 最右侧，实际 %q", got)
	}

	// 信任代理但无 XFF 时退回 X-Real-Ip
	req2 := httptest.NewRequest(http.MethodGet, "/login", nil)
	req2.RemoteAddr = "203.0.113.7:12345"
	req2.Header.Set("X-Real-Ip", "198.51.100.2")
	if got := clientIP(req2, true); got != "198.51.100.2" {
		t.Fatalf("无 XFF 时应取 X-Real-Ip，实际 %q", got)
	}

	// 两者都没有时退回 RemoteAddr
	req3 := httptest.NewRequest(http.MethodGet, "/login", nil)
	req3.RemoteAddr = "203.0.113.7:12345"
	if got := clientIP(req3, true); got != "203.0.113.7" {
		t.Fatalf("无代理头时应取 RemoteAddr IP，实际 %q", got)
	}
}

// TestMaskIP 验证日志中的客户端 IP 已脱敏（不记录完整个人可识别信息）。
func TestMaskIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":                  "203.0.113.x",
		"10.1.2.3":                     "10.1.2.x",
		"unknown":                      "unknown",
		"":                             "unknown",
		"not-an-ip":                    "invalid",
		"2001:db8:85a3::8a2e:370:7334": "2001:db8:85a3::x",
		"::1":                          "ipv6:x",
	}
	for in, want := range cases {
		if got := maskIP(in); got != want {
			t.Errorf("maskIP(%q)=%q, want %q", in, got, want)
		}
	}
}

// TestFactories 覆盖三个工厂函数（此前零覆盖）：合法配置返回对应实现，
// 未知取值必须返回错误而不是静默回落到默认实现。
func TestFactories(t *testing.T) {
	client := newHTTPClient(2 * time.Second)

	t.Run("authenticator", func(t *testing.T) {
		a, err := newAuthenticator(&Config{AuthProvider: "cas"}, client)
		if err != nil || a.Name() != "cas" {
			t.Fatalf("cas 应返回 casAuthenticator: name=%v err=%v", a, err)
		}
		// 空值兼容旧部署
		if a, err := newAuthenticator(&Config{}, client); err != nil || a.Name() != "cas" {
			t.Fatalf("空 AUTH_PROVIDER 应兜底为 cas: err=%v", err)
		}
		if _, err := newAuthenticator(&Config{AuthProvider: "oidc"}, client); err == nil {
			t.Fatal("未注册协议应报错")
		}
	})

	t.Run("resolver", func(t *testing.T) {
		r, err := newMailResolver(&Config{MailResolver: "wecom", WecomUserIDTemplate: "{uid}"}, client)
		if err != nil {
			t.Fatalf("wecom 应成功: %v", err)
		}
		if _, ok := r.(*wecomResolver); !ok {
			t.Fatalf("应返回 wecomResolver，实际 %T", r)
		}
		r, err = newMailResolver(&Config{MailResolver: "cas", CASMailAttributes: []string{"email"}}, client)
		if err != nil {
			t.Fatalf("cas 应成功: %v", err)
		}
		if _, ok := r.(*casAttrResolver); !ok {
			t.Fatalf("应返回 casAttrResolver，实际 %T", r)
		}
		if _, err := newMailResolver(&Config{MailResolver: "ldap"}, client); err == nil {
			t.Fatal("未注册来源应报错")
		}
	})

	t.Run("target", func(t *testing.T) {
		tg, err := newLoginTarget(&Config{MailTarget: "tencent"}, client)
		if err != nil || tg.Name() != "tencent" {
			t.Fatalf("tencent 应返回 exmailClient: name=%v err=%v", tg, err)
		}
		tg, err = newLoginTarget(&Config{MailTarget: "netease"}, client)
		if err != nil || tg.Name() != "netease" {
			t.Fatalf("netease 应返回 neteaseExmailClient: name=%v err=%v", tg, err)
		}
		if _, ok := tg.(*neteaseExmailClient); !ok {
			t.Fatalf("netease 应返回 neteaseExmailClient，实际 %T", tg)
		}
		if _, err := newLoginTarget(&Config{MailTarget: "unknown"}, client); err == nil {
			t.Fatal("未注册目标应报错")
		}
	})
}

// TestReadyzAllHealthy 验证全部依赖健康时返回 200 且包含三项检查。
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

// TestReadyzUnhealthy 验证 CAS 端点不可达时返回 503 且 ready=false。
func TestReadyzUnhealthy(t *testing.T) {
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

// TestReadyzCacheAvoidsRepeatedUpstreamCalls 验证 v3.7.0 的探测结果缓存：
// TTL 内重复探测不得再次打上游（否则高频探测会放大上游压力并污染业务指标）。
func TestReadyzCacheAvoidsRepeatedUpstreamCalls(t *testing.T) {
	var casCalls int
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/serviceValidate" {
			casCalls++
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mock.Close()

	cfg := &Config{
		CASBaseURL:      mock.URL,
		CASValidatePath: "/serviceValidate",
		MailResolver:    "cas",
		HTTPTimeout:     2 * time.Second,
		ReadyCacheTTL:   time.Minute,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &casAttrResolver{mailAttrs: []string{"email"}},
		target:   stubTarget{},
		logger:   newLogger("error"),
	}
	srv.readyCache.ttl = cfg.ReadyCacheTTL

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		srv.handleReadyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if i > 0 && rec.Header().Get("X-Readyz-Cache") != "hit" {
			t.Fatalf("第 %d 次探测应命中缓存，实际头=%q", i+1, rec.Header().Get("X-Readyz-Cache"))
		}
	}
	if casCalls != 1 {
		t.Fatalf("TTL 内 5 次探测应只打上游 1 次，实际 %d 次", casCalls)
	}
}
