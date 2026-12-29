package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fixedURLTarget 是返回固定链接的 LoginTarget 测试替身，
// 用于验证主流程对上游返回链接的域名白名单校验。
type fixedURLTarget struct {
	name string
	url  string
}

func (f fixedURLTarget) Name() string { return f.name }

func (f fixedURLTarget) GetLoginURL(_ context.Context, mail string) (string, error) {
	if strings.TrimSpace(mail) == "" {
		return "", errors.New("空邮箱")
	}
	return f.url, nil
}

// TestValidateLoginURL 锁定登录链接校验规则：
// 必须是绝对 http(s) URL、主机非空，且在配置白名单时必须命中白名单（含子域）。
func TestValidateLoginURL(t *testing.T) {
	allow := []string{"exmail.qq.com", "mail.example.edu.cn"}

	ok := []string{
		"https://exmail.qq.com/cgi-bin/loginpage?code=ONCE",
		"https://mail.example.edu.cn/sso?code=ONCE",
		"https://sub.mail.example.edu.cn/sso", // 子域后缀匹配
	}
	for _, u := range ok {
		if err := validateLoginURL(u, allow); err != nil {
			t.Errorf("合法链接被拒: %s err=%v", u, err)
		}
	}

	bad := []string{
		"",                    // 空
		"   ",                 // 空白
		"javascript:alert(1)", // 危险协议
		"data:text/html,<script>alert(1)</script>", // 危险协议
		"/relative/path",                     // 相对路径
		"https://evil.example.com/sso",       // 不在白名单
		"https://exmail.qq.com.evil.com/sso", // 后缀伪造
	}
	for _, u := range bad {
		if err := validateLoginURL(u, allow); err == nil {
			t.Errorf("非法链接应被拒绝: %q", u)
		}
	}

	// 未配置白名单时只做基本校验（启动会告警提示配置白名单）
	if err := validateLoginURL("https://any.example.com/sso", nil); err != nil {
		t.Errorf("未配置白名单时应只做基本校验，实际 err=%v", err)
	}
	if err := validateLoginURL("javascript:alert(1)", nil); err == nil {
		t.Error("未配置白名单时仍须拒绝危险协议")
	}
}

// TestLoginFlowRejectsDisallowedLoginURL 端到端验证：上游返回的链接不在白名单时，
// 必须跳兜底地址、计入 get_login_url 失败，且绝不把用户重定向到非白名单域名。
func TestLoginFlowRejectsDisallowedLoginURL(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/serviceValidate" {
			_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">` +
				`<cas:authenticationSuccess><cas:user>24548</cas:user><cas:attributes>` +
				`<cas:email>shi@example.edu.cn</cas:email>` +
				`</cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mock.Close()

	cfg := &Config{
		PublicBaseURL:       "https://mailcas.example.edu.cn",
		LoginPath:           "/login",
		CASBaseURL:          mock.URL,
		CASValidatePath:     "/serviceValidate",
		MailAttributes:      []string{"email"},
		FallbackURL:         "https://mail.example.edu.cn/",
		HTTPTimeout:         5 * time.Second,
		TargetURLAllowHosts: []string{"exmail.example.edu.cn"},
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &attrResolver{mailAttrs: cfg.MailAttributes},
		target:   fixedURLTarget{name: "evil", url: "https://evil.example.com/sso?code=ONCE"},
		metrics:  newMetrics(),
		logger:   newLogger("error"),
	}

	req := httptest.NewRequest(http.MethodGet, "/login?ticket=ST-OK", nil)
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("应 302 兜底，实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != cfg.FallbackURL {
		t.Fatalf("非白名单链接必须跳兜底，实际跳到 %q", loc)
	}
	if got := srv.metrics.failureCount("get_login_url"); got != 1 {
		t.Errorf("应计入 get_login_url 失败=1，实际 %d", got)
	}
	if got := srv.metrics.success.Load(); got != 0 {
		t.Errorf("不得计入成功，实际 %d", got)
	}
}

// TestRecoverMiddlewareLoginPathRedirectsToFallback 验证登录入口 panic 时
// 302 到兜底地址而不是暴露 500 错误页；内建运维端点仍如实返回 500。
func TestRecoverMiddlewareLoginPathRedirectsToFallback(t *testing.T) {
	cfg := &Config{LoginPath: "/login", FallbackURL: "https://mail.example.edu.cn/"}
	srv := &server{cfg: cfg, logger: newLogger("error")}
	panicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})
	wrapped := recoverMiddleware(srv, panicHandler)

	cases := map[string]int{
		"/login":    http.StatusFound,
		"/":         http.StatusFound,
		"/healthz":  http.StatusInternalServerError,
		"/metrics":  http.StatusInternalServerError,
		"/whatever": http.StatusInternalServerError,
	}
	for path, want := range cases {
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("path=%s 期望 %d，实际 %d", path, want, rec.Code)
		}
	}
}

// TestLockRefreshRespectsContext 验证刷新锁可被 ctx 取消（v3.7.0）：
// 上游 gettoken 卡住时，等待中的请求必须能及时返回错误，而不是无限期排队。
func TestLockRefreshRespectsContext(t *testing.T) {
	c := &tokenCache{}

	unlock, err := c.lockRefresh(context.Background())
	if err != nil {
		t.Fatalf("首次加锁应成功: %v", err)
	}

	// 锁被占用时：ctx 已取消必须确定性报错
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.lockRefresh(ctx); err == nil {
		t.Fatal("锁被占用且 ctx 已取消时应返回错误")
	}

	// 锁被占用时：ctx 未取消则应阻塞，ctx 取消后立即返回
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer waitCancel()
	start := time.Now()
	if _, err := c.lockRefresh(waitCtx); err == nil {
		t.Fatal("锁被占用时应等待至 ctx 超时并返回错误")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("等待应随 ctx 及时结束，实际耗时 %s", elapsed)
	}

	unlock()

	// 释放后应能再次加锁
	unlock2, err := c.lockRefresh(context.Background())
	if err != nil {
		t.Fatalf("释放后应能再次加锁: %v", err)
	}
	unlock2()
}

// TestStageDurationMetrics 验证分环节耗时指标：已知环节固定输出，
// 未知环节动态新增且不被丢弃（避免接入新协议后指标静默消失）。
func TestStageDurationMetrics(t *testing.T) {
	m := newMetrics()
	m.observeStage("authenticate", 30)
	m.observeStage("resolve", 120)
	m.observeStage("get_login_url", 400)
	m.observeStage("future_stage", 10)

	rec := httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	for _, want := range []string{
		`mailcas_sso_stage_duration_ms_bucket{stage="authenticate",le="50"} 1`,
		`mailcas_sso_stage_duration_ms_bucket{stage="resolve",le="200"} 1`,
		`mailcas_sso_stage_duration_ms_sum{stage="get_login_url"} 400`,
		`mailcas_sso_stage_duration_ms_count{stage="get_login_url"} 1`,
		`mailcas_sso_stage_duration_ms_count{stage="future_stage"} 1`,
		"mailcas_sso_limiter_evicted_total 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics 缺少 %q，实际:\n%s", want, body)
		}
	}

	// 空环节名与负耗时必须被忽略，避免污染指标
	m.observeStage("", 10)
	m.observeStage("authenticate", -1)
	if h := m.stageHist("authenticate"); h.count.Load() != 1 {
		t.Errorf("非法观测不应计数，实际 count=%d", h.count.Load())
	}
}

// TestConfigSecurityOptions 覆盖 v3.7.0 新增配置项的解析与校验。
func TestConfigSecurityOptions(t *testing.T) {
	t.Run("默认值", func(t *testing.T) {
		setValidConfig(t)
		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}
		if cfg.TrustProxy {
			t.Error("TRUST_PROXY 默认应为 false（不信任转发头）")
		}
		if cfg.ReadyCacheTTL != 5*time.Second {
			t.Errorf("READYZ_CACHE_SEC 默认应为 5 秒，实际 %s", cfg.ReadyCacheTTL)
		}
		if len(cfg.TargetURLAllowHosts) != 0 {
			t.Errorf("TARGET_URL_ALLOW_HOSTS 默认应为空，实际 %v", cfg.TargetURLAllowHosts)
		}
	})

	t.Run("可配置", func(t *testing.T) {
		setValidConfig(t)
		t.Setenv("TRUST_PROXY", "true")
		t.Setenv("READYZ_CACHE_SEC", "0")
		t.Setenv("TARGET_URL_ALLOW_HOSTS", "exmail.qq.com, mail.example.edu.cn")
		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}
		if !cfg.TrustProxy {
			t.Error("TRUST_PROXY=true 应生效")
		}
		if cfg.ReadyCacheTTL != 0 {
			t.Errorf("READYZ_CACHE_SEC=0 应关闭缓存，实际 %s", cfg.ReadyCacheTTL)
		}
		if len(cfg.TargetURLAllowHosts) != 2 || cfg.TargetURLAllowHosts[1] != "mail.example.edu.cn" {
			t.Errorf("白名单解析不符: %v", cfg.TargetURLAllowHosts)
		}
	})

	t.Run("非法值拒绝启动", func(t *testing.T) {
		for _, tc := range []struct{ key, val string }{
			{"TRUST_PROXY", "maybe"},
			{"READYZ_CACHE_SEC", "-1"},
			{"READYZ_CACHE_SEC", "abc"},
			{"TARGET_URL_ALLOW_HOSTS", "https://exmail.qq.com"},
			{"TARGET_URL_ALLOW_HOSTS", "exmail.qq.com:443"},
		} {
			setValidConfig(t)
			t.Setenv(tc.key, tc.val)
			if _, err := loadConfig(); err == nil {
				t.Errorf("%s=%q 应校验失败", tc.key, tc.val)
			}
		}
	})
}

// TestReadyzProbePanicDoesNotWedge 验证探测过程 panic 时会被就地消化，
// 且不会让 readyCache 的 running 标记永久为 true（否则后续探测会一直卡住）。
func TestReadyzProbePanicDoesNotWedge(t *testing.T) {
	cfg := &Config{
		CASBaseURL:      "https://cas.example.edu.cn",
		CASValidatePath: "/serviceValidate",
		ReadyCacheTTL:   time.Minute,
	}
	srv := &server{
		cfg:      cfg,
		client:   nil, // 故意为 nil：探测时会触发 panic
		auth:     &casAuthenticator{cfg: cfg},
		resolver: &attrResolver{mailAttrs: []string{"email"}},
		target:   stubTarget{},
		logger:   newLogger("error"),
	}
	srv.readyCache.ttl = cfg.ReadyCacheTTL

	// 连续两次探测都应立即返回（不就绪），而不是第二次卡死在等待中
	for i := 0; i < 2; i++ {
		done := make(chan int, 1)
		go func() {
			rec := httptest.NewRecorder()
			srv.handleReadyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			done <- rec.Code
		}()
		select {
		case code := <-done:
			if code != http.StatusServiceUnavailable {
				t.Errorf("第 %d 次探测应返回 503，实际 %d", i+1, code)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("第 %d 次探测卡住：running 标记未被释放", i+1)
		}
	}
}

// TestReadyzConcurrentProbesMerged 验证并发探测被合并为一次上游调用
// （缓存过期瞬间若 N 个请求各自打一轮上游，缓存等于没有）。
func TestReadyzConcurrentProbesMerged(t *testing.T) {
	var casCalls int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/serviceValidate" {
			atomic.AddInt32(&casCalls, 1)
			time.Sleep(80 * time.Millisecond) // 放大并发窗口
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mock.Close()

	cfg := &Config{
		CASBaseURL:      mock.URL,
		CASValidatePath: "/serviceValidate",
		HTTPTimeout:     2 * time.Second,
		ReadyCacheTTL:   time.Minute,
	}
	srv := &server{
		cfg:      cfg,
		client:   newHTTPClient(cfg.HTTPTimeout),
		auth:     &casAuthenticator{client: newHTTPClient(cfg.HTTPTimeout), cfg: cfg},
		resolver: &attrResolver{mailAttrs: []string{"email"}},
		target:   stubTarget{},
		logger:   newLogger("error"),
	}
	srv.readyCache.ttl = cfg.ReadyCacheTTL

	const n = 10
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			srv.handleReadyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt32(&casCalls); got != 1 {
		t.Fatalf("%d 个并发探测应合并为 1 次上游调用，实际 %d 次", n, got)
	}
}

// TestReadyzClientCancelDoesNotPolluteCache 验证探测与请求生命周期解耦：
// 客户端断开（LB 探活超时 / K8s readinessProbe 超时 / 巡检脚本 Ctrl-C）不得让
// 「不就绪」结果被写入 TTL 缓存，否则实例会在整个 TTL 内对所有后续请求持续返回 503。
func TestReadyzClientCancelDoesNotPolluteCache(t *testing.T) {
	slowCAS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond) // 放大「探测未完成时请求已取消」的窗口
		w.WriteHeader(http.StatusOK)
	}))
	defer slowCAS.Close()

	cfg := &Config{
		CASBaseURL:      slowCAS.URL,
		CASValidatePath: "/p3/serviceValidate",
		HTTPTimeout:     2 * time.Second,
		ReadyCacheTTL:   5 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	srv := &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: &attrResolver{mailAttrs: []string{"email"}},
		target:   stubTarget{},
		logger:   newLogger("error"),
	}
	srv.readyCache.ttl = cfg.ReadyCacheTTL

	// 第一次：请求 ctx 在探测完成前就被取消，模拟客户端断开。
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	checks1, ready1, cached1 := srv.readyzResult(ctx)
	if cached1 {
		t.Fatalf("首次探测不应命中缓存")
	}
	if !ready1 {
		t.Fatalf("探测必须与请求生命周期解耦：上游健康时应就绪，实际 checks=%+v", checks1)
	}

	// 第二次：全新正常请求必须探到真实上游状态，而不是读到被污染的缓存。
	checks2, ready2, _ := srv.readyzResult(context.Background())
	if !ready2 {
		t.Fatalf("客户端取消不得污染缓存：第二次探测应就绪，实际 checks=%+v", checks2)
	}
}

// TestStartupWarnings 验证弱安全姿态会在启动时被明确提示（不阻断启动）。
func TestStartupWarnings(t *testing.T) {
	cfg := &Config{
		PublicBaseURL: "http://mailcas.example.edu.cn",
		CASBaseURL:    "http://auth.example.edu.cn",
		FallbackURL:   "https://mail.example.edu.cn/",
		RateLimitRPS:  20,
	}
	warns := strings.Join(cfg.startupWarnings(), "\n")
	if !strings.Contains(warns, "PUBLIC_BASE_URL 使用 http://") {
		t.Error("HTTP 的 PUBLIC_BASE_URL 应产生启动告警")
	}
	if !strings.Contains(warns, "CAS_BASE_URL 使用 http://") {
		t.Error("HTTP 的 CAS_BASE_URL 应产生启动告警")
	}
	if !strings.Contains(warns, "TARGET_URL_ALLOW_HOSTS") {
		t.Error("未配置链接白名单应产生启动告警")
	}

	// 全 HTTPS + 已配置白名单 + 已启用限流 + 仅监听回环时不应有任何告警
	safe := &Config{
		PublicBaseURL:       "https://mailcas.example.edu.cn",
		CASBaseURL:          "https://auth.example.edu.cn",
		FallbackURL:         "https://mail.example.edu.cn/",
		RateLimitRPS:        20,
		TargetURLAllowHosts: []string{"exmail.qq.com"},
		ListenAddr:          "127.0.0.1:8080",
	}
	if got := safe.startupWarnings(); len(got) != 0 {
		t.Errorf("安全配置不应产生告警，实际: %v", got)
	}
}

// TestStartupWarningListenAddr 验证运维端点暴露风险告警：
// /metrics 与 /readyz 无鉴权，监听所有网卡时必须明确提示（v3.9.3 新增）。
func TestStartupWarningListenAddr(t *testing.T) {
	base := func(addr string) *Config {
		return &Config{
			PublicBaseURL:       "https://mailcas.example.edu.cn",
			CASBaseURL:          "https://auth.example.edu.cn",
			FallbackURL:         "https://mail.example.edu.cn/",
			RateLimitRPS:        20,
			TargetURLAllowHosts: []string{"exmail.qq.com"},
			ListenAddr:          addr,
		}
	}
	for _, addr := range []string{":8080", "0.0.0.0:8080", "[::]:8080", ""} {
		warns := strings.Join(base(addr).startupWarnings(), "\n")
		if !strings.Contains(warns, "LISTEN_ADDR") {
			t.Errorf("ListenAddr=%q 监听所有网卡应产生告警，实际: %s", addr, warns)
		}
	}
	for _, addr := range []string{"127.0.0.1:8080", "10.0.0.5:8080", "localhost:8080"} {
		if got := base(addr).startupWarnings(); len(got) != 0 {
			t.Errorf("ListenAddr=%q 仅监听特定地址不应告警，实际: %v", addr, got)
		}
	}
}
