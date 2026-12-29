package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 本文件覆盖「依赖装配层」——newServer 负责把配置装配成完整 server，
// 是唯一把认证层 / 来源层 / 目标层 / 限流 / 审计 / 指标串起来的地方。
// 该层此前完全无测试覆盖（0%），一旦装配漏项（如忘记绑定限流器、审计降级未生效），
// 单元测试全绿也发现不了，只能等到线上才暴露。

// newAssemblyConfig 返回一份可直接喂给 newServer 的合法配置（腾讯目标）。
func newAssemblyConfig(t *testing.T) *Config {
	t.Helper()
	return &Config{
		SchoolName:          "example",
		ListenAddr:          "127.0.0.1:8080",
		PublicBaseURL:       "https://mailcas.example.edu.cn",
		LoginPath:           "/login",
		CASBaseURL:          "https://auth.example.edu.cn",
		CASLoginPath:        "/login",
		CASValidatePath:     "/p3/serviceValidate",
		MailTarget:          "tencent",
		AuthProvider:        "cas",
		MailAttributes:      []string{"email", "mail"},
		ExmailCorpID:        "ww_example",
		ExmailSecret:        "login_secret_example",
		FallbackURL:         "https://mail.example.edu.cn/",
		HTTPTimeout:         5 * time.Second,
		TokenCacheSkew:      200 * time.Second,
		LogLevel:            "error",
		RateLimitRPS:        20,
		RateLimitBurst:      100,
		RateLimitMaxIPs:     10000,
		ReadyCacheTTL:       5 * time.Second,
		TargetURLAllowHosts: []string{"exmail.qq.com"},
	}
}

// TestNewServerAssemblesAllDependencies 验证 newServer 把三层依赖、限流器、
// 指标、就绪缓存与审计器全部装配到位，且 readyCache TTL 来自配置。
func TestNewServerAssemblesAllDependencies(t *testing.T) {
	cfg := newAssemblyConfig(t)
	srv, err := newServer(cfg, newLogger("error"))
	if err != nil {
		t.Fatalf("newServer 应成功: %v", err)
	}
	t.Cleanup(func() {
		if srv.rateLimiter != nil {
			srv.rateLimiter.stop()
		}
		_ = srv.auditor.close()
	})

	if srv.cfg != cfg || srv.client == nil || srv.logger == nil {
		t.Fatal("基础依赖（cfg / client / logger）应已装配")
	}
	if srv.auth == nil || srv.auth.Name() != "cas" {
		t.Fatalf("认证层应装配为 cas，实际: %+v", srv.auth)
	}
	if srv.resolver == nil {
		t.Fatal("来源层应已装配")
	}
	if srv.target == nil || srv.target.Name() != "tencent" {
		t.Fatalf("目标层应装配为 tencent，实际: %+v", srv.target)
	}
	if srv.rateLimiter == nil {
		t.Fatal("限流器应已装配（RATE_LIMIT_RPS>0）")
	}
	if srv.metrics == nil || srv.metrics.limiter != srv.rateLimiter {
		t.Fatal("指标应已绑定限流器（供 /metrics 输出淘汰计数）")
	}
	if srv.readyCache.ttl != cfg.ReadyCacheTTL {
		t.Errorf("readyCache.ttl=%s，应等于配置 %s", srv.readyCache.ttl, cfg.ReadyCacheTTL)
	}
	if srv.auditor != nil {
		t.Error("未配置 AUDIT_LOG_PATH 时审计器应为 nil")
	}
}

// TestNewServerNeteaseTarget 验证 MAIL_TARGET=netease 时目标层装配为网易实现。
func TestNewServerNeteaseTarget(t *testing.T) {
	cfg := newAssemblyConfig(t)
	cfg.MailTarget = "netease"
	cfg.ExmailCorpID = ""
	cfg.ExmailSecret = ""
	cfg.NeteaseAppID = "app_id_example"
	cfg.NeteaseAuthCode = "auth_code_example"
	cfg.NeteaseOrgOpenID = "org_open_id_example"

	srv, err := newServer(cfg, newLogger("error"))
	if err != nil {
		t.Fatalf("newServer 应成功: %v", err)
	}
	t.Cleanup(func() {
		if srv.rateLimiter != nil {
			srv.rateLimiter.stop()
		}
	})
	if srv.target.Name() != "netease" {
		t.Fatalf("目标层应为 netease，实际 %q", srv.target.Name())
	}
}

// TestNewServerRateLimitDisabled 验证限流关闭时 rateLimiter 为 nil，
// 且指标侧的 limiter 引用同步为 nil（/metrics 输出 0 而非 panic）。
func TestNewServerRateLimitDisabled(t *testing.T) {
	cfg := newAssemblyConfig(t)
	cfg.RateLimitRPS = 0
	cfg.RateLimitBurst = 0

	srv, err := newServer(cfg, newLogger("error"))
	if err != nil {
		t.Fatalf("newServer 应成功: %v", err)
	}
	if srv.rateLimiter != nil {
		t.Fatal("限流关闭时 rateLimiter 应为 nil")
	}
	if srv.metrics.limiter != nil {
		t.Fatal("限流关闭时 metrics.limiter 应为 nil")
	}
	rec := httptest.NewRecorder()
	srv.metrics.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "mailcas_sso_limiter_evicted_total 0") {
		t.Errorf("限流关闭时仍应输出淘汰计数 0: %s", rec.Body.String())
	}
}

// TestNewServerAuditLogEnabled 验证配置 AUDIT_LOG_PATH 后审计器被装配并可写。
func TestNewServerAuditLogEnabled(t *testing.T) {
	cfg := newAssemblyConfig(t)
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")

	srv, err := newServer(cfg, newLogger("error"))
	if err != nil {
		t.Fatalf("newServer 应成功: %v", err)
	}
	t.Cleanup(func() {
		if srv.rateLimiter != nil {
			srv.rateLimiter.stop()
		}
		_ = srv.auditor.close()
	})
	if srv.auditor == nil {
		t.Fatal("配置 AUDIT_LOG_PATH 后审计器应已装配")
	}
	srv.auditor.record(auditRecord{UID: "24548", Event: "sso_success"})
	raw, err := os.ReadFile(cfg.AuditLogPath)
	if err != nil || !strings.Contains(string(raw), "sso_success") {
		t.Fatalf("审计记录应已写入: err=%v body=%s", err, raw)
	}
}

// TestNewServerAuditUnwritableDegrades 验证审计日志不可写时**不拒绝启动**，
// 而是降级为 nil 审计器（常规日志仍完整）。这是 v3.9.3 的关键行为：
// 容器默认 read_only 且未挂载卷时，配了 AUDIT_LOG_PATH 不应让整个登录服务起不来。
func TestNewServerAuditUnwritableDegrades(t *testing.T) {
	cfg := newAssemblyConfig(t)
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "no-such-dir", "audit.jsonl")

	srv, err := newServer(cfg, newLogger("error"))
	if err != nil {
		t.Fatalf("审计不可写不应拒绝启动，实际: %v", err)
	}
	t.Cleanup(func() {
		if srv.rateLimiter != nil {
			srv.rateLimiter.stop()
		}
	})
	if srv.auditor != nil {
		t.Fatal("审计不可写时应降级为 nil 审计器")
	}
	// 降级后 record 必须是安全的空操作（nil 接收者），不能 panic。
	srv.auditor.record(auditRecord{UID: "24548", Event: "sso_success"})
	if err := srv.auditor.close(); err != nil {
		t.Errorf("nil 审计器 close 应返回 nil: %v", err)
	}
}

// TestNewServerRejectsUnregisteredAuthProvider 验证未注册协议在装配层被拒绝。
func TestNewServerRejectsUnregisteredAuthProvider(t *testing.T) {
	cfg := newAssemblyConfig(t)
	cfg.AuthProvider = "oidc"
	if _, err := newServer(cfg, newLogger("error")); err == nil {
		t.Fatal("未注册认证协议应在 newServer 被拒绝")
	}
}

// TestNeteaseProbeToken 验证网易目标层的 targetProber 实现：
// 首次探测打上游取 ssoAuthToken，命中缓存后不再产生额外上游调用。
// 该方法此前 0% 覆盖，而 /readyz、--check-config 与启动预热都依赖它。
func TestNeteaseProbeToken(t *testing.T) {
	var tokenCalls int
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/pub/token/ssoAuthToken" {
			tokenCalls++
			_, _ = w.Write([]byte(`{"code":0,"success":true,"message":"","data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	c := newNeteaseClient(apiBase)

	if err := c.probeToken(context.Background()); err != nil {
		t.Fatalf("首次探测应成功: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("首次探测应打上游 1 次，实际 %d 次", tokenCalls)
	}
	// 命中缓存后不应再打上游
	if err := c.probeToken(context.Background()); err != nil {
		t.Fatalf("二次探测应命中缓存: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("命中缓存时不应打上游，实际累计 %d 次", tokenCalls)
	}
}

// TestNeteaseProbeTokenUpstreamError 验证上游失败时探测返回错误（供 /readyz 判不就绪）。
func TestNeteaseProbeTokenUpstreamError(t *testing.T) {
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":40001,"success":false,"message":"invalid authCode"}`))
	})
	c := newNeteaseClient(apiBase)
	if err := c.probeToken(context.Background()); err == nil {
		t.Fatal("上游失败时探测应返回 error")
	}
}

// TestNeteaseProbeTokenCancelledContext 验证 ctx 已取消时探测立即失败，不挂住。
func TestNeteaseProbeTokenCancelledContext(t *testing.T) {
	apiBase := newNeteaseTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"success":true,"data":{"ssoAuthToken":"SSO_TOK","ssoAuthTokenExpiredTime":7200}}`))
	})
	c := newNeteaseClient(apiBase)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.probeToken(ctx); err == nil {
		t.Fatal("ctx 已取消时探测应返回 error")
	}
}

// TestMetricsSetLimiterExposesEvicted 验证 setLimiter 把限流器淘汰计数暴露到 /metrics。
// 该方法此前 0% 覆盖，而它是「来源 IP 数超限」这一运维信号的唯一出口。
func TestMetricsSetLimiterExposesEvicted(t *testing.T) {
	m := newMetrics()
	rec := httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "mailcas_sso_limiter_evicted_total 0") {
		t.Fatalf("未绑定限流器时应输出 0: %s", rec.Body.String())
	}

	rl := newRateLimiter(1, 1, 1)
	t.Cleanup(rl.stop)
	rl.evicted.Add(7)
	m.setLimiter(rl)

	rec = httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "mailcas_sso_limiter_evicted_total 7") {
		t.Fatalf("绑定限流器后应输出其淘汰计数: %s", rec.Body.String())
	}
}

// 确保本文件用到的 slog 类型在编译期被引用（newLogger 返回 *slog.Logger）。
var _ *slog.Logger = newLogger("error")
