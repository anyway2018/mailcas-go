package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// newWarmupServer 构造一个指向 httptest 的 server，用于验证预热行为。
func newWarmupServer(t *testing.T, apiBase string, resolver MailResolver, target LoginTarget, cfg *Config) *server {
	t.Helper()
	client := newHTTPClient(5 * time.Second)
	return &server{
		cfg:      cfg,
		client:   client,
		auth:     &casAuthenticator{client: client, cfg: cfg},
		resolver: resolver,
		target:   target,
		metrics:  newMetrics(),
		logger:   newLogger("error"),
	}
}

// TestWarmupSuccess 验证预热成功后 token 已写入缓存，
// 后续首个真实请求直接命中缓存、不再打上游 gettoken。
func TestWarmupSuccess(t *testing.T) {
	var tokenCalls int
	apiBase := newWecomTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			tokenCalls++
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK","expires_in":7200}`))
		case "/cgi-bin/user/get":
			_, _ = w.Write([]byte(`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","status":1}`))
		}
	})

	cfg := testWecomConfig()
	// 共享同一个 token 缓存，才能观察到预热对后续请求的收益
	sharedCache := &tokenCache{}
	r := &wecomResolver{
		client: newHTTPClient(5 * time.Second), cfg: cfg, cache: sharedCache,
		apiBase: apiBase, userIDTpl: "{uid}", mailField: "biz_mail",
	}
	srv := newWarmupServer(t, apiBase, r, nil, cfg)

	srv.warmup(context.Background())

	if tokenCalls != 1 {
		t.Fatalf("预热应触发 1 次 gettoken，实际 %d", tokenCalls)
	}
	if got := sharedCache.get(); got != "TOK" {
		t.Fatalf("预热后缓存应持有 token，实际 %q", got)
	}

	// 预热后再解析，应命中缓存，不再打上游
	if _, err := r.Resolve(context.Background(), Identity{UID: "24548"}); err != nil {
		t.Fatalf("预热后解析失败: %v", err)
	}
	if tokenCalls != 1 {
		t.Errorf("预热后首个请求应命中缓存，gettoken 仍应为 1 次，实际 %d", tokenCalls)
	}
}

// TestWarmupFailureDoesNotPanic 验证上游不可达时预热失败也不阻塞、不 panic。
// 预热只是优化，绝不能成为启动阻塞点。
func TestWarmupFailureDoesNotPanic(t *testing.T) {
	cfg := &Config{
		WecomCorpID:    "ww_example",
		WecomSecret:    "secret_example",
		TokenCacheSkew: 200 * time.Second,
		HTTPTimeout:    time.Second,
	}
	r := &wecomResolver{
		client: newHTTPClient(time.Second), cfg: cfg, cache: &tokenCache{},
		apiBase:   "http://127.0.0.1:1/cgi-bin", // 立即连接拒绝
		userIDTpl: "{uid}", mailField: "biz_mail",
	}
	srv := newWarmupServer(t, "", r, nil, cfg)

	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("预热失败不得 panic: %v", rec)
		}
	}()
	srv.warmup(context.Background())
}

// TestWarmupSkipsNonProberTarget 验证未实现 targetProber 的目标会被跳过而非报错。
func TestWarmupSkipsNonProberTarget(t *testing.T) {
	cfg := &Config{TokenCacheSkew: 200 * time.Second}
	srv := newWarmupServer(t, "", &casAttrResolver{mailAttrs: []string{"email"}}, stubTarget{}, cfg)

	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("跳过非 prober 目标时不得 panic: %v", rec)
		}
	}()
	srv.warmup(context.Background())
}

// stubTarget 是未实现 targetProber 的 LoginTarget 测试替身。
type stubTarget struct{}

func (stubTarget) Name() string { return "stub" }

func (stubTarget) GetLoginURL(_ context.Context, mail string) (string, error) {
	if strings.TrimSpace(mail) == "" {
		return "", context.Canceled
	}
	return "https://stub.example.com/sso", nil
}
