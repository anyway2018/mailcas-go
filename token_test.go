package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenCacheGetSetInvalidate(t *testing.T) {
	c := &tokenCache{}
	if c.get() != "" {
		t.Fatal("新缓存应为空")
	}
	c.set("TOK1", time.Hour)
	if c.get() != "TOK1" {
		t.Fatal("应命中 TOK1")
	}
	c.invalidate()
	if c.get() != "" {
		t.Fatal("失效后应为空")
	}
}

func TestTokenCacheExpiry(t *testing.T) {
	c := &tokenCache{}
	c.set("TOK1", 20*time.Millisecond)
	if c.get() != "TOK1" {
		t.Fatal("未过期应命中")
	}
	time.Sleep(30 * time.Millisecond)
	if c.get() != "" {
		t.Fatal("过期后应为空")
	}
}

// isTokenExpired 的正反例已在 wecom_test.go 的 TestIsTokenExpired 中完整覆盖，
// 此处不再重复断言（避免同一语义两处维护）。

// TestTokenCacheConcurrentRefresh 验证并发刷新时只有一次上游 gettoken 真正执行。
//
// 注意：这里调用的是**真实的** wecomResolver.accessToken，而不是在测试里重新实现
// 一遍刷新逻辑。旧版测试自行模拟「get -> lockRefresh -> 二次 get -> 上游 -> set」
// 并断言自己那遍实现的结果，生产的 accessToken 从未在并发下被执行过，
// 从而掩盖了「stale 重试路径跳过二次检查导致惊群」的真实缺陷
// （实测旧实现 20 并发 -> 20 次上游调用）。
func TestTokenCacheConcurrentRefresh(t *testing.T) {
	var upstreamCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gettoken" {
			upstreamCalls.Add(1)
			time.Sleep(50 * time.Millisecond) // 模拟上游 RTT，放大并发窗口
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK-CONCURRENT","expires_in":7200}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := &Config{WecomCorpID: "ww1", WecomSecret: "s", TokenCacheSkew: 200 * time.Second}
	r := &wecomResolver{
		client: srv.Client(), cfg: cfg, cache: &tokenCache{},
		apiBase: srv.URL, userIDTpl: "{uid}", mailField: "biz_mail",
	}

	const workers = 50
	tokens := make([]string, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			tok, err := r.accessToken(context.Background(), "")
			if err != nil {
				t.Errorf("accessToken 失败: %v", err)
				return
			}
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()

	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("并发刷新应只请求上游 1 次，实际 %d 次", got)
	}
	// 所有 goroutine 都应拿到同一个有效 token
	for i, tok := range tokens {
		if tok != "TOK-CONCURRENT" {
			t.Fatalf("goroutine %d 拿到 %q，期望 TOK-CONCURRENT", i, tok)
		}
	}
}

// TestAccessTokenStaleConverges 锁定本次修复的核心回归：
// N 个并发请求同时携带同一个已被上游拒绝的 stale token 时，
// 必须收敛为 1 次上游 gettoken，其余 goroutine 复用刷新后的新 token。
// 旧实现（force=true 跳过二次 get）在此场景下会打出 N 次上游调用。
func TestAccessTokenStaleConverges(t *testing.T) {
	var upstreamCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gettoken" {
			upstreamCalls.Add(1)
			time.Sleep(50 * time.Millisecond)
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"NEWTOK","expires_in":7200}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := &Config{WecomCorpID: "ww1", WecomSecret: "s", TokenCacheSkew: 200 * time.Second}
	r := &wecomResolver{
		client: srv.Client(), cfg: cfg, cache: &tokenCache{},
		apiBase: srv.URL, userIDTpl: "{uid}", mailField: "biz_mail",
	}
	r.cache.set("STALETOK", time.Hour) // 缓存里是已被上游拒绝的 token

	const workers = 50
	tokens := make([]string, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			tok, err := r.accessToken(context.Background(), "STALETOK")
			if err != nil {
				t.Errorf("accessToken 失败: %v", err)
				return
			}
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()

	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("stale 并发重试应只请求上游 1 次，实际 %d 次（惊群未收敛）", got)
	}
	for i, tok := range tokens {
		if tok != "NEWTOK" {
			t.Fatalf("goroutine %d 拿到 %q，期望 NEWTOK", i, tok)
		}
	}
}

// TestAccessTokenStaleRefreshesWhenCacheUnchanged 确认收敛不等于跳过刷新：
// 若缓存里仍是那个 stale token（没人刷新过），本 goroutine 必须真的去打上游。
func TestAccessTokenStaleRefreshesWhenCacheUnchanged(t *testing.T) {
	var upstreamCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		_, _ = w.Write([]byte(`{"errcode":0,"access_token":"FRESH","expires_in":7200}`))
	}))
	defer srv.Close()

	cfg := &Config{WecomCorpID: "ww1", WecomSecret: "s", TokenCacheSkew: 200 * time.Second}
	r := &wecomResolver{
		client: srv.Client(), cfg: cfg, cache: &tokenCache{},
		apiBase: srv.URL, userIDTpl: "{uid}", mailField: "biz_mail",
	}
	r.cache.set("STALETOK", time.Hour)

	tok, err := r.accessToken(context.Background(), "STALETOK")
	if err != nil {
		t.Fatalf("应成功刷新: %v", err)
	}
	if tok != "FRESH" {
		t.Fatalf("stale 未变时应真正刷新，got %q", tok)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("应请求上游 1 次，实际 %d 次", upstreamCalls.Load())
	}
}
