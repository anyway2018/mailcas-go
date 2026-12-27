package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newExmailTestServer 启动 httptest 服务并返回其 API 基址（含 /cgi-bin 路径）。
// 测试通过 exmailClient.apiBase 字段注入该地址，不再修改包级全局变量。
func newExmailTestServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL + "/cgi-bin"
}

func testExmailConfig() *Config {
	return &Config{
		ExmailCorpID:   "ww_example",
		ExmailSecret:   "login_secret_example",
		TokenCacheSkew: 200 * time.Second,
	}
}

// newExmailClient 用测试 API 基址构造一个 exmailClient。
// 使用生产同款 newHTTPClient（含超时与 TLS 配置），避免测试验证的是
// 「无超时的 http.DefaultClient」这一与生产不一致的行为。
func newExmailClient(apiBase string) *exmailClient {
	return &exmailClient{
		client:  newHTTPClient(5 * time.Second),
		cfg:     testExmailConfig(),
		cache:   &tokenCache{},
		apiBase: apiBase,
	}
}

func TestGetLoginURLSuccessAndCache(t *testing.T) {
	var tokenCalls, urlCalls int
	apiBase := newExmailTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			tokenCalls++
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
		case "/cgi-bin/service/get_login_url":
			urlCalls++
			if r.URL.Query().Get("access_token") != "TOK_EXMAIL" ||
				r.URL.Query().Get("userid") != "shi@example.edu.cn" {
				t.Errorf("get_login_url 参数不符: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
		}
	})

	e := newExmailClient(apiBase)
	for i := 0; i < 3; i++ {
		got, err := e.getLoginURL(context.Background(), "shi@example.edu.cn")
		if err != nil || got != "https://exmail.example.edu.cn/sso?code=ONCE" {
			t.Fatalf("第 %d 次 getLoginURL 失败: got=%q err=%v", i, got, err)
		}
	}
	// token 应只获取一次（缓存命中），login_url 每次实时换取（不可缓存）
	if tokenCalls != 1 || urlCalls != 3 {
		t.Fatalf("预期 gettoken=1, get_login_url=3，实际 %d/%d", tokenCalls, urlCalls)
	}
}

func TestGetLoginURLTokenRefresh(t *testing.T) {
	var tokenCalls, urlCalls int
	apiBase := newExmailTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			tokenCalls++
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
		case "/cgi-bin/service/get_login_url":
			urlCalls++
			if urlCalls == 1 {
				_, _ = w.Write([]byte(`{"errcode":42001,"errmsg":"access_token expired"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
		}
	})

	e := newExmailClient(apiBase)
	got, err := e.getLoginURL(context.Background(), "shi@example.edu.cn")
	if err != nil || got != "https://exmail.example.edu.cn/sso?code=ONCE" {
		t.Fatalf("token 刷新重试失败: got=%q err=%v", got, err)
	}
	if tokenCalls != 2 || urlCalls != 2 {
		t.Fatalf("预期 gettoken/user 各 2 次，实际 %d/%d", tokenCalls, urlCalls)
	}
}

func TestGetLoginURLError(t *testing.T) {
	apiBase := newExmailTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
		case "/cgi-bin/service/get_login_url":
			_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"no privilege"}`))
		}
	})

	e := newExmailClient(apiBase)
	if _, err := e.getLoginURL(context.Background(), "shi@example.edu.cn"); err == nil {
		t.Fatalf("企业邮返回 60011 应报错")
	}
}

func TestExmailTokenErrorNotLeakSecret(t *testing.T) {
	apiBase := newExmailTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":40001,"errmsg":"invalid credential"}`))
	})

	e := newExmailClient(apiBase)
	_, err := e.accessToken(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "40001") {
		t.Fatalf("应返回含 errcode 的错误: %v", err)
	}
	if strings.Contains(err.Error(), "login_secret_example") {
		t.Fatalf("错误信息不得泄露 secret: %v", err)
	}
}
