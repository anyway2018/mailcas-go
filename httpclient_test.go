package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPromLabel(t *testing.T) {
	cases := map[string]string{
		"dev":         `"dev"`,
		"v1.2.3":      `"v1.2.3"`,
		`a"b\c`:       `"a\"b\\c"`,
		"line\nbreak": `"line\nbreak"`,
	}
	for in, want := range cases {
		if got := promLabel(in); got != want {
			t.Errorf("promLabel(%q)=%s, want %s", in, got, want)
		}
	}
}

func TestBuildURL(t *testing.T) {
	got := buildURL("https://api.example.com/cgi-bin", "/user/get", map[string]string{
		"userid": "a b&c",
		"token":  "x/y+z",
	})
	want := "https://api.example.com/cgi-bin/user/get?token=x%2Fy%2Bz&userid=a+b%26c"
	if got != want {
		t.Fatalf("buildURL 不符: got=%s want=%s", got, want)
	}
	if got := buildURL("https://api.example.com", "/ping", nil); got != "https://api.example.com/ping" {
		t.Fatalf("无参数拼接不符: %s", got)
	}
}

func TestGetJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(`{"errcode":0,"msg":"hello"}`))
		case "/badjson":
			_, _ = w.Write([]byte(`not json`))
		case "/status":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	var dst struct {
		ErrCode int    `json:"errcode"`
		Msg     string `json:"msg"`
	}
	if err := getJSON(context.Background(), srv.Client(), srv.URL+"/ok", &dst); err != nil {
		t.Fatalf("getJSON 失败: %v", err)
	}
	if dst.ErrCode != 0 || dst.Msg != "hello" {
		t.Fatalf("解析结果不符: %+v", dst)
	}
	if err := getJSON(context.Background(), srv.Client(), srv.URL+"/badjson", &dst); err == nil {
		t.Fatal("非法 JSON 应报错")
	}
	if err := getJSON(context.Background(), srv.Client(), srv.URL+"/status", &dst); err == nil {
		t.Fatal("HTTP 500 应报错")
	}
}

func TestMetricsAndNoStoreHeaders(t *testing.T) {
	m := newMetrics()
	m.incSuccess(120)
	m.incSuccess(180)
	m.incFailure("cas")
	m.incFailure("resolve")
	m.incFailure("get_login_url")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.handleMetrics(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"mailcas_sso_success_total 2",
		`mailcas_sso_failure_total{stage="cas"} 1`,
		`mailcas_sso_failure_total{stage="resolve"} 1`,
		`mailcas_sso_failure_total{stage="get_login_url"} 1`,
		// 耗时已由平均值 gauge 升级为 histogram（sum/count + 分桶）
		"mailcas_sso_duration_ms_sum 300",
		"mailcas_sso_duration_ms_count 2",
		`mailcas_sso_duration_ms_bucket{le="200"} 2`,
		`mailcas_sso_duration_ms_bucket{le="+Inf"} 2`,
		"mailcas_sso_rejected_total 0",
		"mailcas_build_info{version=",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics 缺少 %q，实际:\n%s", want, body)
		}
	}

	// /metrics 与 /healthz 一样只允许 GET / HEAD
	rec3 := httptest.NewRecorder()
	m.handleMetrics(rec3, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec3.Code != http.StatusMethodNotAllowed || rec3.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /metrics 期望 405 且 Allow: GET, HEAD，实际 %d / %q", rec3.Code, rec3.Header().Get("Allow"))
	}

	// 校验 302 缓存控制头
	rec2 := httptest.NewRecorder()
	noStoreRedirect(rec2, httptest.NewRequest(http.MethodGet, "/login", nil), "https://auth.example.edu.cn/login")
	if rec2.Code != http.StatusFound {
		t.Fatalf("期望 302，实际 %d", rec2.Code)
	}
	if rec2.Header().Get("Cache-Control") == "" {
		t.Fatal("302 响应缺少 Cache-Control")
	}
}

// TestRedactURL 校验 URL 查询串脱敏：密钥类参数一律不得保留。
func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid=ww123&corpsecret=SECRET": "https://qyapi.weixin.qq.com/cgi-bin/gettoken?xxx",
		"https://api.exmail.qq.com/cgi-bin/user/get?access_token=TOKEN&userid=u1":     "https://api.exmail.qq.com/cgi-bin/user/get?xxx",
		"https://a.example.com/path":               "https://a.example.com/path",
		"https://user:pw@a.example.com/p?q=1#frag": "https://xxx@a.example.com/p?xxx",
		"::not a url::":                            "(invalid url)",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q)=%q, want %q", in, got, want)
		}
	}
}

// TestGetJSONNetworkErrorNoSecret 复现并锁定日志泄密缺陷：
// 上游连接失败时，net/http 会把含 corpsecret 的完整 URL 写进 *url.Error，
// getJSON 必须在包装前脱敏，否则明文密钥会随错误进入日志。
func TestGetJSONNetworkErrorNoSecret(t *testing.T) {
	// 指向必然连接失败的地址（保留端口 0 不可达），触发网络层错误
	const secret = "SUPERSECRET123"
	rawURL := "http://127.0.0.1:1/gettoken?corpid=ww1&corpsecret=" + secret

	var dst struct{}
	err := getJSON(context.Background(), newHTTPClient(2*time.Second), rawURL, &dst)
	if err == nil {
		t.Fatal("连接失败应返回错误")
	}
	msg := err.Error()
	t.Logf("脱敏后错误: %s", msg)
	if strings.Contains(msg, secret) {
		t.Fatalf("错误信息泄露 corpsecret: %s", msg)
	}
	if strings.Contains(msg, "corpsecret=") {
		t.Fatalf("错误信息仍含查询参数名: %s", msg)
	}
	// 仍应保留排障所需的类别信息
	if !strings.Contains(msg, "127.0.0.1:1/gettoken") {
		t.Fatalf("错误信息丢失了主机与路径，影响排障: %s", msg)
	}
}

// TestSanitizeReqErr 校验非 *url.Error 的错误也能被安全包装。
func TestSanitizeReqErr(t *testing.T) {
	if sanitizeReqErr(nil, "http://x") != nil {
		t.Fatal("nil 错误应返回 nil")
	}
	got := sanitizeReqErr(errors.New("boom"), "http://h/p?secret=S").Error()
	if strings.Contains(got, "secret=S") || !strings.Contains(got, "boom") {
		t.Fatalf("非 url.Error 包装不符: %s", got)
	}
}
