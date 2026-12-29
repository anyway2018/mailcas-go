package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCheckConfigReadyAllOK(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/serviceValidate":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<serviceResponse><authenticationFailure code="INVALID_TICKET"/></serviceResponse>`))
		case "/cgi-bin/gettoken":
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK","expires_in":7200}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	cfg := &Config{
		SchoolName:        "example",
		PublicBaseURL:     "https://mailcas.example.edu.cn",
		LoginPath:         "/login",
		CASBaseURL:        mock.URL,
		CASValidatePath:   "/serviceValidate",
		CASMailAttributes: []string{"email", "mail"},
		ExmailCorpID:      "ww_exmail",
		ExmailSecret:      "s2",
		FallbackURL:       "https://mail.example.edu.cn/",
		HTTPTimeout:       2 * time.Second,
		TokenCacheSkew:    200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	s := &server{
		cfg:    cfg,
		client: client,
		auth:   &casAuthenticator{client: client, cfg: cfg},
		target: &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: mock.URL + "/cgi-bin"},
		logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	}
	var out bytes.Buffer
	ok := checkConfigReady(s, &out)
	if !ok {
		t.Fatalf("上游全部就绪时应返回 true，输出: %s", out.String())
	}
	if !strings.Contains(out.String(), "[OK]   cas") || !strings.Contains(out.String(), "[OK]   tencent") {
		t.Errorf("输出应含 cas 与 tencent 就绪项: %s", out.String())
	}
	if !strings.Contains(out.String(), "配置检查通过") {
		t.Errorf("输出缺少通过提示: %s", out.String())
	}
}

func TestCheckConfigReadyUpstreamDown(t *testing.T) {
	cfg := &Config{
		PublicBaseURL:     "https://mailcas.example.edu.cn",
		LoginPath:         "/login",
		CASBaseURL:        "http://127.0.0.1:1", // 立即连接拒绝
		CASValidatePath:   "/serviceValidate",
		CASMailAttributes: []string{"email"},
		ExmailCorpID:      "ww_exmail",
		ExmailSecret:      "s2",
		FallbackURL:       "https://mail.example.edu.cn/",
		HTTPTimeout:       time.Second,
		TokenCacheSkew:    200 * time.Second,
	}
	client := newHTTPClient(cfg.HTTPTimeout)
	s := &server{
		cfg:    cfg,
		client: client,
		auth:   &casAuthenticator{client: client, cfg: cfg},
		target: &exmailClient{client: client, cfg: cfg, cache: &tokenCache{}, apiBase: "http://127.0.0.1:1/cgi-bin"},
		logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	}
	var out bytes.Buffer
	ok := checkConfigReady(s, &out)
	if ok {
		t.Fatalf("上游不可达时应返回 false，输出: %s", out.String())
	}
	if !strings.Contains(out.String(), "[FAIL]") || !strings.Contains(out.String(), "配置检查失败") {
		t.Errorf("输出应含失败项与失败提示: %s", out.String())
	}
}

func TestRunCheckConfigUsesRealFactories(t *testing.T) {
	// 仅验证工厂路径可被正常构造并运行（上游不可达时应判失败，而非 panic）。
	cfg := &Config{
		PublicBaseURL:     "https://mailcas.example.edu.cn",
		LoginPath:         "/login",
		CASBaseURL:        "http://127.0.0.1:1",
		CASValidatePath:   "/serviceValidate",
		CASMailAttributes: []string{"email"},
		ExmailCorpID:      "ww_exmail",
		ExmailSecret:      "s2",
		FallbackURL:       "https://mail.example.edu.cn/",
		HTTPTimeout:       time.Second,
		TokenCacheSkew:    200 * time.Second,
	}
	var out bytes.Buffer
	ok := runCheckConfig(cfg, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), &out)
	if ok {
		t.Fatalf("不可达上游不应通过，输出: %s", out.String())
	}
	if !strings.Contains(out.String(), "[FAIL]") {
		t.Errorf("输出应含失败项: %s", out.String())
	}
}
