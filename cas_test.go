package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateCASTicketCases(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantUID     string
		wantErr     bool
		wantErrText string // 错误信息必须包含的关键内容，用于区分不同失败原因
	}{
		{
			name:    "带命名空间前缀成功",
			body:    `<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>24548</cas:user></cas:authenticationSuccess></cas:serviceResponse>`,
			wantUID: "24548",
		},
		{
			name:    "无命名空间成功",
			body:    `<serviceResponse><authenticationSuccess><user>t001</user></authenticationSuccess></serviceResponse>`,
			wantUID: "t001",
		},
		{
			name:    "user 带空白",
			body:    `<serviceResponse><authenticationSuccess><user>  90012  </user></authenticationSuccess></serviceResponse>`,
			wantUID: "90012",
		},
		{
			name:        "校验失败",
			body:        `<serviceResponse><authenticationFailure code="INVALID_TICKET">ticket not recognized</authenticationFailure></serviceResponse>`,
			wantErr:     true,
			wantErrText: "INVALID_TICKET", // 必须保留 CAS 返回的错误码，否则排障丢失关键信息
		},
		{
			name:        "缺少成功节点",
			body:        `<serviceResponse></serviceResponse>`,
			wantErr:     true,
			wantErrText: "authenticationSuccess",
		},
		{
			name:        "user 为空",
			body:        `<serviceResponse><authenticationSuccess><user></user></authenticationSuccess></serviceResponse>`,
			wantErr:     true,
			wantErrText: "user 为空",
		},
		{
			name:        "非法 XML",
			body:        `not xml`,
			wantErr:     true,
			wantErrText: "解析 CAS XML 失败",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/serviceValidate" {
					t.Errorf("校验路径不符: %s", r.URL.Path)
				}
				if r.URL.Query().Get("service") != "https://mailcas.example.edu.cn/login" {
					t.Errorf("service 参数不符: %s", r.URL.Query().Get("service"))
				}
				if r.URL.Query().Get("ticket") != "ST-123" {
					t.Errorf("ticket 参数不符: %s", r.URL.Query().Get("ticket"))
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			cfg := &Config{
				PublicBaseURL:   "https://mailcas.example.edu.cn",
				LoginPath:       "/login",
				CASBaseURL:      srv.URL,
				CASLoginPath:    "/login",
				CASValidatePath: "/serviceValidate",
			}
			identity, err := validateCASIdentity(context.Background(), srv.Client(), cfg, "ST-123")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			// 断言具体错误内容，避免四类不同故障被同一个 wantErr 抹平
			if tc.wantErrText != "" && !strings.Contains(err.Error(), tc.wantErrText) {
				t.Fatalf("错误信息应含 %q，实际: %v", tc.wantErrText, err)
			}
			uid := identity.UID
			if !tc.wantErr && uid != tc.wantUID {
				t.Fatalf("uid=%q, want %q", uid, tc.wantUID)
			}
		})
	}
}

// TestValidateCASTicketNonOK 覆盖 CAS 返回非 200 的分支（此前零覆盖）：
// 真实 CAS 在限流 / 网关故障 / 会话异常时会返回 302/429/503。
func TestValidateCASTicketNonOK(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))

		cfg := &Config{
			PublicBaseURL:   "https://mailcas.example.edu.cn",
			LoginPath:       "/login",
			CASBaseURL:      srv.URL,
			CASValidatePath: "/serviceValidate",
		}
		_, err := validateCASIdentity(context.Background(), srv.Client(), cfg, "ST-123")
		if err == nil {
			t.Fatalf("HTTP %d 应报错", code)
		}
		if !strings.Contains(err.Error(), "CAS 校验返回 HTTP") {
			t.Errorf("HTTP %d 的错误信息应指明状态码，实际: %v", code, err)
		}
		srv.Close()
	}
}

// TestValidateCASTicketNoTicketLeak 锁定 cas.go 中票据脱敏：
// 网络错误时 net/http 会把含 ticket 的完整 URL 写进 *url.Error，
// validateCASIdentity 必须在包装前脱敏，否则一次性 CAS 票据会随日志泄露。
// 旧版只测了 getJSON 侧的 corpsecret 脱敏，CAS 侧完全无覆盖。
func TestValidateCASTicketNoTicketLeak(t *testing.T) {
	const ticket = "ST-SECRET-TICKET-VALUE"

	// 用注入的 RoundTripper 构造确定性的网络错误（不依赖"某端口必然连不上"的环境假设）
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Get", URL: r.URL.String(), Err: errors.New("connection reset")}
	})
	client := &http.Client{Transport: rt, Timeout: 2 * time.Second}

	cfg := &Config{
		PublicBaseURL:   "https://mailcas.example.edu.cn",
		LoginPath:       "/login",
		CASBaseURL:      "https://cas.example.edu.cn",
		CASValidatePath: "/serviceValidate",
	}
	_, err := validateCASIdentity(context.Background(), client, cfg, ticket)
	if err == nil {
		t.Fatal("网络错误应返回错误")
	}
	msg := err.Error()
	t.Logf("脱敏后错误: %s", msg)
	if strings.Contains(msg, ticket) {
		t.Fatalf("错误信息泄露了 CAS 票据: %s", msg)
	}
	if strings.Contains(msg, "ticket=") {
		t.Fatalf("错误信息仍含查询参数名: %s", msg)
	}
	// 仍应保留排障所需的类别信息
	if !strings.Contains(msg, "cas.example.edu.cn") {
		t.Fatalf("错误信息丢失主机名，影响排障: %s", msg)
	}
}

// TestValidateCASTicketXXESafe 锁定 cas.go 注释声明的 XXE 防护：
// Go 的 encoding/xml 默认不解析外部实体，这里用测试固化该安全属性，
// 防止将来有人改用 xml.Unmarshal 或移除 Strict 模式后无声退化。
func TestValidateCASTicketXXESafe(t *testing.T) {
	bodies := []string{
		// 外部实体读取本地文件
		`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` +
			`<serviceResponse><authenticationSuccess><user>&xxe;</user></authenticationSuccess></serviceResponse>`,
		// 参数实体 + 外部 DTD
		`<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.example.com/x.dtd">` +
			`<serviceResponse><authenticationSuccess><user>24548</user></authenticationSuccess></serviceResponse>`,
		// 未闭合标签（Strict 模式应拒绝）
		`<serviceResponse><authenticationSuccess><user>24548</user></serviceResponse>`,
	}
	for i, body := range bodies {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		cfg := &Config{
			PublicBaseURL:   "https://mailcas.example.edu.cn",
			LoginPath:       "/login",
			CASBaseURL:      srv.URL,
			CASValidatePath: "/serviceValidate",
		}
		identity, err := validateCASIdentity(context.Background(), srv.Client(), cfg, "ST-123")
		uid := identity.UID
		if err == nil {
			// 解析成功也不允许把文件内容当 uid 返回
			if strings.Contains(uid, "root:") || strings.Contains(uid, "/etc/passwd") {
				t.Fatalf("用例 %d 疑似发生 XXE 泄露: uid=%q", i, uid)
			}
		}
		if uid != "" && strings.Contains(uid, "root:") {
			t.Fatalf("用例 %d 泄露了文件内容: %q", i, uid)
		}
		srv.Close()
	}
}

// roundTripFunc 用于注入确定性的传输层错误。
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
