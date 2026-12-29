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

// stubAuth 是未实现 authProber 的认证实现，用于验证就绪探测会跳过非 prober 实现。
type stubAuth struct{}

func (stubAuth) Name() string          { return "stub" }
func (stubAuth) LoginRedirect() string { return "https://idp.example.com/login" }
func (stubAuth) Authenticate(_ context.Context, _ *http.Request) (Identity, error) {
	return Identity{UID: "u1"}, nil
}

// errAuth 实现了 authProber 但探测失败，用于验证失败结果能正确传入 readyCheck。
type errAuth struct{ err error }

func (errAuth) Name() string          { return "err" }
func (errAuth) LoginRedirect() string { return "https://idp.example.com/login" }
func (errAuth) Authenticate(_ context.Context, _ *http.Request) (Identity, error) {
	return Identity{}, nil
}
func (a errAuth) probeAuth(_ context.Context) error { return a.err }

func TestNewAuthenticatorRegistry(t *testing.T) {
	client := newHTTPClient(time.Second)
	if names := registeredAuthProviderNames(); len(names) == 0 || names[0] != "cas" {
		t.Fatalf("注册表应至少包含 cas 且有序: %v", names)
	}
	a, err := newAuthenticator(&Config{AuthProvider: "cas"}, client)
	if err != nil || a.Name() != "cas" {
		t.Fatalf("cas 应构造 casAuthenticator: %v %v", a, err)
	}
	a, err = newAuthenticator(&Config{}, client) // 空值兜底兼容旧部署
	if err != nil || a.Name() != "cas" {
		t.Fatalf("空 AUTH_PROVIDER 应兜底为 cas: %v %v", a, err)
	}
	if _, err := newAuthenticator(&Config{AuthProvider: "oidc"}, client); err == nil {
		t.Fatal("未注册协议应报错")
	}
}

func TestCASAuthenticatorProbeAuth(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 任意响应都算可达（含错误 XML），与原就绪探测语义一致
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<serviceResponse><authenticationFailure/></serviceResponse>`))
	}))
	defer mock.Close()

	cfg := &Config{CASBaseURL: mock.URL, CASValidatePath: "/p3/serviceValidate"}
	a := &casAuthenticator{client: mock.Client(), cfg: cfg}
	if err := a.probeAuth(context.Background()); err != nil {
		t.Fatalf("端点可达（含 5xx）时应判为就绪: %v", err)
	}

	// 连接失败：错误须经脱敏，不含完整凭据
	down := &casAuthenticator{client: newHTTPClient(time.Second), cfg: &Config{
		CASBaseURL: "http://127.0.0.1:1", CASValidatePath: "/p3/serviceValidate",
	}}
	if err := down.probeAuth(context.Background()); err == nil {
		t.Fatal("上游不可达时应返回错误")
	}

	// ctx 取消同样应判为失败而非 panic
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.probeAuth(ctx); err == nil {
		t.Fatal("ctx 取消时应返回错误")
	}
}

func TestCheckAuthReadySkipsNonProber(t *testing.T) {
	s := &server{auth: stubAuth{}}
	ck := s.checkAuthReady(context.Background())
	if !ck.OK || ck.Name != "stub" {
		t.Fatalf("未实现 authProber 应视为就绪且名称取 Name(): %+v", ck)
	}
}

func TestCheckAuthReadyProberFailure(t *testing.T) {
	s := &server{auth: errAuth{err: errors.New("脱敏后的探测失败原因")}}
	ck := s.checkAuthReady(context.Background())
	if ck.OK || ck.Name != "err" || !strings.Contains(ck.Detail, "探测失败原因") {
		t.Fatalf("探测失败应反映在 readyCheck: %+v", ck)
	}
}

func TestReadyzUsesAuthProber(t *testing.T) {
	// 认证实现未实现 authProber 时，认证项直接就绪，
	// 不再硬编码 CAS 探测 URL（第 0 步地基的核心行为）。
	s := &server{auth: stubAuth{}, target: stubTarget{}, logger: newLogger("error")}
	checks := s.readyChecks(context.Background())
	if len(checks) != 2 || checks[0].Name != "stub" || !checks[0].OK {
		t.Fatalf("认证项应来自 Authenticator.Name() 且跳过探测: %+v", checks)
	}
}
