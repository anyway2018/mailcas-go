package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// errNoCredential 表示本次请求未携带认证凭据，调用方应把浏览器重定向到认证中心登录页。
// 这不是「认证失败」，而是「尚未开始认证」，因此与普通 error 区分处理。
var errNoCredential = errors.New("请求未携带认证凭据")

// Authenticator 是「身份认证协议」抽象：把 HTTP 请求认证为用户身份。
//
// 设计说明：早期版本 handler.go 直接调用 validateCASIdentity，
// 认证逻辑与 CAS 协议强绑定。现已抽象为接口，使认证层可独立扩展
// （CAS / OIDC / SAML / 前置网关 Header 透传），来源层与目标层均不受影响。
//
// 实现约定：
//   - 请求未携带凭据时必须返回 errNoCredential（用 errors.Is 判断），
//     主流程据此重定向到 LoginRedirect()，而非兜底。
//   - 凭据无效/过期等真正的认证失败返回普通 error，主流程统一兜底跳转。
//   - 返回的 Identity.UID 必须非空；Attributes 可为 nil。
//   - 不得 panic，不得在 error 中泄露凭据（票据、code、token 等）。
type Authenticator interface {
	// Name 返回认证协议标识（如 "cas" / "oidc" / "saml"），用于日志与就绪探测。
	Name() string
	// LoginRedirect 返回把浏览器重定向到认证中心登录页的完整 URL。
	// 回调地址（service / redirect_uri）由实现方按协议要求自行构造。
	LoginRedirect() string
	// Authenticate 从请求中提取凭据并向认证中心校验，成功返回身份信息。
	// 请求未携带凭据时返回 errNoCredential。
	Authenticate(ctx context.Context, r *http.Request) (Identity, error)
}

// credentialDetector 是 Authenticator 的**可选**扩展接口：判断请求是否已携带认证凭据。
//
// 用途：限流中间件据此区分「尚未开始认证的纯跳转请求」与「真正会触发上游校验的请求」。
// 未携带凭据的请求只会 302 到认证中心登录页，不产生任何上游调用，
// 因此不应消耗限流令牌——否则误点入口/爬虫扫描会挤占真实登录请求的额度。
//
// 之所以设计为可选接口而非 Authenticator 的必需方法：避免破坏既有第三方实现。
// 未实现本接口时，限流中间件退回「对所有 /login 请求限流」的旧行为。
type credentialDetector interface {
	// HasCredential 返回本次请求是否已携带可校验的凭据（票据 / code / 断言等）。
	// 必须是无副作用的纯判断，不得发起任何网络调用。
	HasCredential(r *http.Request) bool
}

// newAuthenticator 按配置选择认证协议实现。
// 新增协议（如 OIDC / SAML）只需实现 Authenticator 并在此注册，主流程无需改动。
func newAuthenticator(cfg *Config, client *http.Client) (Authenticator, error) {
	switch cfg.AuthProvider {
	case "cas", "": // 空值兜底为 CAS，兼容未显式配置 AUTH_PROVIDER 的旧部署
		return &casAuthenticator{client: client, cfg: cfg}, nil
	default:
		return nil, fmt.Errorf("未注册的认证协议: %s", cfg.AuthProvider)
	}
}

// casAuthenticator 是 Authenticator 的 CAS 实现。
type casAuthenticator struct {
	client *http.Client
	cfg    *Config
}

// Name 实现 Authenticator 接口。
func (a *casAuthenticator) Name() string { return "cas" }

// LoginRedirect 实现 Authenticator 接口，返回 CAS 登录页地址。
func (a *casAuthenticator) LoginRedirect() string { return a.cfg.casLoginRedirect() }

// Authenticate 实现 Authenticator 接口：从查询参数取 ST 票据并向 CAS 校验。
func (a *casAuthenticator) Authenticate(ctx context.Context, r *http.Request) (Identity, error) {
	ticket := r.URL.Query().Get("ticket")
	if ticket == "" {
		return Identity{}, errNoCredential
	}
	return validateCASIdentity(ctx, a.client, a.cfg, ticket)
}

// HasCredential 实现 credentialDetector 接口：仅当查询参数带非空 ticket 时才算携带凭据。
// 纯本地判断，不发起任何网络调用。
func (a *casAuthenticator) HasCredential(r *http.Request) bool {
	return r.URL.Query().Get("ticket") != ""
}
