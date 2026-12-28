package main

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// server 承载所有依赖，供各 HTTP handler 使用。
// 三层依赖均以接口注入（认证 Authenticator / 来源 MailResolver / 目标 LoginTarget），
// 便于各自独立扩展而不影响主流程。
type server struct {
	cfg         *Config
	client      *http.Client
	auth        Authenticator // 身份认证协议，可插拔（当前仅 CAS）
	resolver    MailResolver  // 身份->邮箱映射，可插拔
	target      LoginTarget   // 登录目标，可插拔（当前仅腾讯企业邮）
	metrics     *metrics
	logger      *slog.Logger
	rateLimiter *rateLimiter // /login 限流器，nil 表示未启用
}

func newServer(cfg *Config, logger *slog.Logger) (*server, error) {
	client := newHTTPClient(cfg.HTTPTimeout)
	auth, err := newAuthenticator(cfg, client)
	if err != nil {
		return nil, err
	}
	resolver, err := newMailResolver(cfg, client)
	if err != nil {
		return nil, err
	}
	target, err := newLoginTarget(cfg, client)
	if err != nil {
		return nil, err
	}
	return &server{
		cfg:         cfg,
		client:      client,
		auth:        auth,
		resolver:    resolver,
		target:      target,
		metrics:     newMetrics(),
		logger:      logger,
		rateLimiter: newRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, cfg.RateLimitMaxIPs),
	}, nil
}

// handleLogin 是核心单点登录入口。
//
// 流程：未携带凭据 -> 302 到认证中心登录页；已携带凭据 -> 认证取得身份 ->
// 映射邮箱账号 -> 换取目标邮箱一次性免密链接 -> 302 进邮箱。
//
// 任一环节失败都 302 到 FALLBACK_URL，绝不向用户暴露 500 错误页。
func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx := r.Context()
	logBase := []any{"school", s.cfg.SchoolName}

	// 第一步：认证。请求未携带凭据时不是失败，而是把浏览器重定向到认证中心登录页。
	identity, err := s.auth.Authenticate(ctx, r)
	if err != nil {
		if errors.Is(err, errNoCredential) {
			noStoreRedirect(w, r, s.auth.LoginRedirect())
			return
		}
		s.metrics.incFailure(s.auth.Name())
		s.logger.Warn("authenticate failed",
			append(logBase, "auth", s.auth.Name(), "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}
	uid := identity.UID

	// 第二步：按配置的映射来源，把身份解析为邮箱登录账号
	info, err := s.resolver.Resolve(ctx, identity)
	if err != nil {
		s.metrics.incFailure("resolve")
		s.logger.Warn("mail resolve failed",
			append(logBase, "uid", uid, "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}

	// 第三步：账号状态校验。企业微信通讯录 status 语义：
	//   1=已激活 2=已禁用 4=未激活 5=退出企业。
	// 已禁用/已退出成员不允许换取一次性免密链接，直接兜底，避免给失效账号发放登录凭据。
	// 未激活(4)与未知(0)暂不拦截：部分学校通讯录未回填 status，误拦会导致正常成员无法登录。
	//
	// 语义边界：status 是企业微信通讯录特有的概念，仅 wecomResolver 会返回非零值；
	// casAttrResolver（MAIL_RESOLVER=cas）永远返回 Status=0，因此本拦截对 cas 模式
	// 是空操作——这是有意的，cas 模式由 CAS 属性直接提供邮箱，不涉及账号启停状态。
	if info.Status == 2 || info.Status == 5 {
		s.metrics.incFailure("resolve")
		s.logger.Warn("account disabled",
			append(logBase, "uid", uid, "account_status", info.Status, "elapsed_ms", time.Since(start).Milliseconds())...)
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}

	// 第四步：用邮箱账号向登录目标换取一次性免密登录链接
	loginURL, err := s.target.GetLoginURL(ctx, info.Mail)
	if err != nil {
		s.metrics.incFailure("get_login_url")
		s.logger.Warn("get_login_url failed",
			append(logBase, "uid", uid, "account_status", info.Status, "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}

	// 第五步：302 跳转到邮箱（不记录 login_url，其含一次性凭据）
	s.metrics.incSuccess(time.Since(start).Milliseconds())
	s.logger.Info("sso success",
		append(logBase, "uid", uid, "account_status", info.Status, "elapsed_ms", time.Since(start).Milliseconds())...)
	noStoreRedirect(w, r, loginURL)
}

// noStoreRedirect 执行 302 跳转并禁止缓存。
// 跳转目标可能含一次性 CAS ST 或 login_url，若被浏览器/代理缓存会导致重放失败。
func noStoreRedirect(w http.ResponseWriter, r *http.Request, target string) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	http.Redirect(w, r, target, http.StatusFound)
}

// handleHealthz 供容器健康检查与本机探活使用。
// 仅响应 GET / HEAD，其余方法返回 405。
func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	// 末尾带换行：交互式 curl /healthz 时输出单独成行，
	// 不会与 shell 提示符粘连导致误判为「无返回」。
	_, _ = w.Write([]byte("ok\n"))
}
