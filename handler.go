package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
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
	readyCache  readyCache   // /readyz 结果缓存（TTL 由 READYZ_CACHE_SEC 决定）
	auditor     *auditor     // 独立审计日志，nil 表示未启用
}

func newServer(cfg *Config, logger *slog.Logger) (*server, error) {
	client := newHTTPClient(cfg.HTTPTimeout)
	auth, err := newAuthenticator(cfg, client)
	if err != nil {
		return nil, err
	}
	resolver, err := newMailResolver(cfg)
	if err != nil {
		return nil, err
	}
	target, err := newLoginTarget(cfg, client)
	if err != nil {
		return nil, err
	}
	// 独立审计日志：打开失败**不拒绝启动**，降级为 WARN 并继续。
	//
	// 原因：容器默认 read_only 且未挂载审计卷时，配了 AUDIT_LOG_PATH 就会打不开文件；
	// 审计属可观测性能力，让整个登录服务因此起不来代价过大。降级后常规 INFO/WARN
	// 日志仍完整记录每次登录结果，只是失去独立审计文件。
	// 需要「审计不可写即拒绝启动」的强合规场景可由部署层用 --check-config 先行校验。
	auditor, err := newAuditor(cfg.AuditLogPath, cfg.SchoolName)
	if err != nil {
		logger.Warn("独立审计日志不可用，已降级为仅常规日志（不阻塞启动）",
			"path", cfg.AuditLogPath, "err", err)
		auditor = nil
	}
	srv := &server{
		cfg:         cfg,
		client:      client,
		auth:        auth,
		resolver:    resolver,
		target:      target,
		metrics:     newMetrics(),
		logger:      logger,
		rateLimiter: newRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst, cfg.RateLimitMaxIPs),
		auditor:     auditor,
	}
	srv.readyCache.ttl = cfg.ReadyCacheTTL
	srv.metrics.setLimiter(srv.rateLimiter)
	return srv, nil
}

// handleLogin 是核心单点登录入口。
//
// 流程：未携带凭据 -> 302 到认证中心登录页；已携带凭据 -> 认证取得身份 ->
// 映射邮箱账号 -> 换取目标邮箱一次性免密链接 -> 302 进邮箱。
//
// 任一环节失败都 302 到 FALLBACK_URL，绝不向用户暴露 500 错误页。
//
// 【v3.9.3 加固】仅接受 GET / HEAD。本入口是纯浏览器跳转语义（CAS 回调带 ticket 的
// GET），POST/PUT 等方法没有任何合法用途，却会走完限流与认证链路；此前不限制方法
// 等于给攻击者多留了一条触发上游调用的路径。405 属于协议层响应而非业务错误页，
// 与 /healthz、/readyz、/metrics 的处理保持一致。
func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	start := time.Now()
	ctx := r.Context()
	logBase := []any{"school", s.cfg.SchoolName}

	// 第一步：认证。请求未携带凭据时不是失败，而是把浏览器重定向到认证中心登录页。
	identity, err := s.auth.Authenticate(ctx, r)
	if err != nil {
		if errors.Is(err, errNoCredential) {
			// 未开始认证：既不计失败也不记耗时（它只产生一次 302，无上游调用）
			noStoreRedirect(w, r, s.auth.LoginRedirect())
			return
		}
		s.metrics.observeStage("authenticate", time.Since(start).Milliseconds())
		s.metrics.incFailure(s.auth.Name())
		s.logger.Warn("authenticate failed",
			append(logBase, "auth", s.auth.Name(), "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		s.auditor.record(auditRecord{
			Event: "authenticate_failed", Stage: "authenticate",
			Reason: safeErr(err), ElapsedMS: time.Since(start).Milliseconds(),
		})
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}
	s.metrics.observeStage("authenticate", time.Since(start).Milliseconds())
	uid := identity.UID

	// 第二步：从认证属性解析邮箱登录账号
	stageStart := time.Now()
	info, err := s.resolver.Resolve(ctx, identity)
	s.metrics.observeStage("resolve", time.Since(stageStart).Milliseconds())
	if err != nil {
		s.metrics.incFailure("resolve")
		s.logger.Warn("mail resolve failed",
			append(logBase, "uid", uid, "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		s.auditor.record(auditRecord{
			UID: uid, Event: "resolve_failed", Stage: "resolve",
			Reason: safeErr(err), ElapsedMS: time.Since(start).Milliseconds(),
		})
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}

	// 第三步：用邮箱账号向登录目标换取一次性免密登录链接
	stageStart = time.Now()
	loginURL, err := s.target.GetLoginURL(ctx, info.Mail)
	s.metrics.observeStage("get_login_url", time.Since(stageStart).Milliseconds())
	if err != nil {
		s.metrics.incFailure("get_login_url")
		s.logger.Warn("get_login_url failed",
			append(logBase, "uid", uid, "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		s.auditor.record(auditRecord{
			UID: uid, Event: "get_login_url_failed", Stage: "get_login_url",
			Reason: safeErr(err), ElapsedMS: time.Since(start).Milliseconds(),
		})
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}

	// 第四步：校验上游返回的链接再跳转。
	// 该链接来自外部系统，一旦上游被劫持或返回异常值，直接 302 就等于把用户
	// 送到攻击者控制的地址（开放重定向）。这里做「绝对 URL + 域名白名单」校验。
	if err := validateLoginURL(loginURL, s.cfg.TargetURLAllowHosts); err != nil {
		s.metrics.incFailure("get_login_url")
		s.logger.Warn("login_url 校验失败",
			append(logBase, "uid", uid, "err", err, "elapsed_ms", time.Since(start).Milliseconds())...)
		s.auditor.record(auditRecord{
			UID: uid, Event: "login_url_invalid", Stage: "validate_login_url",
			Reason: safeErr(err), ElapsedMS: time.Since(start).Milliseconds(),
		})
		noStoreRedirect(w, r, s.cfg.FallbackURL)
		return
	}

	// 第五步：302 跳转到邮箱（不记录 login_url，其含一次性凭据）
	s.metrics.incSuccess(time.Since(start).Milliseconds())
	s.logger.Info("sso success",
		append(logBase, "uid", uid, "elapsed_ms", time.Since(start).Milliseconds())...)
	s.auditor.record(auditRecord{
		UID: uid, Event: "sso_success", Target: s.target.Name(),
		ElapsedMS: time.Since(start).Milliseconds(),
	})
	noStoreRedirect(w, r, loginURL)
}

// validateLoginURL 校验登录目标返回的一次性链接。
//
// 校验项：
//  1. 必须能解析为绝对 URL，且 scheme 为 http/https（拒绝 javascript: / data: 等）；
//  2. 主机名非空；
//  3. allowHosts 非空时，主机必须等于白名单项或是其子域（后缀匹配）。
//
// allowHosts 为空时只做 1、2 两项基本校验（启动时会告警提示配置白名单）。
func validateLoginURL(raw string, allowHosts []string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("登录链接为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("登录链接不是合法 URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("登录链接协议非法: %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("登录链接缺少主机名")
	}
	if len(allowHosts) == 0 {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	for _, allow := range allowHosts {
		allow = strings.ToLower(strings.TrimSpace(allow))
		if allow == "" {
			continue
		}
		if host == allow || strings.HasSuffix(host, "."+allow) {
			return nil
		}
	}
	// 错误信息只带主机名，不带完整链接（其含一次性凭据）
	return fmt.Errorf("登录链接主机 %q 不在白名单内", host)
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
