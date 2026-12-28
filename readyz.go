package main

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// readyCheck 描述一次就绪探测的单项结果。
type readyCheck struct {
	// Name 是依赖名，取自各层实现的 Name()：认证层（cas）、来源层（wecom）、
	// 目标层（tencent）。接入新协议/新目标后名称会随之变化，告警规则请勿硬编码。
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	// 失败原因（脱敏后），成功时为空。仅用于日志与排查，不含任何密钥。
	Detail string `json:"detail,omitempty"`
}

// handleReadyz 是深度就绪探测端点（/readyz），供负载均衡、K8s readinessProbe
// 与告警使用。与 /healthz 的「进程存活」不同，它探测上游依赖是否可用：
//   - CAS：校验端点可达（发起轻量请求，不消耗真实 ST 票据）
//   - 企业微信（wecom 模式）：能否获取通讯录 access_token
//   - 企业邮：能否获取企业邮 access_token
//
// 全部依赖就绪时返回 200 + JSON；任一依赖异常返回 503 + JSON（标明哪个依赖失败）。
// 探测结果不落地为指标，避免就绪探针污染业务指标。
func (s *server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 就绪探测的上游调用可能较慢，用独立超时保护，避免拖死探测协程。
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	checks := s.readyChecks(ctx)
	ready := true
	for _, c := range checks {
		if !c.OK {
			ready = false
		}
	}

	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ready":  ready,
		"checks": checks,
	})
}

// readyChecks 汇总各上游依赖的就绪状态。
func (s *server) readyChecks(ctx context.Context) []readyCheck {
	checks := make([]readyCheck, 0, 3)

	checks = append(checks, s.checkCASReady(ctx))

	if s.cfg.MailResolver == "wecom" {
		checks = append(checks, s.checkWecomReady(ctx))
	}

	checks = append(checks, s.checkTargetReady(ctx))
	return checks
}

// checkCASReady 探测 CAS 校验端点可达性。
// 用不带 ticket 的 GET 探测（多数 CAS 会返回 400/500 或错误 XML，但能证明
// 端点可达且 TLS 握手成功），只要请求能发出并收到 HTTP 响应即视为「就绪」；
// 连接失败/超时才判为不就绪。不校验具体响应语义，避免误判 CAS 的各类错误页。
//
// 已知局限：本方法直接使用 CAS 配置构造探测 URL，因此仅适用于 CAS 认证实现。
// 接入 OIDC / SAML 时，应把「认证中心可达性探测」下沉为 Authenticator 的可选接口
// （类似 targetProber），而非在此硬编码协议细节（见 ROADMAP.md）。
func (s *server) checkCASReady(ctx context.Context) readyCheck {
	name := "cas"
	if s.auth != nil {
		name = s.auth.Name()
	}
	u := s.cfg.CASBaseURL + s.cfg.CASValidatePath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return readyCheck{Name: name, OK: false, Detail: "构造探测请求失败"}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return readyCheck{Name: name, OK: false, Detail: sanitizeReqErr(err, u).Error()}
	}
	resp.Body.Close()
	// 收到任意 HTTP 响应（含 4xx/5xx）都说明端点可达，仅连接层失败才算不就绪。
	return readyCheck{Name: name, OK: true}
}

// checkWecomReady 探测企业微信通讯录 token 获取能力。
// 复用 accessToken（命中缓存或串行化刷新），不额外引入上游压力。
func (s *server) checkWecomReady(ctx context.Context) readyCheck {
	r, ok := s.resolver.(*wecomResolver)
	if !ok {
		return readyCheck{Name: "wecom", OK: false, Detail: "resolver 类型不符"}
	}
	if _, err := r.accessToken(ctx, ""); err != nil {
		return readyCheck{Name: "wecom", OK: false, Detail: err.Error()}
	}
	return readyCheck{Name: "wecom", OK: true}
}

// checkTargetReady 探测登录目标侧的凭据可用性。
// 目标实现 targetProber 接口时主动探测；未实现（如无需预热凭据的目标）视为就绪。
func (s *server) checkTargetReady(ctx context.Context) readyCheck {
	name := "target"
	if s.target != nil {
		name = s.target.Name()
	}
	p, ok := s.target.(targetProber)
	if !ok {
		return readyCheck{Name: name, OK: true}
	}
	if err := p.probeToken(ctx); err != nil {
		return readyCheck{Name: name, OK: false, Detail: err.Error()}
	}
	return readyCheck{Name: name, OK: true}
}
