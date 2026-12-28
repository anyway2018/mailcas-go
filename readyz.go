package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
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

// readyCache 是 /readyz 探测结果的带 TTL 缓存，并保证同一时刻只有一个探测在跑。
//
// 为什么需要缓存：/readyz 会真实请求 CAS 与上游 token 接口。若负载均衡、K8s
// readinessProbe、巡检脚本同时以秒级频率探测，每次都会打上游，既放大上游压力
// （可能触发企业微信限流），又会让「探测流量」污染业务指标。
//
// 为什么需要并发合并：缓存过期瞬间若同时到达 N 个探测请求，不能各自打一轮上游，
// 否则缓存等于没有。这里用 running + waiters 实现最小化的 singleflight：
// 首个请求真正探测，其余请求等待其结果。
type readyCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	expires time.Time
	checks  []readyCheck
	ready   bool

	running bool
	waiters []chan struct{}
}

// get 返回未过期的缓存结果；无有效缓存（未启用或已过期）时返回 ok=false。
func (c *readyCache) get() (checks []readyCheck, ready bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ttl <= 0 || c.expires.IsZero() || time.Now().After(c.expires) {
		return nil, false, false
	}
	return c.checks, c.ready, true
}

// begin 尝试成为本次探测的执行者。
// 返回 proceed=true 表示调用方应执行真实探测并随后调用 finish；
// 返回 proceed=false 时，waitCh 会在当前探测结束后关闭，调用方等待后重新读缓存。
func (c *readyCache) begin() (proceed bool, waitCh <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		ch := make(chan struct{})
		c.waiters = append(c.waiters, ch)
		return false, ch
	}
	c.running = true
	return true, nil
}

// finish 写入探测结果并唤醒所有等待者。
// ttl <= 0（缓存关闭）时不会写入过期时间，get() 始终返回未命中，
// 因此并发合并只在启用缓存时生效。
func (c *readyCache) finish(checks []readyCheck, ready bool) {
	c.mu.Lock()
	c.checks = checks
	c.ready = ready
	if c.ttl > 0 {
		c.expires = time.Now().Add(c.ttl)
	}
	c.running = false
	waiters := c.waiters
	c.waiters = nil
	c.mu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// handleReadyz 是深度就绪探测端点（/readyz），供负载均衡、K8s readinessProbe
// 与告警使用。与 /healthz 的「进程存活」不同，它探测上游依赖是否可用：
//   - CAS：校验端点可达（发起轻量请求，不消耗真实 ST 票据）
//   - 企业微信（wecom 模式）：能否获取通讯录 access_token
//   - 企业邮：能否获取企业邮 access_token
//
// 全部依赖就绪时返回 200 + JSON；任一依赖异常返回 503 + JSON（标明哪个依赖失败）。
// 探测结果不落地为指标，避免就绪探针污染业务指标。
//
// 【v3.7.0 变更】探测结果按 READYZ_CACHE_SEC 缓存（默认 5 秒）并合并并发探测，
// 避免高频探测反复打上游。缓存命中时响应头会带 X-Readyz-Cache: hit 便于排查。
func (s *server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	checks, ready, cached := s.readyzResult(r.Context())
	if cached {
		w.Header().Set("X-Readyz-Cache", "hit")
	} else {
		w.Header().Set("X-Readyz-Cache", "miss")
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

// readyzResult 取就绪探测结果：优先读缓存，未命中时执行真实探测（并发合并）。
// cached 表示本次结果是否来自缓存。
func (s *server) readyzResult(ctx context.Context) (checks []readyCheck, ready bool, cached bool) {
	c := &s.readyCache

	// 缓存关闭（READYZ_CACHE_SEC=0）时保持旧行为：每次请求独立探测，不做合并。
	// 否则并发请求会等待同一个探测，却因缓存被禁用而读不到结果。
	if c.ttl > 0 {
		if got, ok, hit := c.get(); hit {
			return got, ok, true
		}

		proceed, waitCh := c.begin()
		if !proceed {
			// 已有探测在跑：等待其结果后读缓存；若等待期间 ctx 取消则按「不就绪」返回，
			// 避免探测协程被无限期挂住。
			select {
			case <-waitCh:
			case <-ctx.Done():
				return []readyCheck{{Name: "readyz", OK: false, Detail: "等待探测结果超时"}}, false, false
			}
			if got, ok, hit := c.get(); hit {
				return got, ok, true
			}
			// finish 必然写入缓存，走到这里说明缓存被并发关闭；保守返回不就绪而非重复探测。
			return []readyCheck{{Name: "readyz", OK: false, Detail: "探测结果不可用"}}, false, false
		}
	}

	// 就绪探测的上游调用可能较慢，用独立超时保护，避免拖死探测协程。
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	checks, ready = s.probeReady(probeCtx)
	// 无论探测成功、失败还是内部 panic，都必须调用 finish：
	// 否则 running 标记会永久为 true，后续所有探测请求都会一直等待。
	c.finish(checks, ready)
	return checks, ready, false
}

// probeReady 执行一次真实探测，并保证任何 panic 都被就地消化。
//
// 为什么必须自己 recover：探测逻辑涉及多层可选接口与类型断言，一旦 panic
// 而未被捕获，readyCache 的 running 标记会永久停留在 true，导致 /readyz
// 之后的所有请求都卡在等待中（可用性事故）。
func (s *server) probeReady(ctx context.Context) (checks []readyCheck, ready bool) {
	ready = true
	defer func() {
		if rec := recover(); rec != nil {
			if s.logger != nil {
				s.logger.Error("readyz 探测 panic", "panic", fmt.Sprint(rec))
			}
			checks = []readyCheck{{Name: "readyz", OK: false, Detail: "探测过程异常"}}
			ready = false
		}
	}()
	checks = s.readyChecks(ctx)
	for _, ck := range checks {
		if !ck.OK {
			ready = false
		}
	}
	return checks, ready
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
