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
	// Name 是依赖名，取自各层实现的 Name()：认证层（cas / oidc / ...）、目标层（tencent / netease）。
	// 接入新协议/新目标后名称会随之变化，告警规则请勿硬编码。
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	// 失败原因（脱敏后），成功时为空。仅用于日志与排查，不含任何密钥。
	Detail string `json:"detail,omitempty"`
}

// readyProbeTimeout 是单次就绪探测的独立超时上限。
const readyProbeTimeout = 5 * time.Second

// readyCache 是 /readyz 探测结果的带 TTL 缓存，并保证同一时刻只有一个探测在跑。
//
// 为什么需要缓存：/readyz 会真实请求 CAS 与上游 token 接口。若负载均衡、K8s
// readinessProbe、巡检脚本同时以秒级频率探测，每次都会打上游，既放大上游压力
// （可能触发上游限流），又会让「探测流量」污染业务指标。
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
//   - 认证中心：由 authProber 探测可达性（实现未注册该接口时跳过）
//   - 登录目标：能否获取目标侧凭据（如企业邮 access_token）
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

	// 探测必须与请求生命周期解耦，这是本函数最关键的一条约束。
	//
	// 若用请求 ctx 派生探测超时，客户端一旦断开（K8s readinessProbe 超时、LB 探活
	// 中断、巡检脚本 Ctrl-C、浏览器刷新），探测就会中途失败并返回「不就绪」；
	// 而该结果又会被 finish 写入 TTL 缓存，导致实例在整整一个 TTL 内对所有后续
	// 请求持续返回 503——一次客户端取消即可触发摘流量甚至重启循环。
	//
	// 因此这里用 WithoutCancel 剥离取消信号与截止时间，再叠加独立固定超时：
	// 探测结果只反映上游真实状态，与「谁在问、问的人还在不在」完全无关。
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readyProbeTimeout)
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
// /readyz、--check-config 与启动预热共用本函数及 checkAuthReady 的探测逻辑。
func (s *server) readyChecks(ctx context.Context) []readyCheck {
	checks := make([]readyCheck, 0, 2)
	checks = append(checks, s.checkAuthReady(ctx))
	checks = append(checks, s.checkTargetReady(ctx))
	return checks
}

// checkAuthReady 探测认证中心可达性。
// 认证实现 authProber 可选接口时主动探测；未实现（如前置网关 Header 透传、
// 无需外部上游的实现）视为就绪，不视为故障，与 checkTargetReady 的处理对称。
// 探测细节完全由各认证实现封装，本函数不含任何协议特定的 URL 构造。
func (s *server) checkAuthReady(ctx context.Context) readyCheck {
	name := "auth"
	if s.auth != nil {
		name = s.auth.Name()
	}
	p, ok := s.auth.(authProber)
	if !ok {
		return readyCheck{Name: name, OK: true}
	}
	if err := p.probeAuth(ctx); err != nil {
		return readyCheck{Name: name, OK: false, Detail: err.Error()}
	}
	return readyCheck{Name: name, OK: true}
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
