package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// rateLimiter 是一个并发安全、按客户端 IP 分片的令牌桶限流器。
// 用于保护 /login 入口，防止恶意刷票反复触发 CAS 校验与上游 gettoken/get_login_url 调用。
//
// 设计要点：
//   - 纯标准库实现，无第三方依赖，符合本项目「零依赖」约定。
//   - 按 IP 分片：每个客户端独立记桶，互不影响；共享总桶容量上限防止内存无限增长。
//   - 定时清理：过期桶由后台 goroutine 周期清理，避免长期泄漏。
//   - 令牌桶而非固定窗口：允许短时突发（burst），同时限制长期平均速率（rate）。
//
// 【v3.7.0 安全加固】
//  1. 桶数达到 maxIPs 时不再「硬拒绝新 IP」，改为淘汰最久未访问的桶（LRU）。
//     旧实现下攻击者只要伪造/切换大量来源 IP 填满桶表，后续所有真实师生都会
//     因「新建桶被拒」而拿到 429，等于用一个廉价请求放大成全站拒绝服务。
//  2. 客户端 IP 提取不再无条件信任 X-Forwarded-For，详见 clientIP。
//  3. 无凭据请求（仅 302 到认证中心登录页，不触发任何上游调用）不消耗令牌，
//     避免大量「误点入口」挤占真正带票据请求的额度。
type rateLimiter struct {
	rate   int // 每秒补充的令牌数（平均速率）
	burst  int // 桶容量（允许的最大突发）
	maxIPs int // 最多跟踪的 IP 数，超出后淘汰最久未访问的桶，保护内存

	mu      sync.Mutex
	buckets map[string]*tokenBucket

	evicted atomic.Int64 // 因桶表已满而淘汰的次数（可观测性）

	stopOnce sync.Once
	stopCh   chan struct{}
}

// tokenBucket 是单个客户端 IP 的令牌桶。
type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

// 清理相关常量。
//
// idleTTL：桶超过该时长未被访问即视为可回收。
// reapInterval：后台清理周期。
// 二者刻意分离（旧实现两者都是 1 分钟，导致「刚过期就扫描」的无效清理偏多，
// 且桶在过期后仍会占用内存直到下一轮扫描）。
const (
	rateLimitIdleTTL      = 10 * time.Minute
	rateLimitReapInterval = 5 * time.Minute
)

// newRateLimiter 创建限流器并启动后台清理协程。
// rate 为每秒令牌数，burst 为桶容量。rate<=0 表示不限流（返回 nil）。
func newRateLimiter(rate, burst, maxIPs int) *rateLimiter {
	if rate <= 0 || burst <= 0 {
		return nil
	}
	rl := &rateLimiter{
		rate:    rate,
		burst:   burst,
		maxIPs:  maxIPs,
		buckets: make(map[string]*tokenBucket),
		stopCh:  make(chan struct{}),
	}
	go rl.reapLoop()
	return rl
}

// stop 停止后台清理协程（用于测试与优雅退出）。
func (rl *rateLimiter) stop() {
	if rl == nil {
		return
	}
	rl.stopOnce.Do(func() { close(rl.stopCh) })
}

// reapLoop 周期清理长时间未访问的桶，防止 IP 分片无限增长。
func (rl *rateLimiter) reapLoop() {
	ticker := time.NewTicker(rateLimitReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-rl.stopCh:
			return
		case <-ticker.C:
			rl.reap(rateLimitIdleTTL)
		}
	}
}

// reap 删除超过 idle 时间未访问的桶。
func (rl *rateLimiter) reap(idle time.Duration) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	for ip, b := range rl.buckets {
		if now.Sub(b.lastRefill) > idle {
			delete(rl.buckets, ip)
		}
	}
}

// allow 判断该 IP 是否放行本次请求，并在放行时消耗一个令牌。
func (rl *rateLimiter) allow(ip string) bool {
	if rl == nil {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	b, ok := rl.buckets[ip]
	if !ok {
		// 新 IP：桶表已满时淘汰最久未访问的桶，而不是拒绝该 IP。
		// 拒绝新 IP 会让「填满桶表」变成全站拒绝服务的放大器（见类型注释）。
		if len(rl.buckets) >= rl.maxIPs {
			rl.evictOldestLocked()
		}
		b = &tokenBucket{tokens: float64(rl.burst), lastRefill: now}
		rl.buckets[ip] = b
	} else {
		// 按经过时间补充令牌，上限为 burst
		elapsed := now.Sub(b.lastRefill).Seconds()
		b.tokens += elapsed * float64(rl.rate)
		if b.tokens > float64(rl.burst) {
			b.tokens = float64(rl.burst)
		}
		b.lastRefill = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evictOldestLocked 淘汰最久未访问的桶。调用方必须已持有 rl.mu。
func (rl *rateLimiter) evictOldestLocked() {
	var oldestIP string
	var oldest time.Time
	for ip, b := range rl.buckets {
		if oldestIP == "" || b.lastRefill.Before(oldest) {
			oldestIP, oldest = ip, b.lastRefill
		}
	}
	if oldestIP != "" {
		delete(rl.buckets, oldestIP)
		rl.evicted.Add(1)
	}
}

// rateLimitMiddleware 包装登录入口 handler。
//
// 行为：
//   - 请求未携带认证凭据时直接放行：它只会 302 到认证中心登录页，
//     不触发任何上游调用，消耗令牌没有意义，反而会挤占真实登录请求的额度。
//   - 超出限流时不再返回裸 429 错误页，而是 302 到 FALLBACK_URL，
//     与项目「绝不向用户暴露错误页」的原则保持一致（指标与日志仍如实记录）。
func (s *server) rateLimitMiddleware(next http.HandlerFunc) http.HandlerFunc {
	rl := s.rateLimiter
	if rl == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		// 无凭据请求不参与限流（见上）。认证实现未声明 credentialDetector 时
		// 保持旧行为（全部限流），避免对第三方实现产生隐式语义变化。
		if d, ok := s.auth.(credentialDetector); ok && !d.HasCredential(r) {
			next(w, r)
			return
		}
		ip := clientIP(r, s.cfg.TrustProxy)
		if !rl.allow(ip) {
			s.metrics.incRejected()
			s.logger.Warn("rate limited",
				"path", r.URL.Path, "ip", maskIP(ip))
			// 与其他失败环节一致：302 到兜底地址，不向用户暴露 429 错误页。
			// 仍保留 Retry-After 头，便于自动化客户端识别被限流。
			w.Header().Set("Retry-After", "1")
			if s.cfg.FallbackURL == "" {
				// 兜底地址由配置校验保证非空；这里仅作防御性兜底，
				// 避免极端情况下 302 到空地址造成跳转异常。
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			noStoreRedirect(w, r, s.cfg.FallbackURL)
			return
		}
		next(w, r)
	}
}

// clientIP 从请求中提取用于限流分片的客户端 IP。
//
// 【安全要点】默认（trustProxy=false）只用 RemoteAddr，完全忽略
// X-Forwarded-For / X-Real-Ip。原因：这两个头是明文请求头，客户端可任意伪造。
// 旧实现无条件取 XFF 最左侧地址，攻击者只需每次随机伪造一个 XFF 即可
// ① 绕过限流（每次都落到新桶、满桶放行）；② 用伪造 IP 填满 maxIPs 桶表，
// 使真实师生全部被判为「新 IP」而遭拒绝。
//
// trustProxy=true 时（确认前置代理可信且覆盖式写入转发头）取 XFF **最右侧**
// 地址：Nginx 用 $remote_addr 覆盖写入时该值即真实客户端；
// 若链路上有多层代理各自追加，最右侧是离本服务最近的那一跳，
// 最左侧则可被最外层之外的客户端伪造，因此最右侧更安全。
func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// 取最后一个 IP（最近一跳可信代理写入/追加的），去掉可能的端口
			last := xff
			if i := strings.LastIndex(xff, ","); i >= 0 {
				last = xff[i+1:]
			}
			if ip := trimPort(strings.TrimSpace(last)); ip != "" {
				return ip
			}
		}
		if xri := r.Header.Get("X-Real-Ip"); xri != "" {
			if ip := trimPort(strings.TrimSpace(xri)); ip != "" {
				return ip
			}
		}
	}
	if ip := trimPort(r.RemoteAddr); ip != "" {
		return ip
	}
	return "unknown"
}

// maskIP 对客户端 IP 做脱敏后再写入日志，避免完整个人可识别信息进入日志系统。
// IPv4 保留前三段（形如 203.0.113.x），IPv6 保留前 3 组。
// 排障所需的「是否同一网段/是否同一出口」信息仍保留。
func maskIP(ip string) string {
	if ip == "" || ip == "unknown" {
		return "unknown"
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "invalid"
	}
	if v4 := parsed.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.x", v4[0], v4[1], v4[2])
	}
	// IPv6：保留前 3 组（如 2001:db8:85a3::x）
	parts := strings.Split(parsed.String(), ":")
	if len(parts) < 4 {
		// 形如 "::1" 的极短地址无法安全截取，整体脱敏
		return "ipv6:x"
	}
	return strings.Join(parts[:3], ":") + "::x"
}

// trimPort 从 "ip:port" 或 "[ipv6]:port" 中剥离端口，仅返回 IP。
func trimPort(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	// 无端口（纯 IP）
	return addr
}
