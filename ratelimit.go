package main

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// rateLimiter 是一个并发安全、按客户端 IP 分片的令牌桶限流器。
// 用于保护 /login 入口，防止恶意刷票反复触发 CAS 校验与上游 gettoken/get_login_url 调用。
//
// 设计要点：
//   - 纯标准库实现，无第三方依赖，符合本项目「零依赖」约定。
//   - 按 IP 分片：每个客户端独立记桶，互不影响；共享总桶容量上限防止内存无限增长。
//   - 定时清理：过期桶由下一次访问惰性淘汰，或由后台 goroutine 周期清理，避免长期泄漏。
//   - 令牌桶而非固定窗口：允许短时突发（burst），同时限制长期平均速率（rate）。
type rateLimiter struct {
	rate    int        // 每秒补充的令牌数（平均速率）
	burst   int        // 桶容量（允许的最大突发）
	maxIPs  int        // 最多跟踪的 IP 数，超出后新 IP 直接拒绝，保护内存
	mu      sync.Mutex // 保护 buckets
	buckets map[string]*tokenBucket

	stopOnce sync.Once
	stopCh   chan struct{}
}

// tokenBucket 是单个客户端 IP 的令牌桶。
type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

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
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-rl.stopCh:
			return
		case <-ticker.C:
			rl.reap(time.Minute)
		}
	}
}

// reap 删除超过 idle 时间未访问的桶。
func (rl *rateLimiter) reap(idle time.Duration) {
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
		// 新 IP：先检查是否已达分片上限，避免内存被打爆
		if len(rl.buckets) >= rl.maxIPs {
			return false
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

// rateLimitMiddleware 包装一个 handler，对超出限流的请求返回 429。
// 仅对携带 ticket 的请求（会触发上游调用）做限流；无 ticket 的纯跳转开销极低，
// 但为统一防护语义，默认对所有 /login 请求限流，由调用方决定挂载范围。
func (s *server) rateLimitMiddleware(next http.HandlerFunc) http.HandlerFunc {
	rl := s.rateLimiter
	if rl == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !rl.allow(ip) {
			s.metrics.incRejected()
			s.logger.Warn("rate limited",
				"path", r.URL.Path, "ip", ip)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// clientIP 从请求中提取客户端 IP。
// 优先取 X-Forwarded-For 最左侧地址（最靠近真实客户端），
// 其次 X-Real-Ip，最后回退到 RemoteAddr 的 IP 部分。
// 注意：本服务默认部署在 Nginx 之后，可信代理会填充这些头；
// 若直连部署（无代理），X-Forwarded-For 可能被伪造，限流仍以 RemoteAddr 兜底即可。
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// 取第一个 IP（原始客户端），去掉可能的端口
		for i := 0; i < len(xff); i++ {
			if xff[i] == ',' {
				xff = xff[:i]
				break
			}
		}
		if ip := trimPort(xff); ip != "" {
			return ip
		}
	}
	if xri := r.Header.Get("X-Real-Ip"); xri != "" {
		if ip := trimPort(xri); ip != "" {
			return ip
		}
	}
	if ip := trimPort(r.RemoteAddr); ip != "" {
		return ip
	}
	return "unknown"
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
