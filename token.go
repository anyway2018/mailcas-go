package main

import (
	"context"
	"sync"
	"time"
)

// tokenCache 并发安全地缓存一个 access_token，并在过期前提前让缓存失效。
// 目标层各实现（腾讯企业邮 / 网易企业邮箱）分别使用独立实例，不能混用。
//
// 并发刷新（singleflight）：invalidate 之后，高并发请求会同时发现缓存为空，
// 若不加以协调会各自向 gettoken 发起刷新，造成 token 抖动与上游限流。
// 这里用一把独立的刷新锁串行化上游 gettoken 调用，并配合二次 get 检查，
// 保证同一时刻最多只有一个 goroutine 真正请求上游，其余等待后直接复用缓存。
type tokenCache struct {
	mu        sync.Mutex
	token     string
	expiresAt time.Time

	// refreshOnce 惰性初始化 refreshCh，使 tokenCache 的零值即可直接使用
	// （项目内多处使用 &tokenCache{} 字面量构造）。
	refreshOnce sync.Once
	refreshCh   chan struct{} // 容量为 1 的信号量，替代 sync.Mutex 以支持 ctx 取消
}

func (c *tokenCache) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiresAt) {
		return c.token
	}
	return ""
}

func (c *tokenCache) set(token string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = token
	c.expiresAt = time.Now().Add(ttl)
}

func (c *tokenCache) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = ""
	c.expiresAt = time.Time{}
}

// lockRefresh 获取刷新锁，返回解锁函数。
//
// 调用方在持锁期间完成「二次 get 检查 + 上游刷新 + set」。
// 等待锁的 goroutine 拿到锁后会重新 get，命中刚写入的缓存则无需再刷上游，
// 从而把并发刷新收敛为一次。
//
// 【v3.7.0 变更】锁改为可被 ctx 取消：旧实现用 sync.Mutex，等待锁的 goroutine
// 无法响应请求取消/超时——一旦上游 gettoken 卡住，后续所有请求都会一直排队，
// 直到客户端断开也无法及时释放。现在 ctx 已取消时立即返回错误，不再无限等待。
func (c *tokenCache) lockRefresh(ctx context.Context) (func(), error) {
	// 先显式检查：ctx 已取消时必须确定性地返回错误。
	// 若只靠 select，锁空闲与 ctx.Done() 同时就绪会随机命中其中一支，
	// 导致「ctx 已取消必须报错」的契约出现偶发失败。
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.refreshOnce.Do(func() { c.refreshCh = make(chan struct{}, 1) })
	select {
	case c.refreshCh <- struct{}{}:
		return func() { <-c.refreshCh }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// isTokenExpired 判断是否为 access_token 失效/过期相关错误码。
// 用于目标层 GetLoginURL 在 token 被上游拒绝时自动刷新重试一次。
func isTokenExpired(errcode int) bool {
	switch errcode {
	case 40001, 40014, 42001:
		return true
	default:
		return false
	}
}
