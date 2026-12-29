package main

import (
	"context"
	"time"
)

// warmupTimeout 是启动预热的总超时上限。
// 预热只为首个真实请求消除冷启动，不应拖慢启动，因此取较短超时。
const warmupTimeout = 5 * time.Second

// warmup 在服务开始接收流量前，主动预热一次上游凭据缓存。
//
// 背景：token 仅缓存在进程内存（无状态设计），进程重启后缓存为空。
// 若不预热，第一个真实请求会承担全部冷启动成本；更糟的是在整校集中登录
// （如 300 人同时点登录）叠加刚重启的场景下，tokenCache 的刷新锁会让
// 所有请求排队等待同一次上游 gettoken，表现为首批用户集体卡顿。
//
// 预热策略：登录目标侧 token（目标实现 targetProber 时）+
// 认证中心可达性（与 /readyz、--check-config 共用 checkAuthReady / authProber 逻辑）。
// 来源层从认证属性直取邮箱，无需预热凭据。
//
// 失败处理：预热失败**不阻塞启动**。上游可能暂时不可用、凭据可能尚未生效，
// 这些都应由运行期请求与 /readyz 探测暴露，而非让服务起不来。
// 预热失败仅记录 WARN 日志，便于运维尽早发现配置问题。
func (s *server) warmup(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, warmupTimeout)
	defer cancel()

	// 认证中心可达性：未实现 authProber 的认证实现会直接判为就绪
	if ck := s.checkAuthReady(ctx); !ck.OK {
		s.logger.Warn("启动预热认证中心探测失败（不阻塞启动）",
			"auth", ck.Name, "err", ck.Detail)
	}

	// 登录目标侧 token
	if p, ok := s.target.(targetProber); ok {
		if err := p.probeToken(ctx); err != nil {
			s.logger.Warn("启动预热登录目标 token 失败（不阻塞启动）",
				"target", s.target.Name(), "err", err)
		} else {
			s.logger.Info("启动预热登录目标 token 成功", "target", s.target.Name())
		}
	}
}
