package main

import (
	"context"
	"fmt"
	"net/http"
)

// LoginTarget 是「登录目标」抽象：把邮箱账号换取一次性免密登录链接。
//
// 设计说明：早期版本 handler.go 直接硬编码调用 exmailClient.getLoginURL，
// 登录目标与腾讯企业邮强绑定。现已抽象为接口，使「邮箱来源」与「登录目标」
// 成为两个正交维度——可任意组合（企业微信/CAS/LDAP 来源 × 腾讯/网易目标）。
//
// 实现约定：
//   - 返回的链接必须是一次性、短时有效的免密入口，调用方会以 302 跳转并禁止缓存；
//     因此实现方不得缓存、不得复用该链接。
//   - 邮箱参数为完整邮箱地址（如 zhangsan@example.edu.cn）。若目标平台要求
//     拆分为「账号前缀 + 域名」，由实现方在内部自行拆分，对主流程透明。
//   - 任何失败都应返回 error（主流程统一兜底跳转），不得 panic。
type LoginTarget interface {
	// Name 返回目标标识（如 "tencent" / "netease"），用于日志与就绪探测。
	Name() string
	// GetLoginURL 用完整邮箱账号换取一次性免密登录链接。
	GetLoginURL(ctx context.Context, mail string) (string, error)
}

// targetProber 是可选接口：供 /readyz 就绪探测与启动预热使用。
// 目标实现若持有需要预热的凭据（如 access_token），应实现本接口。
// 未实现时，就绪探测与预热会跳过该目标，不视为故障。
type targetProber interface {
	// probeToken 主动获取/刷新一次目标侧凭据，验证上游可用性。
	// 命中缓存时不应产生额外上游调用。
	probeToken(ctx context.Context) error
}

// newLoginTarget 按配置选择登录目标实现（当前支持 tencent / netease）。
// 新增目标只需实现 LoginTarget 并在此注册，主流程无需改动。
func newLoginTarget(cfg *Config, client *http.Client) (LoginTarget, error) {
	switch cfg.MailTarget {
	case "tencent", "": // 空值兜底为腾讯，兼容未显式配置 MAIL_TARGET 的旧部署
		return &exmailClient{
			client:  client,
			cfg:     cfg,
			cache:   &tokenCache{},
			apiBase: defaultExmailAPIBase,
		}, nil
	case "netease":
		apiBase := cfg.NeteaseAPIBase
		if apiBase == "" {
			apiBase = defaultNeteaseAPIBase
		}
		return &neteaseExmailClient{
			client:  client,
			cfg:     cfg,
			cache:   &tokenCache{},
			apiBase: apiBase,
		}, nil
	default:
		return nil, fmt.Errorf("未注册的登录目标: %s", cfg.MailTarget)
	}
}
