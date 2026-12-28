package main

import (
	"context"
	"fmt"
	"net/http"
)

// MailInfo 是映射结果：邮箱登录账号 + 账号状态（仅用于日志/审计）。
type MailInfo struct {
	Mail   string // 传给企业邮 get_login_url 的登录账号，如 user@example.edu.cn
	Status int    // 上游返回的账号状态，供日志审计，0 表示未知
}

// MailResolver 把认证得到的身份信息解析为邮箱登录账号。
// 不同学校的数据源可能不同（企业微信通讯录 / CAS 属性 / 自建接口 / 数据库等），
// 只需实现本接口并在 newMailResolver 中注册，主流程 handler 无需改动。
//
// 参数类型为中立的 Identity（见 identity.go），与具体认证协议解耦：
// 无论身份来自 CAS、OIDC 还是 SAML，resolver 实现都无需改动。
type MailResolver interface {
	Resolve(ctx context.Context, identity Identity) (MailInfo, error)
}

// newMailResolver 按配置选择映射实现。
func newMailResolver(cfg *Config, client *http.Client) (MailResolver, error) {
	switch cfg.MailResolver {
	case "wecom":
		return &wecomResolver{
			client:    client,
			cfg:       cfg,
			cache:     &tokenCache{},
			apiBase:   defaultWecomAPIBase,
			userIDTpl: cfg.WecomUserIDTemplate,
			mailField: cfg.WecomMailField,
		}, nil
	case "cas":
		return &casAttrResolver{
			mailAttrs: cfg.CASMailAttributes,
		}, nil
	default:
		return nil, fmt.Errorf("未注册的映射来源: %s", cfg.MailResolver)
	}
}
