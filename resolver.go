package main

import "context"

// MailInfo 是映射结果：邮箱登录账号。
//
// 【v3.9.3 变更】移除了原 `Status int` 字段。该字段自 v3.9.0 移除企业微信通讯录
// 来源后已无任何生产者（恒为 0），主流程也从不读取它，契约测试同样不校验——
// 留着只会误导第三方实现者以为需要填写。第三方 resolver 只需返回 Mail。
type MailInfo struct {
	Mail string // 传给企业邮 get_login_url 的登录账号，如 user@example.edu.cn
}

// MailResolver 把认证得到的身份信息解析为邮箱登录账号。
// 不同学校的数据源可能不同（CAS 属性 / 自建接口 / 数据库等），
// 只需实现本接口并在 newMailResolver 中注册，主流程 handler 无需改动。
//
// 参数类型为中立的 Identity（见 identity.go），与具体认证协议解耦：
// 无论身份来自 CAS、OIDC 还是 SAML，resolver 实现都无需改动。
type MailResolver interface {
	Resolve(ctx context.Context, identity Identity) (MailInfo, error)
}

// newMailResolver 按配置选择映射实现。
// 当前固定为「认证属性直取」（attrResolver），与具体认证协议无关，
// 不依赖任何外部通讯录凭据；MailResolver 接口保留供未来扩展其他来源。
func newMailResolver(cfg *Config) (MailResolver, error) {
	return &attrResolver{
		mailAttrs: cfg.MailAttributes,
	}, nil
}
