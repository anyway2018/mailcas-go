package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// 本文件定义 MailResolver 与 LoginTarget 的「契约测试」。
//
// 价值：这两个接口是本项目对外承诺的扩展点（第三方可自行实现接入 LDAP、
// 数据库、网易企业邮等）。契约测试把「实现方必须满足的行为」固化为可复用的
// 检查项，新增实现时调用 runMailResolverContract / runLoginTargetContract
// 即可自证合规，无需重复编写零散断言。
//
// 契约条款见各 case 的注释，它们同时也是对实现方的文档约束。

// mailResolverContract 描述一个 MailResolver 实现的契约夹具。
type mailResolverContract struct {
	// name 是实现名，仅用于测试输出。
	name string
	// newResolver 每次调用返回一个新的 resolver 实例（避免用例间共享 token 缓存）。
	newResolver func(t *testing.T) MailResolver
	// valid 是应成功解析的身份。
	valid Identity
	// wantMail 是 valid 身份应解析出的邮箱账号。
	wantMail string
	// unknown 是应解析失败的身份（如不存在的工号、缺少必要属性）。
	unknown Identity
	// ioBound 表示实现是否发起上游 I/O。
	// 为 true 时，契约要求「ctx 已取消必须返回 error」；
	// 为 false（如纯属性读取）时只要求不 panic。
	ioBound bool
	// secrets 是不得出现在任何 error 信息中的敏感值。
	secrets []string
}

// runMailResolverContract 对给定 MailResolver 实现执行全部契约检查。
// 第三方新增 resolver 时，只需构造 mailResolverContract 并调用本函数。
func runMailResolverContract(t *testing.T, c mailResolverContract) {
	t.Helper()

	// 条款 1：合法身份必须解析成功，返回期望邮箱。
	t.Run(c.name+"/valid_identity", func(t *testing.T) {
		r := c.newResolver(t)
		info, err := r.Resolve(context.Background(), c.valid)
		if err != nil {
			t.Fatalf("合法身份应解析成功，实际报错: %v", err)
		}
		if info.Mail != c.wantMail {
			t.Errorf("邮箱不符: got=%q want=%q", info.Mail, c.wantMail)
		}
		// 邮箱必须是可直接用于换取登录链接的完整地址
		if !strings.Contains(info.Mail, "@") {
			t.Errorf("返回的邮箱必须含 @: %q", info.Mail)
		}
		// 不得返回「已禁用/已退出」状态——那会让主流程拦截合法用户
		if info.Status == 2 || info.Status == 5 {
			t.Errorf("合法身份不得返回禁用/退出状态: status=%d", info.Status)
		}
	})

	// 条款 2：无法解析的身份必须返回 error，且不得返回半成品结果。
	t.Run(c.name+"/unknown_identity", func(t *testing.T) {
		r := c.newResolver(t)
		info, err := r.Resolve(context.Background(), c.unknown)
		if err == nil {
			t.Fatalf("无法解析的身份应报错，实际返回: %+v", info)
		}
		if info.Mail != "" {
			t.Errorf("失败时不得返回邮箱（避免主流程用脏数据换链接）: %q", info.Mail)
		}
	})

	// 条款 3：空 UID 必须返回 error。
	t.Run(c.name+"/empty_uid", func(t *testing.T) {
		r := c.newResolver(t)
		info, err := r.Resolve(context.Background(), Identity{UID: ""})
		if err == nil {
			t.Fatalf("空 UID 应报错，实际返回: %+v", info)
		}
		if info.Mail != "" {
			t.Errorf("失败时不得返回邮箱: %q", info.Mail)
		}
	})

	// 条款 4：ctx 已取消时不得 panic；发起上游 I/O 的实现必须返回 error。
	t.Run(c.name+"/cancelled_context", func(t *testing.T) {
		r := c.newResolver(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		info, err := r.Resolve(ctx, c.valid)
		if c.ioBound && err == nil {
			t.Errorf("ctx 已取消时，发起上游 I/O 的实现必须报错，实际返回: %+v", info)
		}
		if err != nil && info.Mail != "" {
			t.Errorf("失败时不得返回邮箱: %q", info.Mail)
		}
	})

	// 条款 5：重复解析同一身份结果必须稳定（不得因内部缓存产生漂移）。
	t.Run(c.name+"/idempotent", func(t *testing.T) {
		r := c.newResolver(t)
		first, err := r.Resolve(context.Background(), c.valid)
		if err != nil {
			t.Fatalf("首次解析失败: %v", err)
		}
		for i := 0; i < 3; i++ {
			got, err := r.Resolve(context.Background(), c.valid)
			if err != nil {
				t.Fatalf("第 %d 次解析失败: %v", i+2, err)
			}
			if got.Mail != first.Mail || got.Status != first.Status {
				t.Errorf("第 %d 次结果漂移: got=%+v want=%+v", i+2, got, first)
			}
		}
	})

	// 条款 6：任何 error 都不得泄露敏感凭据。
	t.Run(c.name+"/no_secret_leak", func(t *testing.T) {
		if len(c.secrets) == 0 {
			t.Skip("该实现无敏感凭据，跳过")
		}
		r := c.newResolver(t)
		for _, id := range []Identity{c.valid, c.unknown, {UID: ""}} {
			_, err := r.Resolve(context.Background(), id)
			if err == nil {
				continue
			}
			for _, s := range c.secrets {
				if s != "" && strings.Contains(err.Error(), s) {
					t.Errorf("error 泄露了敏感凭据 %q: %v", s, err)
				}
			}
		}
	})
}

// TestMailResolverContract_Wecom 对 wecomResolver 执行契约检查。
func TestMailResolverContract_Wecom(t *testing.T) {
	apiBase := newWecomTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK","expires_in":7200}`))
		case "/cgi-bin/user/get":
			if r.URL.Query().Get("userid") == "24548" {
				_, _ = w.Write([]byte(`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","status":1}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":60111,"errmsg":"userid not found"}`))
		}
	})

	cfg := testWecomConfig()
	runMailResolverContract(t, mailResolverContract{
		name: "wecomResolver",
		newResolver: func(t *testing.T) MailResolver {
			return &wecomResolver{
				client: newHTTPClient(5 * time.Second), cfg: cfg, cache: &tokenCache{},
				apiBase: apiBase, userIDTpl: "{uid}", mailField: "biz_mail",
			}
		},
		valid:    Identity{UID: "24548"},
		wantMail: "shi@example.edu.cn",
		unknown:  Identity{UID: "99999"},
		ioBound:  true,
		secrets:  []string{cfg.WecomSecret, cfg.WecomCorpID},
	})
}

// TestMailResolverContract_CASAttr 对 casAttrResolver 执行契约检查。
func TestMailResolverContract_CASAttr(t *testing.T) {
	runMailResolverContract(t, mailResolverContract{
		name: "casAttrResolver",
		newResolver: func(t *testing.T) MailResolver {
			return &casAttrResolver{mailAttrs: []string{"email", "mail"}}
		},
		valid:    Identity{UID: "24548", Attributes: map[string]string{"email": "shi@example.edu.cn"}},
		wantMail: "shi@example.edu.cn",
		unknown:  Identity{UID: "24548", Attributes: map[string]string{"cn": "张三"}},
		ioBound:  false, // 纯属性读取，不发起上游 I/O
	})
}

// loginTargetContract 描述一个 LoginTarget 实现的契约夹具。
type loginTargetContract struct {
	name       string
	newTarget  func(t *testing.T) LoginTarget
	validMail  string
	secrets    []string
	wantURLSub string // 期望登录链接包含的子串，用于确认拿到的是目标平台地址
}

// runLoginTargetContract 对给定 LoginTarget 实现执行全部契约检查。
func runLoginTargetContract(t *testing.T, c loginTargetContract) {
	t.Helper()

	// 条款 1：Name 必须非空（用于日志与就绪探测）。
	t.Run(c.name+"/name", func(t *testing.T) {
		if n := c.newTarget(t).Name(); n == "" {
			t.Error("Name() 不得为空")
		}
	})

	// 条款 2：合法邮箱必须换到可跳转的 http(s) 链接。
	t.Run(c.name+"/valid_mail", func(t *testing.T) {
		got, err := c.newTarget(t).GetLoginURL(context.Background(), c.validMail)
		if err != nil {
			t.Fatalf("合法邮箱应换取链接成功: %v", err)
		}
		if !strings.HasPrefix(got, "http://") && !strings.HasPrefix(got, "https://") {
			t.Errorf("登录链接必须是 http(s) 绝对地址: %q", got)
		}
		if c.wantURLSub != "" && !strings.Contains(got, c.wantURLSub) {
			t.Errorf("登录链接应含 %q，实际: %q", c.wantURLSub, got)
		}
	})

	// 条款 3：空邮箱必须返回 error。
	t.Run(c.name+"/empty_mail", func(t *testing.T) {
		got, err := c.newTarget(t).GetLoginURL(context.Background(), "")
		if err == nil {
			t.Fatalf("空邮箱应报错，实际返回: %q", got)
		}
		if got != "" {
			t.Errorf("失败时不得返回链接: %q", got)
		}
	})

	// 条款 4：ctx 已取消必须返回 error（换取链接必然发起上游 I/O）。
	t.Run(c.name+"/cancelled_context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := c.newTarget(t).GetLoginURL(ctx, c.validMail)
		if err == nil {
			t.Errorf("ctx 已取消必须报错，实际返回: %q", got)
		}
	})

	// 条款 5：error 不得泄露敏感凭据。
	t.Run(c.name+"/no_secret_leak", func(t *testing.T) {
		if len(c.secrets) == 0 {
			t.Skip("该实现无敏感凭据，跳过")
		}
		for _, mail := range []string{c.validMail, ""} {
			_, err := c.newTarget(t).GetLoginURL(context.Background(), mail)
			if err == nil {
				continue
			}
			for _, s := range c.secrets {
				if s != "" && strings.Contains(err.Error(), s) {
					t.Errorf("error 泄露了敏感凭据 %q: %v", s, err)
				}
			}
		}
	})
}

// TestLoginTargetContract_Exmail 对 exmailClient 执行契约检查。
func TestLoginTargetContract_Exmail(t *testing.T) {
	apiBase := newExmailTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK_EXMAIL","expires_in":7200}`))
		case "/cgi-bin/service/get_login_url":
			if r.URL.Query().Get("userid") == "" {
				_, _ = w.Write([]byte(`{"errcode":60011,"errmsg":"invalid userid"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":0,"login_url":"https://exmail.example.edu.cn/sso?code=ONCE"}`))
		}
	})

	cfg := testExmailConfig()
	runLoginTargetContract(t, loginTargetContract{
		name: "exmailClient",
		newTarget: func(t *testing.T) LoginTarget {
			return &exmailClient{
				client: newHTTPClient(5 * time.Second), cfg: cfg,
				cache: &tokenCache{}, apiBase: apiBase,
			}
		},
		validMail:  "shi@example.edu.cn",
		secrets:    []string{cfg.ExmailSecret, cfg.ExmailCorpID},
		wantURLSub: "exmail.example.edu.cn",
	})
}
