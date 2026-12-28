package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newWecomTestServer 启动一个 httptest 服务并返回其 API 基址（含 /cgi-bin 路径）。
// 测试通过 wecomResolver.apiBase 字段注入该地址，不再修改包级全局变量。
func newWecomTestServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL + "/cgi-bin"
}

func testWecomConfig() *Config {
	return &Config{
		WecomCorpID:    "ww_example",
		WecomSecret:    "secret_example",
		TokenCacheSkew: 200 * time.Second,
	}
}

func TestWecomResolverTemplateAndField(t *testing.T) {
	apiBase := newWecomTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK","expires_in":7200}`))
		case "/cgi-bin/user/get":
			uid := r.URL.Query().Get("userid")
			if r.URL.Query().Get("access_token") != "TOK" {
				t.Errorf("access_token 不符")
			}
			if uid == "24548" {
				_, _ = w.Write([]byte(`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","email":"shi@personal.com","status":1}`))
				return
			}
			if uid == "stu90012" {
				_, _ = w.Write([]byte(`{"errcode":0,"userid":"stu90012","biz_mail":"stu90012@stu.example.edu.cn","status":1}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":60111,"errmsg":"userid not found"}`))
		}
	})

	newResolver := func(tpl, field string) *wecomResolver {
		return &wecomResolver{client: newHTTPClient(5 * time.Second), cfg: testWecomConfig(), cache: &tokenCache{}, apiBase: apiBase, userIDTpl: tpl, mailField: field}
	}

	// 情形 A：工号直接等于 userid，取 biz_mail
	r1 := newResolver("{uid}", "biz_mail")
	info, err := r1.Resolve(context.Background(), casIdentity{UID: "24548"})
	if err != nil || info.Mail != "shi@example.edu.cn" || info.Status != 1 {
		t.Fatalf("情形 A 失败: info=%+v err=%v", info, err)
	}

	// 模板带前缀：stu{uid}
	r2 := newResolver("stu{uid}", "biz_mail")
	info, err = r2.Resolve(context.Background(), casIdentity{UID: "90012"})
	if err != nil || info.Mail != "stu90012@stu.example.edu.cn" {
		t.Fatalf("模板带前缀失败: info=%+v err=%v", info, err)
	}

	// 取 email 字段
	r3 := newResolver("{uid}", "email")
	info, err = r3.Resolve(context.Background(), casIdentity{UID: "24548"})
	if err != nil || info.Mail != "shi@personal.com" {
		t.Fatalf("email 字段失败: info=%+v err=%v", info, err)
	}

	// 不存在的 userid
	if _, err := r1.Resolve(context.Background(), casIdentity{UID: "99999"}); err == nil {
		t.Fatalf("不存在的 userid 应报错")
	}
}

func TestWecomResolverTokenRefresh(t *testing.T) {
	var tokenCalls, userCalls int
	apiBase := newWecomTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			tokenCalls++
			_, _ = w.Write([]byte(`{"errcode":0,"access_token":"TOK","expires_in":7200}`))
		case "/cgi-bin/user/get":
			userCalls++
			if userCalls == 1 {
				_, _ = w.Write([]byte(`{"errcode":42001,"errmsg":"access_token expired"}`))
				return
			}
			_, _ = w.Write([]byte(`{"errcode":0,"userid":"24548","biz_mail":"shi@example.edu.cn","status":1}`))
		}
	})

	r := &wecomResolver{client: newHTTPClient(5 * time.Second), cfg: testWecomConfig(), cache: &tokenCache{}, apiBase: apiBase, userIDTpl: "{uid}", mailField: "biz_mail"}
	info, err := r.Resolve(context.Background(), casIdentity{UID: "24548"})
	if err != nil || info.Mail != "shi@example.edu.cn" {
		t.Fatalf("token 刷新重试失败: info=%+v err=%v", info, err)
	}
	if tokenCalls != 2 || userCalls != 2 {
		t.Fatalf("预期 gettoken/user/get 各调用 2 次，实际 %d/%d", tokenCalls, userCalls)
	}
}

func TestIsTokenExpired(t *testing.T) {
	for _, code := range []int{40001, 40014, 42001} {
		if !isTokenExpired(code) {
			t.Errorf("%d 应判定为 token 过期", code)
		}
	}
	for _, code := range []int{0, 60011, 60111, 40003} {
		if isTokenExpired(code) {
			t.Errorf("%d 不应判定为 token 过期", code)
		}
	}
}

// TestWecomErrHint 验证关键错误码的提示**内容可操作**，而非仅「非空」。
// 旧版只断言 != ""，而 default 分支无条件返回文档链接，
// 因此即使把所有 case 的提示改成一句废话，测试也照样通过（恒真断言）。
func TestWecomErrHint(t *testing.T) {
	cases := map[int]string{
		60020: "企业可信 IP",    // 出口 IP 白名单
		48009: "自建应用",       // secret 权限不足
		60111: "userid 不存在", // 成员不存在/不可见
		40003: "userid",     // 无效 userid
	}
	for code, want := range cases {
		got := wecomErrHint(code)
		if !strings.Contains(got, want) {
			t.Errorf("错误码 %d 的提示应含可操作关键词 %q，实际: %s", code, want, got)
		}
	}

	// token 过期类提示不得声称「将自动刷新重试」——
	// 重试在返回该错误前已发生并失败，这句话会误导运维以为系统还会重试。
	for _, code := range []int{40001, 40014, 42001} {
		got := wecomErrHint(code)
		if strings.Contains(got, "将自动刷新重试") {
			t.Errorf("错误码 %d 的提示不得声称还会重试: %s", code, got)
		}
	}

	// 未知错误码应给出文档链接兜底
	if !strings.Contains(wecomErrHint(99999), "http") {
		t.Errorf("未知错误码应给出文档链接兜底，实际: %s", wecomErrHint(99999))
	}
}
