package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestValidateCASIdentityAttributes 覆盖 CAS 3.0 属性解析：
// 带 cas: 前缀、无前缀、多属性、空 attributes 各场景，以及大小写不敏感查找。
func TestValidateCASIdentityAttributes(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantUID   string
		wantAttrs map[string]string
		wantErr   bool
	}{
		{
			name: "Casdoor CAS3 带前缀多属性",
			body: `<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas">` +
				`<cas:authenticationSuccess><cas:user>24548</cas:user><cas:attributes>` +
				`<cas:email>shi@example.edu.cn</cas:email>` +
				`<cas:displayName>石老师</cas:displayName>` +
				`<cas:memberOf>staff</cas:memberOf>` +
				`</cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`,
			wantUID: "24548",
			wantAttrs: map[string]string{
				"email": "shi@example.edu.cn", "displayName": "石老师", "memberOf": "staff",
			},
		},
		{
			name: "无命名空间前缀属性",
			body: `<serviceResponse><authenticationSuccess><user>t001</user>` +
				`<attributes><mail>stu@stu.example.edu.cn</mail></attributes>` +
				`</authenticationSuccess></serviceResponse>`,
			wantUID:   "t001",
			wantAttrs: map[string]string{"mail": "stu@stu.example.edu.cn"},
		},
		{
			name: "CAS2 无属性节点",
			body: `<serviceResponse><authenticationSuccess><user>90012</user>` +
				`</authenticationSuccess></serviceResponse>`,
			wantUID:   "90012",
			wantAttrs: nil,
		},
		{
			name: "空 attributes 节点",
			body: `<serviceResponse><authenticationSuccess><user>90012</user>` +
				`<attributes></attributes></authenticationSuccess></serviceResponse>`,
			wantUID:   "90012",
			wantAttrs: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			cfg := &Config{
				PublicBaseURL: "https://mailcas.example.edu.cn", LoginPath: "/login",
				CASBaseURL: srv.URL, CASValidatePath: "/serviceValidate",
			}
			got, err := validateCASIdentity(context.Background(), srv.Client(), cfg, "ST-123")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if got.UID != tc.wantUID {
				t.Fatalf("uid=%q, want %q", got.UID, tc.wantUID)
			}
			if len(got.Attributes) != len(tc.wantAttrs) {
				t.Fatalf("attrs=%v, want %v", got.Attributes, tc.wantAttrs)
			}
			for k, v := range tc.wantAttrs {
				if got.Attributes[k] != v {
					t.Errorf("attr[%s]=%q, want %q", k, got.Attributes[k], v)
				}
			}
		})
	}
}

func TestLookupCASAttrCaseInsensitive(t *testing.T) {
	attrs := map[string]string{"Email": "a@example.edu.cn"}
	if v, ok := lookupAttr(attrs, "email"); !ok || v != "a@example.edu.cn" {
		t.Fatalf("应大小写不敏感命中，实际 v=%q ok=%v", v, ok)
	}
	if _, ok := lookupAttr(attrs, "mail"); ok {
		t.Fatalf("不存在的属性不应命中")
	}
}

// TestCASAttrResolver 覆盖 cas 模式的邮箱解析：候选属性优先级、大小写、缺失与非法格式。
func TestCASAttrResolver(t *testing.T) {
	r := &attrResolver{mailAttrs: []string{"email", "mail"}}

	info, err := r.Resolve(context.Background(), Identity{
		UID: "24548", Attributes: map[string]string{"email": "shi@example.edu.cn", "displayName": "石老师"},
	})
	if err != nil || info.Mail != "shi@example.edu.cn" || info.Status != 0 {
		t.Fatalf("命中 email 失败: info=%+v err=%v", info, err)
	}

	// 候选属性回退 + 大小写不敏感
	info, err = r.Resolve(context.Background(), Identity{
		UID: "t001", Attributes: map[string]string{"MAIL": "stu@stu.example.edu.cn"},
	})
	if err != nil || info.Mail != "stu@stu.example.edu.cn" {
		t.Fatalf("候选 mail 回退失败: info=%+v err=%v", info, err)
	}

	// 无属性（CAS 2.0 端点）
	if _, err := r.Resolve(context.Background(), Identity{UID: "24548"}); err == nil ||
		!strings.Contains(err.Error(), "CAS 3.0") {
		t.Fatalf("无属性应给出 CAS 3.0 端点提示，实际: %v", err)
	}

	// 属性都不匹配
	if _, err := r.Resolve(context.Background(), Identity{
		UID: "24548", Attributes: map[string]string{"name": "石老师"},
	}); err == nil || !strings.Contains(err.Error(), "未找到邮箱字段") {
		t.Fatalf("缺少邮箱属性应报明确错误，实际: %v", err)
	}

	// 邮箱格式非法（唯一候选不含 @，全部候选失败后报错）
	if _, err := r.Resolve(context.Background(), Identity{
		UID: "24548", Attributes: map[string]string{"email": "not-an-email"},
	}); err == nil || !strings.Contains(err.Error(), "不是合法邮箱") {
		t.Fatalf("非法邮箱应报错，实际: %v", err)
	}
}

// TestAttrResolverFallbackSkipsInvalidCandidate 验证候选属性按优先级回退：
// 首个候选存在但不是合法邮箱时不得终止解析，而应继续尝试后续候选。
// 真实场景：CAS 常同时释放 email（个人邮箱或工号）与 mail（企业邮账号）。
func TestAttrResolverFallbackSkipsInvalidCandidate(t *testing.T) {
	r := &attrResolver{mailAttrs: []string{"email", "mail"}}

	info, err := r.Resolve(context.Background(), Identity{
		UID: "24548", Attributes: map[string]string{
			"email": "24548",              // 首个候选非法（工号）
			"mail":  "shi@example.edu.cn", // 次个候选才是企业邮账号
		},
	})
	if err != nil {
		t.Fatalf("首个候选非法时应回退到后续候选，实际报错: %v", err)
	}
	if info.Mail != "shi@example.edu.cn" {
		t.Fatalf("应命中次个候选 mail，实际: %+v", info)
	}

	// 空值候选同样应跳过，而非终止解析
	info, err = r.Resolve(context.Background(), Identity{
		UID: "24548", Attributes: map[string]string{
			"email": "   ",
			"mail":  "shi@example.edu.cn",
		},
	})
	if err != nil || info.Mail != "shi@example.edu.cn" {
		t.Fatalf("空值候选应跳过并回退: info=%+v err=%v", info, err)
	}
}

// TestAttrResolverErrorNoAttrValueLeak 验证错误信息只含属性名、不含属性值。
// 属性值属于 PII，而该错误会同时进入 WARN 日志与审计文件（safeErr 只脱 URL query）。
func TestAttrResolverErrorNoAttrValueLeak(t *testing.T) {
	r := &attrResolver{mailAttrs: []string{"email", "mail"}}
	const secretVal = "zhangsan-secret"

	_, err := r.Resolve(context.Background(), Identity{
		UID: "24548", Attributes: map[string]string{
			"email": secretVal,
			"mail":  secretVal,
		},
	})
	if err == nil {
		t.Fatalf("全部候选非法应报错")
	}
	if strings.Contains(err.Error(), secretVal) {
		t.Errorf("错误信息泄露了属性值: %v", err)
	}
	if strings.Contains(safeErr(err), secretVal) {
		t.Errorf("写入审计的 reason 泄露了属性值: %q", safeErr(err))
	}
	// 仍应保留属性名，便于运维定位
	if !strings.Contains(err.Error(), "email") {
		t.Errorf("错误信息应保留属性名以便排查: %v", err)
	}
}

func TestParseAttrList(t *testing.T) {
	got := parseAttrList(" email , mail, EMAIL , , ")
	want := []string{"email", "mail"}
	if len(got) != len(want) {
		t.Fatalf("parseAttrList=%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseAttrList=%v, want %v", got, want)
		}
	}
	if got := parseAttrList("  "); len(got) != 0 {
		t.Fatalf("空输入应返回空列表，实际 %v", got)
	}
}
