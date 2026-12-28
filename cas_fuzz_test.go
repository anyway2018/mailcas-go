package main

import (
	"strings"
	"testing"
)

// FuzzParseCASResponse 对 CAS XML 解析做模糊测试。
//
// 背景：parseCASResponse 处理的是**完全不可信**的上游输入（CAS 响应体可能来自
// 被劫持的中间人、被攻陷的 CAS，或攻击者构造的畸形报文）。历史上该逻辑只用
// 少量固定用例覆盖，畸形 XML 的行为（panic / 超长属性 / 命名空间爆炸等）没有保障。
//
// 本 fuzz 测试锁定的安全属性：
//  1. 任何输入都不得 panic（panic 会让整个进程崩溃，属可用性事故）；
//  2. 任何输入都不得发生 XXE（Go encoding/xml 天然免疫，此处防止将来被改回退）；
//  3. 解析失败必须返回 error，不得返回半成品身份（否则主流程会用脏 UID 继续换凭据）。
//
// 运行方式：
//
//	go test -run=^$ -fuzz=FuzzParseCASResponse -fuzztime=30s
func FuzzParseCASResponse(f *testing.F) {
	seeds := []string{
		`<serviceResponse><authenticationSuccess><user>24548</user></authenticationSuccess></serviceResponse>`,
		`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess>` +
			`<cas:user>t001</cas:user><cas:attributes><cas:email>a@b.c</cas:email></cas:attributes>` +
			`</cas:authenticationSuccess></cas:serviceResponse>`,
		`<serviceResponse><authenticationFailure code="INVALID_TICKET">bad</authenticationFailure></serviceResponse>`,
		`<serviceResponse></serviceResponse>`,
		`<serviceResponse><authenticationSuccess><user></user></authenticationSuccess></serviceResponse>`,
		`not xml at all`,
		``,
		`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` +
			`<serviceResponse><authenticationSuccess><user>&xxe;</user></authenticationSuccess></serviceResponse>`,
		`<serviceResponse><authenticationSuccess><user>24548</user></serviceResponse>`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		identity, err := parseCASResponse(data)

		// 属性 1/3：不得 panic（由 fuzz 框架隐式保证，此处显式说明语义）
		// 属性 2：不得发生 XXE —— 返回的 UID/属性中不得出现本地文件特征内容
		if strings.Contains(identity.UID, "root:") || strings.Contains(identity.UID, "/etc/passwd") {
			t.Fatalf("疑似 XXE 泄露，UID=%q，输入=%q", identity.UID, data)
		}
		for k, v := range identity.Attributes {
			if strings.Contains(v, "root:") || strings.Contains(v, "/etc/passwd") {
				t.Fatalf("疑似 XXE 泄露，属性 %s=%q，输入=%q", k, v, data)
			}
		}

		// 属性 3：解析失败必须返回 error，且不得返回半成品身份
		if err != nil {
			if identity.UID != "" || identity.Attributes != nil {
				t.Fatalf("解析失败时不得返回半成品身份: %+v err=%v 输入=%q", identity, err, data)
			}
			return
		}

		// 解析成功时 UID 必须非空（parseCASResponse 的契约）
		if strings.TrimSpace(identity.UID) == "" {
			t.Fatalf("解析成功但 UID 为空，输入=%q", data)
		}
	})
}
