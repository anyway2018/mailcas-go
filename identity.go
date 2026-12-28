package main

import "strings"

// Identity 是「用户已通过身份认证」这一事实的抽象表示，与具体认证协议无关。
//
// 设计说明：早期版本该类型名为 casIdentity 并定义在 cas.go 中，导致来源层
// （MailResolver）的接口签名直接依赖 CAS 这个具体认证协议的类型。现已中立化到
// 本文件，使来源层与认证层彻底解耦——将来接入 OIDC / SAML 等认证协议时，
// 各 resolver 实现与测试无需任何改动。
//
// 字段语义：
//   - UID：认证协议返回的用户唯一标识。CAS 场景下为 <cas:user>（通常是工号）；
//     其他协议下为对应的主体标识（如 OIDC 的 sub 或自定义 claim）。
//   - Attributes：认证协议额外释放的用户属性集合，键名大小写不敏感查找
//     （见 lookupAttr）。CAS 3.0 场景下为 <cas:attributes> 的键值对；
//     协议未释放任何属性时为 nil。
type Identity struct {
	UID        string
	Attributes map[string]string
}

// lookupAttr 从属性集合中按名称查找，优先精确匹配，其次大小写不敏感匹配。
// 兼容不同认证实现对属性名大小写的差异（如 email / Email / EMAIL）。
func lookupAttr(attrs map[string]string, name string) (string, bool) {
	if v, ok := attrs[name]; ok {
		return v, true
	}
	for k, v := range attrs {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}
