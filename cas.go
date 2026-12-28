package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// casIdentity 是 CAS 票据校验成功后得到的身份信息。
// UID 来自 <cas:user>（通常是工号）；Attributes 来自 CAS 3.0 的 <cas:attributes>
// （CAS 2.0 的 /serviceValidate 不返回属性，此时 Attributes 为空）。
type casIdentity struct {
	UID        string
	Attributes map[string]string
}

// casAttribute 用于接收 <cas:attributes> 下的任意属性节点。
// XMLName.Local 携带去掉命名空间前缀后的属性名（兼容 cas: 前缀与无前缀）。
type casAttribute struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

// casServiceResponse 对应 CAS 2.0 / 3.0 /serviceValidate 的 XML 响应。
// 使用 local name 匹配，兼容带 cas: 命名空间前缀与无前缀两种写法。
type casServiceResponse struct {
	Success *struct {
		User       string `xml:"user"`
		Attributes *struct {
			Items []casAttribute `xml:",any"`
		} `xml:"attributes"`
	} `xml:"authenticationSuccess"`
	Failure *struct {
		Code string `xml:"code,attr"`
		Text string `xml:",chardata"`
	} `xml:"authenticationFailure"`
}

// validateCASTicket 用 ST 向 CAS 校验，成功只返回身份标识（通常是工号）。
// 保留该签名以兼容既有调用方；需要 CAS 属性时请使用 validateCASIdentity。
func validateCASTicket(ctx context.Context, client *http.Client, cfg *Config, ticket string) (string, error) {
	identity, err := validateCASIdentity(ctx, client, cfg, ticket)
	if err != nil {
		return "", err
	}
	return identity.UID, nil
}

// validateCASIdentity 用 ST 向 CAS 校验，成功返回 UID 与 CAS 3.0 属性集合。
func validateCASIdentity(ctx context.Context, client *http.Client, cfg *Config, ticket string) (casIdentity, error) {
	u := cfg.CASBaseURL + cfg.CASValidatePath + "?service=" + url.QueryEscape(cfg.serviceURL()) +
		"&ticket=" + url.QueryEscape(ticket)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return casIdentity{}, fmt.Errorf("构造 CAS 校验请求失败: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		// 请求失败时 net/http 会把含 ticket 的完整 URL 写进错误，脱敏后再包装
		return casIdentity{}, fmt.Errorf("请求 CAS 校验接口失败: %w", sanitizeReqErr(err, u))
	}
	defer resp.Body.Close()

	// 限制响应体大小，防止异常上游返回超大内容
	const maxBody = 1 << 20 // 1 MiB
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return casIdentity{}, fmt.Errorf("读取 CAS 响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return casIdentity{}, fmt.Errorf("CAS 校验返回 HTTP %d", resp.StatusCode)
	}

	// 用 xml.Decoder 而非 xml.Unmarshal，显式声明 Strict 模式。
	// 说明：Go 的 encoding/xml 默认不解析任何外部实体（含外部 DTD），
	// 因此天然免疫 XXE；Strict=true 进一步拒绝语法不规范的输入。
	decoder := xml.NewDecoder(bytes.NewReader(body))
	decoder.Strict = true

	var parsed casServiceResponse
	if err := decoder.Decode(&parsed); err != nil {
		return casIdentity{}, fmt.Errorf("解析 CAS XML 失败: %w", err)
	}
	if parsed.Failure != nil {
		return casIdentity{}, fmt.Errorf("CAS 校验失败 code=%s", parsed.Failure.Code)
	}
	if parsed.Success == nil {
		return casIdentity{}, fmt.Errorf("CAS 响应缺少 authenticationSuccess")
	}
	uid := strings.TrimSpace(parsed.Success.User)
	if uid == "" {
		return casIdentity{}, fmt.Errorf("CAS 返回的 user 为空")
	}

	var attrs map[string]string
	if parsed.Success.Attributes != nil && len(parsed.Success.Attributes.Items) > 0 {
		attrs = make(map[string]string, len(parsed.Success.Attributes.Items))
		for _, a := range parsed.Success.Attributes.Items {
			name := strings.TrimSpace(a.XMLName.Local)
			if name == "" {
				continue
			}
			attrs[name] = strings.TrimSpace(a.Value)
		}
	}
	return casIdentity{UID: uid, Attributes: attrs}, nil
}

// lookupCASAttr 从 CAS 属性集合中按名称查找，大小写不敏感。
// 兼容不同 CAS 实现对属性名大小写的差异（如 email / Email / EMAIL）。
func lookupCASAttr(attrs map[string]string, name string) (string, bool) {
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
