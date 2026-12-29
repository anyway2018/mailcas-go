package main

import (
	"context"
	"fmt"
	"strings"
)

// attrResolver 直接从认证响应携带的用户属性中取邮箱登录账号。
// 它是协议中立的：只认 Identity.Attributes，由认证实现（CAS / OIDC / SAML / 前置网关
// Header 透传等）负责把属性填进该集合，无需任何外部通讯录凭据。
//
// 使用前提：认证实现需释放「电子邮箱」属性。CAS 场景下 CAS_VALIDATE_PATH 必须指向
// 能返回属性的 CAS 3.0 端点（如 Casdoor 的 /cas/<org>/<app>/p3/serviceValidate、
// Apereo CAS 的 /p3/serviceValidate），且该 CAS 应用已配置释放 email 属性；
// CAS 2.0 的 /serviceValidate 只返回 <cas:user>，不含属性，会导致解析失败并兜底。
type attrResolver struct {
	mailAttrs []string // 候选属性名，按优先级依次尝试（大小写不敏感）
}

// Resolve 实现 MailResolver 接口，从认证属性中取邮箱账号。
//
// 候选属性按 r.mailAttrs 顺序依次尝试，取「第一个非空且含 @ 的值」。
// 某个候选存在但不是合法邮箱时**不终止**，而是跳过继续试下一个——
// 认证中心常同时释放多个邮箱类属性（如 email 存个人邮箱或工号、mail 才是企业邮账号），
// 若首个候选非法就报错，会让本可成功的登录直接失败。
//
// 安全约束：错误信息只包含属性**名**，绝不包含属性**值**。
// 属性值属于个人可识别信息（PII），而本错误会同时进入 WARN 日志与审计文件
// （safeErr 只脱 URL query，脱不到这里），带值会造成泄露。
func (r *attrResolver) Resolve(_ context.Context, identity Identity) (MailInfo, error) {
	if len(identity.Attributes) == 0 {
		return MailInfo{}, fmt.Errorf("认证响应未携带任何属性：CAS 场景请确认 CAS_VALIDATE_PATH 指向 CAS 3.0 属性端点（如 /p3/serviceValidate），且认证中心已配置释放邮箱属性")
	}
	// invalid 记录「存在但不是合法邮箱」的候选属性名，用于在全部候选都失败时给出可操作的提示。
	var invalid []string
	for _, name := range r.mailAttrs {
		val, ok := lookupAttr(identity.Attributes, name)
		if !ok {
			continue
		}
		mail := strings.TrimSpace(val)
		if mail == "" {
			continue
		}
		if !strings.Contains(mail, "@") {
			invalid = append(invalid, name)
			continue
		}
		return MailInfo{Mail: mail, Status: 0}, nil
	}
	if len(invalid) > 0 {
		return MailInfo{}, fmt.Errorf("认证属性 %s 不是合法邮箱地址（值不含 @，已跳过全部候选）：请检查认证中心侧邮箱属性映射", strings.Join(invalid, "/"))
	}
	return MailInfo{}, fmt.Errorf("认证属性中未找到邮箱字段（已尝试 %s）：请核对 MAIL_ATTRIBUTE（兼容旧别名 CAS_MAIL_ATTRIBUTE）与认证中心释放的属性名", strings.Join(r.mailAttrs, "/"))
}
