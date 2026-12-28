package main

import (
	"context"
	"fmt"
	"strings"
)

// casAttrResolver 直接从 CAS 3.0 校验响应携带的用户属性中取邮箱登录账号。
// 适用于没有部署企业微信、由统一认证中心（CAS）直接提供「电子邮箱」属性的老版本腾讯企业邮场景：
// 无需 WXWORK_CORPID / WXWORK_CONTACT_SECRET，也无需按工号查询企业微信通讯录。
//
// 使用前提：CAS_VALIDATE_PATH 必须指向能返回属性的 CAS 3.0 端点（如 Casdoor 的
// /cas/<org>/<app>/p3/serviceValidate、Apereo CAS 的 /p3/serviceValidate），
// 且该 CAS 应用已配置释放 email 属性；CAS 2.0 的 /serviceValidate 只返回 <cas:user>，
// 不含属性，会导致解析失败并兜底。
type casAttrResolver struct {
	mailAttrs []string // 候选属性名，按优先级依次尝试（大小写不敏感）
}

// Resolve 实现 MailResolver 接口，从 CAS 属性中取邮箱账号。
func (r *casAttrResolver) Resolve(_ context.Context, identity casIdentity) (MailInfo, error) {
	if len(identity.Attributes) == 0 {
		return MailInfo{}, fmt.Errorf("CAS 响应未携带任何属性：请确认 CAS_VALIDATE_PATH 指向 CAS 3.0 属性端点（如 /p3/serviceValidate），且 CAS 应用已配置释放 email 属性")
	}
	for _, name := range r.mailAttrs {
		val, ok := lookupCASAttr(identity.Attributes, name)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		mail := strings.TrimSpace(val)
		if !strings.Contains(mail, "@") {
			return MailInfo{}, fmt.Errorf("CAS 属性 %s=%q 不是合法邮箱地址", name, mail)
		}
		return MailInfo{Mail: mail, Status: 0}, nil
	}
	return MailInfo{}, fmt.Errorf("CAS 属性中未找到邮箱字段（已尝试 %s）：请核对 CAS_MAIL_ATTRIBUTE 与 CAS 释放的属性名", strings.Join(r.mailAttrs, "/"))
}
