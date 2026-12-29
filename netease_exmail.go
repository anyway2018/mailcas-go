package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// defaultNeteaseAPIBase 是网易企业邮箱对外开放平台 API 的默认基址。
// 作为常量而非可变全局变量，测试通过 neteaseExmailClient.apiBase 注入 httptest 地址；
// 若本校开通时网易下发不同的接入域名，可通过 NETEASE_API_BASE 覆盖，无需改代码。
const defaultNeteaseAPIBase = "https://api.qiye.163.com"

// neteaseAPIResp 是网易开放平台统一响应包装：
//
//	{ "code": 0, "success": true, "message": "", "data": {...} }
//
// 使用泛型承接不同接口的 data 结构。code == 0 为成功（success 为冗余布尔，
// 以 code 为准，兼容个别接口省略 success 字段的情况）。
type neteaseAPIResp[T any] struct {
	Code    int    `json:"code"`
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    T      `json:"data"`
}

// flexibleInt64 兼容 JSON 数字与数字字符串（如 7200 或 "7200"）。
// 网易企业邮箱开放平台实测把 ssoAuthTokenExpiredTime 以字符串返回（如 "1799120703"），
// 而白皮书示例及部分环境返回数字，因此这里统一按「数字或数字字符串」解析。
// 无法解析为整数时（如日期格式字符串、null、空串）回退为 0，交由 neteaseTokenTTL
// 走保守 TTL——过期时间只影响缓存时长，不应因格式差异阻断已成功签发的 token。
type flexibleInt64 int64

func (f *flexibleInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		*f = 0
		return nil
	}
	*f = flexibleInt64(n)
	return nil
}

// neteaseSSOAuthTokenData 是 /api/pub/token/ssoAuthToken 的 data。
type neteaseSSOAuthTokenData struct {
	SSOAuthToken            string        `json:"ssoAuthToken"`
	SSOAuthTokenExpiredTime flexibleInt64 `json:"ssoAuthTokenExpiredTime"`
}

// neteaseSSOSignData 是 /api/sso/ssoSign 的 data。
// Endpoint 由接口动态下发（如 entryhz.qiye.163.com），不可硬编码。
type neteaseSSOSignData struct {
	Sign     string `json:"sign"`
	Endpoint string `json:"endpoint"`
}

// neteaseExmailClient 实现 LoginTarget 与 targetProber，对接网易企业邮箱 SSO。
//
// 三步换取一次性免密登录链接（依据《网易企业邮箱对外开放平台技术白皮书 V1.17》）：
//  1. POST /api/pub/token/ssoAuthToken（appId + authCode + orgOpenId）
//     → 换取 ssoAuthToken，复用 tokenCache 缓存（含 skew 提前失效 + singleflight 收敛）；
//  2. POST /api/sso/ssoSign（请求头 qiye-sso-auth-token，入参 accountName + domain）
//     → 换取一次性签名 sign 与动态 endpoint；
//  3. 拼免密登录 URL：{endpoint}?sso_token={sign}&account_name={前缀}&domain={域名}。
//
// 与腾讯企业邮的适配点：邮箱来源侧（企业微信 / CAS）仍返回完整邮箱，
// 由本实现内部拆分为 accountName（前缀）+ domain（域名），对主流程透明；
// ssoAuthToken 与腾讯 access_token 分属不同进程内 tokenCache，绝不混用。
type neteaseExmailClient struct {
	client  *http.Client
	cfg     *Config
	cache   *tokenCache // ssoAuthToken 独立缓存
	apiBase string      // 默认 defaultNeteaseAPIBase，测试可注入 httptest
}

// Name 实现 LoginTarget 接口，返回目标标识（用于日志与 /readyz 探测项名称）。
func (n *neteaseExmailClient) Name() string { return "netease" }

// probeToken 实现 targetProber 接口，供 /readyz 就绪探测与启动预热使用。
// 命中缓存时不产生额外上游调用。
func (n *neteaseExmailClient) probeToken(ctx context.Context) error {
	_, err := n.ssoAuthToken(ctx, "")
	return err
}

// commonHeaders 构造每个网易开放平台请求都要带的公共头，含防重放的非必选字段。
// qiye-timestamp（毫秒）与 qiye-nonce（12 位随机值）按白皮书规范附带，
// 预留服务端防重放校验，成本极低。
func (n *neteaseExmailClient) commonHeaders() (map[string]string, error) {
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"qiye-app-id":      n.cfg.NeteaseAppID,
		"qiye-org-open-id": n.cfg.NeteaseOrgOpenID,
		"qiye-timestamp":   strconv.FormatInt(time.Now().UnixMilli(), 10),
		"qiye-nonce":       nonce,
	}, nil
}

// randomNonce 生成 12 位十六进制随机串（6 字节），满足白皮书「长度 12 随机值」要求。
func randomNonce() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成随机 nonce 失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ssoAuthToken 获取并缓存「单点登录辅助凭证」ssoAuthToken。
// 语义与 exmailClient.accessToken / wecomResolver.accessToken 完全一致：
//   - stale 非空表示上一轮 ssoSign 因 token 失效被拒，需换取「不同于 stale」的新 token；
//   - 通过 lockRefresh 串行化上游调用 + 二次 get 检查，收敛并发刷新为一次。
func (n *neteaseExmailClient) ssoAuthToken(ctx context.Context, stale string) (string, error) {
	if stale == "" {
		if t := n.cache.get(); t != "" {
			return t, nil
		}
	}

	unlock, err := n.cache.lockRefresh(ctx)
	if err != nil {
		return "", fmt.Errorf("等待 ssoAuthToken 刷新锁失败: %w", err)
	}
	defer unlock()

	if t := n.cache.get(); t != "" && t != stale {
		return t, nil
	}

	headers, err := n.commonHeaders()
	if err != nil {
		return "", err
	}
	payload := map[string]string{
		"appId":     n.cfg.NeteaseAppID,
		"authCode":  n.cfg.NeteaseAuthCode,
		"orgOpenId": n.cfg.NeteaseOrgOpenID,
	}
	var resp neteaseAPIResp[neteaseSSOAuthTokenData]
	if err := postJSON(ctx, n.client, n.apiBase+"/api/pub/token/ssoAuthToken", headers, payload, &resp); err != nil {
		return "", fmt.Errorf("网易 ssoAuthToken: %w", err)
	}
	if resp.Code != 0 || resp.Data.SSOAuthToken == "" {
		// 只输出 code 与平台可读 message，绝不带 authCode 等凭据
		return "", fmt.Errorf("网易 ssoAuthToken 失败 code=%d message=%s",
			resp.Code, safeNeteaseMessage(resp.Message))
	}

	ttl := neteaseTokenTTL(int64(resp.Data.SSOAuthTokenExpiredTime), n.cfg.TokenCacheSkew)
	n.cache.set(resp.Data.SSOAuthToken, ttl)
	return resp.Data.SSOAuthToken, nil
}

// neteaseTokenTTL 把接口返回的 ssoAuthTokenExpiredTime 换算为缓存时长（已扣除提前过期 skew）。
// 白皮书未在该字段明确标注单位，实测/联调中可能为「绝对时间戳（秒/毫秒）」或「剩余秒数」，
// 这里按量级兼容三种形态，并对结果设 60 秒下限，避免临界失效导致的频繁刷新。
func neteaseTokenTTL(expiredTime int64, skew time.Duration) time.Duration {
	var ttl time.Duration
	switch {
	case expiredTime > 1e12: // 毫秒级 Unix 时间戳
		ttl = time.Until(time.UnixMilli(expiredTime))
	case expiredTime > 1e9: // 秒级 Unix 时间戳
		ttl = time.Until(time.Unix(expiredTime, 0))
	case expiredTime > 0: // 相对秒数
		ttl = time.Duration(expiredTime) * time.Second
	default:
		// 未返回有效期时保守缓存 5 分钟（token 刷新本身成本低，宁可多刷不冒险用过期的）
		ttl = 5 * time.Minute
	}
	ttl -= skew
	if ttl < 60*time.Second {
		return 60 * time.Second
	}
	return ttl
}

// GetLoginURL 用完整企业邮箱账号（biz_mail）换取网易企业邮箱一次性免密登录链接。
// sign 一次性有效、不可缓存或复用；endpoint 动态下发、每次以接口返回为准。
//
// 实现 LoginTarget 接口（见 target.go）。
func (n *neteaseExmailClient) GetLoginURL(ctx context.Context, mail string) (string, error) {
	accountName, domain, err := splitNeteaseMail(mail)
	if err != nil {
		return "", err
	}

	var stale string // 上一轮被 ssoSign 拒绝的 ssoAuthToken
	var lastErr error
	retried := false

	for attempt := 0; attempt < 2; attempt++ {
		token, err := n.ssoAuthToken(ctx, stale)
		if err != nil {
			return "", err
		}
		headers, err := n.commonHeaders()
		if err != nil {
			return "", err
		}
		headers["qiye-sso-auth-token"] = token
		payload := map[string]string{
			"accountName": accountName,
			"domain":      domain,
		}
		var resp neteaseAPIResp[neteaseSSOSignData]
		if err := postJSON(ctx, n.client, n.apiBase+"/api/sso/ssoSign", headers, payload, &resp); err != nil {
			return "", fmt.Errorf("网易 ssoSign: %w", err)
		}
		if resp.Code == 0 && resp.Data.Sign != "" && resp.Data.Endpoint != "" {
			loginURL, err := buildNeteaseLoginURL(resp.Data.Endpoint, resp.Data.Sign, accountName, domain)
			if err != nil {
				return "", err
			}
			return loginURL, nil
		}

		lastErr = fmt.Errorf("网易 ssoSign 失败 code=%d message=%s",
			resp.Code, safeNeteaseMessage(resp.Message))

		// 未明确 ssoAuthToken 失效的具体错误码（待凭据联调补充），
		// 因此对首次业务失败统一「强制刷新 ssoAuthToken 后重试 1 次」：
		// ssoSign 失败本身是低频路径，多一次刷 token 换取自愈能力，代价可接受。
		if attempt == 0 {
			stale = token
			retried = true
			continue
		}
		break
	}

	if retried {
		return "", fmt.Errorf("%w；已自动刷新 ssoAuthToken 重试 1 次仍失败", lastErr)
	}
	return "", lastErr
}

// splitNeteaseMail 把完整邮箱拆为「账号前缀 + 域名」。
// 不回显原始邮箱，避免个人可识别信息进入错误日志。
func splitNeteaseMail(mail string) (accountName, domain string, err error) {
	parts := strings.SplitN(strings.TrimSpace(mail), "@", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("网易登录邮箱须为 accountName@domain 格式")
	}
	accountName = strings.TrimSpace(parts[0])
	domain = strings.TrimSpace(parts[1])
	if accountName == "" || domain == "" || strings.ContainsAny(accountName+domain, " \t\r\n?#&/") {
		return "", "", fmt.Errorf("网易登录邮箱须为 accountName@domain 格式")
	}
	return accountName, domain, nil
}

// buildNeteaseLoginURL 用动态 endpoint + 一次性 sign 拼接免密登录 URL。
// endpoint 可能是纯主机名（如 entryhz.qiye.163.com）或完整 URL，缺协议时补 https://；
// 仅允许 http/https 且主机非空、无 userinfo，防止异常 endpoint 变成钓鱼链接。
// 主流程的 validateLoginURL 会再做 TARGET_URL_ALLOW_HOSTS 白名单校验。
func buildNeteaseLoginURL(endpoint, sign, accountName, domain string) (string, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", fmt.Errorf("网易 ssoSign 返回空 endpoint")
	}
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		// 不回显 endpoint 原值（来自外部，可能含异常内容）
		return "", fmt.Errorf("网易 ssoSign 返回非法 endpoint")
	}
	q := u.Query()
	q.Set("sso_token", sign)
	q.Set("account_name", accountName)
	q.Set("domain", domain)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// safeNeteaseMessage 截断上游返回的 message，避免异常长文本灌入日志。
// 平台 message 为可读提示，不含凭据；这里仅做长度上限保护。
func safeNeteaseMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	const maxLen = 200
	if len(msg) > maxLen {
		return msg[:maxLen] + "..."
	}
	return msg
}
