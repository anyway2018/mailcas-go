package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// defaultExmailAPIBase 为腾讯企业邮 API 的默认基址。
// 作为常量而非可变全局变量，测试通过 exmailClient.apiBase 字段注入 httptest 地址。
const defaultExmailAPIBase = "https://api.exmail.qq.com/cgi-bin"

type exmailTokenResp struct {
	ErrCode     int    `json:"errcode"`
	ErrMsg      string `json:"errmsg"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

type exmailLoginURLResp struct {
	ErrCode  int    `json:"errcode"`
	ErrMsg   string `json:"errmsg"`
	LoginURL string `json:"login_url"`
}

// exmailClient 封装腾讯企业邮 API 调用所需的依赖，避免包级可变全局变量。
type exmailClient struct {
	client  *http.Client
	cfg     *Config
	cache   *tokenCache // 企业邮 token 独立缓存
	apiBase string      // API 基址，默认 defaultExmailAPIBase，测试可注入 httptest
}

// accessToken 获取并缓存腾讯企业邮 access_token。
// 注意：企业邮与企业微信通讯录是两个独立的 token 体系，必须使用各自的 secret 分别获取。
// stale 非空表示调用方手里的 token 已被上游拒绝，需要换取「不同于 stale」的新 token；
// 为空表示走常规路径，有缓存即用。
// 通过 lockRefresh 串行化上游 gettoken，配合二次 get 检查收敛并发刷新。
//
// 关键：stale 路径同样必须参与二次检查，否则并发重试会各自打上游造成惊群
// （详见 wecom.go accessToken 的说明）。
func (e *exmailClient) accessToken(ctx context.Context, stale string) (string, error) {
	if stale == "" {
		if t := e.cache.get(); t != "" {
			return t, nil
		}
	}

	unlock, err := e.cache.lockRefresh(ctx)
	if err != nil {
		return "", fmt.Errorf("等待 token 刷新锁失败: %w", err)
	}
	defer unlock()

	// 等待刷新锁期间，其他 goroutine 可能已写入新 token：
	// 常规路径直接复用；stale 路径仅当缓存 token 已不同于 stale 时复用。
	if t := e.cache.get(); t != "" && t != stale {
		return t, nil
	}

	u := buildURL(e.apiBase, "/gettoken", map[string]string{
		"corpid":     e.cfg.ExmailCorpID,
		"corpsecret": e.cfg.ExmailSecret,
	})
	var resp exmailTokenResp
	if err := getJSON(ctx, e.client, u, &resp); err != nil {
		return "", fmt.Errorf("企业邮 gettoken: %w", err)
	}
	if resp.ErrCode != 0 || resp.AccessToken == "" {
		return "", fmt.Errorf("企业邮 gettoken 失败 errcode=%d errmsg=%s", resp.ErrCode, resp.ErrMsg)
	}
	ttl := time.Duration(resp.ExpiresIn)*time.Second - e.cfg.TokenCacheSkew
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	e.cache.set(resp.AccessToken, ttl)
	return resp.AccessToken, nil
}

// Name 实现 LoginTarget 接口，返回目标标识。
func (e *exmailClient) Name() string { return "tencent" }

// probeToken 实现 targetProber 接口，供 /readyz 就绪探测与启动预热使用。
// 命中缓存时不会产生额外上游调用。
func (e *exmailClient) probeToken(ctx context.Context) error {
	_, err := e.accessToken(ctx, "")
	return err
}

// GetLoginURL 用企业邮箱账号(biz_mail)换取一次性免密登录链接。
// login_url 一次性有效且有效期短（约 300 秒），不可缓存、不可复用。
//
// 实现 LoginTarget 接口（见 target.go）。
func (e *exmailClient) GetLoginURL(ctx context.Context, bizMail string) (string, error) {
	var stale string // 上一轮被上游拒绝的 token
	var lastErr error
	retried := false

	for attempt := 0; attempt < 2; attempt++ {
		token, err := e.accessToken(ctx, stale)
		if err != nil {
			return "", err
		}
		u := buildURL(e.apiBase, "/service/get_login_url", map[string]string{
			"access_token": token,
			"userid":       bizMail,
		})
		var resp exmailLoginURLResp
		if err := getJSON(ctx, e.client, u, &resp); err != nil {
			return "", fmt.Errorf("企业邮 get_login_url: %w", err)
		}
		if resp.ErrCode == 0 && strings.TrimSpace(resp.LoginURL) != "" {
			return resp.LoginURL, nil
		}

		lastErr = fmt.Errorf("企业邮 get_login_url 失败 errcode=%d errmsg=%s", resp.ErrCode, resp.ErrMsg)

		// token 无效/过期：记下被拒绝的 token，下一轮要求换取不同的新 token
		if isTokenExpired(resp.ErrCode) && attempt == 0 {
			stale = token
			retried = true
			continue
		}
		break
	}

	if retried {
		return "", fmt.Errorf("%w；已自动刷新 token 重试 1 次仍失败", lastErr)
	}
	return "", lastErr
}
