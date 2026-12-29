package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// newHTTPClient 构造带超时与证书校验的 HTTP 客户端。
// 相比旧版 PHP curl_get（无超时、不校验证书），这里默认开启 TLS 证书校验并设置超时。
//
// 连接池与协议：
//   - ForceAttemptHTTP2：自定义 Transport 若不显式开启，即使上游支持 HTTP/2 也会
//     退化为 HTTP/1.1，在高并发下多一次连接建立与队头阻塞。
//   - MaxIdleConnsPerHost：默认 2 对本项目远远不够——所有上游调用都集中在
//     CAS 与企业邮两个 host 上，连接无法复用会显著放大 TLS 握手成本。
//     这里按「300 人同时登录、单次请求含 2~3 个上游调用」的量级留足余量。
func newHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

// redactURL 把 URL 的查询串替换为 "xxx"，用于错误信息脱敏。
// gettoken / get_login_url 等接口把 corpsecret、access_token 放在查询参数里，
// 而 net/http 在请求失败时会把完整 URL 写进 *url.Error；若原样包装进日志，
// 网络抖动时明文密钥就会落到日志文件/采集系统。此函数只保留协议、主机与路径。
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "(invalid url)"
	}
	if u.RawQuery != "" {
		u.RawQuery = "xxx"
	}
	// access_token 等也可能出现在 fragment，一并清除
	u.Fragment = ""
	if u.User != nil {
		u.User = url.User("xxx")
	}
	return u.String()
}

// sanitizeReqErr 把 client.Do 返回的错误转换为不含查询串的安全错误。
// 保留底层错误的类别（超时 / 连接拒绝等）便于排障，但丢弃其中的 URL。
//
// 注意必须递归处理嵌套的 *url.Error：http.Client 失败时常返回多层嵌套
// （如 Get "外层URL": Get "内层URL": dial tcp ...），只脱敏最外层会漏掉
// 内层 URL 里的 ticket / access_token。
func sanitizeReqErr(err error, rawURL string) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		inner := urlErr.Err
		// 内层可能仍是 *url.Error，递归脱敏其 URL
		var nested *url.Error
		if errors.As(inner, &nested) {
			inner = fmt.Errorf("%s %s: %w", nested.Op, redactURL(nested.URL), nested.Err)
		}
		return fmt.Errorf("%s %s: %w", urlErr.Op, redactURL(urlErr.URL), inner)
	}
	return fmt.Errorf("请求 %s 失败: %w", redactURL(rawURL), err)
}

// postJSON 发起 JSON POST 请求并把响应解析到 dst。
// 供网易企业邮箱开放平台等「POST + JSON 请求体 + 自定义请求头」接口使用。
// headers 可携带鉴权头，payload 可携带凭据；二者绝不写入错误信息，
// 出错时仅经 sanitizeReqErr 脱敏 URL（与 getJSON 保持同一安全基线）。
func postJSON(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, payload any, dst any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("序列化请求体失败: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return doJSONRequest(client, rawURL, req, dst)
}

// getJSON 发起 GET 请求并把 JSON 响应解析到 dst。
// 出错时返回包含接口名但不含任何密钥/令牌的可读错误。
func getJSON(ctx context.Context, client *http.Client, rawURL string, dst interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	return doJSONRequest(client, rawURL, req, dst)
}

// doJSONRequest 执行请求并读取、解析 JSON 响应，限制响应体大小并脱敏网络错误。
func doJSONRequest(client *http.Client, rawURL string, req *http.Request, dst any) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("请求失败: %w", sanitizeReqErr(err, rawURL))
	}
	defer resp.Body.Close()

	// 限制响应体大小，防止异常上游返回超大内容
	const maxBody = 1 << 20 // 1 MiB
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("读取响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("解析 JSON 失败: %w", err)
	}
	return nil
}

// buildURL 用安全的方式拼接查询参数，避免手工字符串拼接带来的转义问题。
func buildURL(base, path string, params map[string]string) string {
	u := base + path
	if len(params) == 0 {
		return u
	}
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + q.Encode()
}
