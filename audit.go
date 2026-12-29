package main

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

// auditRecord 是一条结构化审计记录（JSON Lines）。
// 刻意不含完整邮箱、任何密钥、CAS 票据与一次性登录链接，避免审计文件成为凭据泄露面。
type auditRecord struct {
	Time      string `json:"time"`                 // RFC3339 时间戳
	School    string `json:"school,omitempty"`     // 学校标识
	UID       string `json:"uid,omitempty"`        // CAS 身份标识（工号）
	Event     string `json:"event"`                // 事件名，如 sso_success / resolve_failed
	Stage     string `json:"stage,omitempty"`      // 失败环节
	Target    string `json:"target,omitempty"`     // 登录目标（tencent / netease）
	Reason    string `json:"reason,omitempty"`     // 脱敏后的失败原因
	ElapsedMS int64  `json:"elapsed_ms,omitempty"` // 整链路耗时（毫秒）
}

// auditor 将审计记录追加写入独立文件。
// 与常规 INFO 日志分离，便于合规留存与独立采集；写入失败绝不影响登录主流程。
type auditor struct {
	mu     sync.Mutex
	file   *os.File
	enc    *json.Encoder
	school string
}

// newAuditor 按 AUDIT_LOG_PATH 构造审计器；路径为空时返回 nil 表示不启用。
// 文件以追加模式打开（O_APPEND|O_CREATE），权限 0640，避免覆盖历史审计记录。
//
// 【v3.9.3 修正】打开失败时返回 (nil, err)，但调用方（newServer）**不再因此拒绝启动**：
// 容器默认 read_only 且未挂载审计卷时，配了 AUDIT_LOG_PATH 就会直接起不来，
// 而审计属可观测性能力，不应让整个登录服务不可用。改为降级为 WARN 并继续启动
// （常规 INFO/WARN 日志仍完整记录登录结果）。
func newAuditor(path, school string) (*auditor, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return &auditor{
		file:   f,
		enc:    json.NewEncoder(f),
		school: school,
	}, nil
}

// record 追加一条审计记录。nil 接收者（未启用审计）时为空操作。
// 任何写失败都不返回错误、不 panic，调用方无需分支处理。
func (a *auditor) record(r auditRecord) {
	if a == nil {
		return
	}
	r.Time = time.Now().Format(time.RFC3339)
	if r.School == "" {
		r.School = a.school
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.enc.Encode(r)
}

// close 释放审计文件句柄，供优雅退出调用。nil 接收者安全。
func (a *auditor) close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.file.Close()
}

// safeErr 把错误信息脱敏为可写入审计文件的简短文本：
// 去掉 URL 查询串（其中可能含 corpsecret / access_token / ticket / code 等凭据），
// 并限制长度，避免审计文件成为凭据泄露或超长注入面。
func safeErr(err error) string {
	if err == nil {
		return ""
	}
	fields := strings.Fields(err.Error())
	for i, f := range fields {
		if idx := strings.IndexByte(f, '?'); idx >= 0 {
			fields[i] = f[:idx] + "?xxx"
		}
	}
	s := strings.Join(fields, " ")
	const maxLen = 300
	if len(s) > maxLen {
		s = s[:maxLen] + "..."
	}
	return s
}
