package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
)

// checkConfigTimeout 是 --check-config 试连上游的总超时。
const checkConfigTimeout = 5 * time.Second

// runCheckConfig 在不起 HTTP 服务的前提下校验配置并试连上游。
// 输出全部写入 out，便于运维在部署前确认 .env 与 CAS / 目标凭据是否正确；
// 返回 true 表示配置合法且全部上游就绪。
// 审计日志只做可写性探测（见 checkAuditWritable），不会写入任何审计记录。
func runCheckConfig(cfg *Config, logger *slog.Logger, out io.Writer) bool {
	client := newHTTPClient(cfg.HTTPTimeout)
	auth, err := newAuthenticator(cfg, client)
	if err != nil {
		fmt.Fprintf(out, "  [FAIL] 认证层初始化: %v\n", err)
		return false
	}
	target, err := newLoginTarget(cfg, client)
	if err != nil {
		fmt.Fprintf(out, "  [FAIL] 登录目标初始化: %v\n", err)
		return false
	}
	s := &server{
		cfg:    cfg,
		client: client,
		auth:   auth,
		target: target,
		logger: logger,
	}
	return checkConfigReady(s, out)
}

// checkConfigReady 输出脱敏摘要与启动告警，并复用 /readyz 的上游探测逻辑。
// 独立成函数便于测试注入带 mock 上游的 server。
func checkConfigReady(s *server, out io.Writer) bool {
	fmt.Fprintln(out, "配置检查：")
	s.logger.Info("check-config 配置摘要", s.cfg.summary()...)
	for _, w := range s.cfg.startupWarnings() {
		fmt.Fprintf(out, "  [WARN] %s\n", w)
	}
	// 审计日志可写性：正式启动时打不开只会降级为 WARN（不阻塞启动），
	// 因此这里必须显式探测并在部署前暴露问题，否则运维会以为审计已生效。
	checkAuditWritable(s.cfg.AuditLogPath, out)

	ctx, cancel := context.WithTimeout(context.Background(), checkConfigTimeout)
	defer cancel()
	checks := s.readyChecks(ctx)

	allOK := true
	for _, ck := range checks {
		if ck.OK {
			fmt.Fprintf(out, "  [OK]   %s\n", ck.Name)
		} else {
			fmt.Fprintf(out, "  [FAIL] %s: %s\n", ck.Name, ck.Detail)
			allOK = false
		}
	}
	if allOK {
		fmt.Fprintln(out, "配置检查通过")
	} else {
		fmt.Fprintln(out, "配置检查失败：存在不可达或未就绪的上游")
	}
	return allOK
}

// checkAuditWritable 探测独立审计日志路径是否可写，仅输出提示、不影响返回结果。
//
// 背景：v3.9.3 起审计日志打不开不再拒绝启动（降级为 WARN），代价是「配了却没生效」
// 可能在运行期被忽略。--check-config 作为部署前自检，必须把这个问题提前暴露出来：
// 容器 read_only 且未挂载卷、父目录不存在、权限不足等都会在这里被指出。
func checkAuditWritable(path string, out io.Writer) {
	if strings.TrimSpace(path) == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		fmt.Fprintf(out, "  [WARN] 独立审计日志不可写（启动时将降级为仅常规日志）：%s: %v\n", path, err)
		return
	}
	_ = f.Close()
	fmt.Fprintf(out, "  [OK]   audit_log: %s\n", path)
}
