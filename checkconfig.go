package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"
)

// checkConfigTimeout 是 --check-config 试连上游的总超时。
const checkConfigTimeout = 5 * time.Second

// runCheckConfig 在不起 HTTP 服务、不打开审计文件的前提下校验配置并试连上游。
// 输出全部写入 out，便于运维在部署前确认 .env 与 CAS / 目标凭据是否正确；
// 返回 true 表示配置合法且全部上游就绪。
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
