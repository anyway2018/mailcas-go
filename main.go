package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// version / commit 由构建时通过 -ldflags -X 注入，便于运维定位当前运行版本。
// 未注入时显示为 dev，不影响本地运行与测试。
var (
	version = "dev"
	commit  = "none"
)

func main() {
	cfg, err := loadConfig()
	if err != nil {
		// 配置错误时 fail fast，避免带着空密钥或错误地址上线
		slog.Error("配置加载失败", "err", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.LogLevel)

	// --check-config：只校验配置并试连上游，不起服务、不写审计文件。
	// 配置合法且上游就绪退出 0，否则退出 1，便于部署前自检与 CI 校验。
	if len(os.Args) > 1 && os.Args[1] == "--check-config" {
		if !runCheckConfig(cfg, logger, os.Stdout) {
			os.Exit(1)
		}
		return
	}
	srv, err := newServer(cfg, logger)
	if err != nil {
		logger.Error("初始化失败", "err", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	// 健康检查与指标接口固定挂载，不受 LOGIN_PATH 影响
	mux.HandleFunc("/healthz", srv.handleHealthz)
	mux.HandleFunc("/readyz", srv.handleReadyz)
	mux.HandleFunc("/metrics", srv.metrics.handleMetrics)

	// 登录入口：LOGIN_PATH 为 "/" 时直接兜底所有未匹配路径；
	// 否则单独注册 LOGIN_PATH，并把根路径也指向登录入口以兼容直接访问域名。
	// 登录入口统一经过限流中间件保护，防止恶意刷票反复触发上游调用。
	loginHandler := srv.rateLimitMiddleware(srv.handleLogin)
	if cfg.LoginPath == "/" {
		mux.HandleFunc("/", loginHandler)
	} else {
		mux.HandleFunc(cfg.LoginPath, loginHandler)
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				loginHandler(w, r)
				return
			}
			http.NotFound(w, r)
		})
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           recoverMiddleware(srv, mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		// 限制请求头总大小：本服务只接受浏览器 302 跳转，请求头不可能很大。
		// Go 默认 1 MiB，攻击者可用超大头部消耗内存与解析时间。
		MaxHeaderBytes: 64 << 10, // 64 KiB
	}

	// 先真正监听端口再打印启动日志，避免端口被占用时先打出「启动」再报错、误导运维。
	// 监听失败直接走启动失败路径；成功后用 Serve 在已绑定的 listener 上提供服务。
	ln, err := net.Listen("tcp", httpServer.Addr)
	if err != nil {
		logger.Error("监听端口失败", "listen", cfg.ListenAddr, "err", err)
		os.Exit(1)
	}

	// 在 goroutine 中启动，主 goroutine 等待退出信号以优雅关闭。
	// 运行期错误通过 errCh 回传主流程处理，而非在 goroutine 内 os.Exit，
	// 这样主流程的 defer 清理（若有）仍能正常执行。
	errCh := make(chan error, 1)
	go func() {
		logger.Info("mailcas-go 启动",
			"version", version,
			"commit", commit,
			"listen", cfg.ListenAddr,
		)
		logger.Info("运行配置摘要", cfg.summary()...)
		// 安全/配置风险提示（不阻断启动），避免运维在弱安全姿态下长期无感运行
		for _, w := range cfg.startupWarnings() {
			logger.Warn("启动配置提示", "detail", w)
		}
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	// 先注册退出信号，再做启动预热：预热最长 5 秒，若这期间收到 SIGTERM/SIGINT，
	// 未注册信号会走默认行为直接终止进程，无法优雅关闭（限流器后台协程、连接等）。
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	// 端口已监听、服务已就绪后预热一次 token 缓存，消除首个请求的冷启动。
	// 放在 Serve 之后执行：即使上游不可达导致预热超时，也不影响服务接收请求。
	// 预热失败仅告警，不阻塞启动（详见 warmup.go）。
	srv.warmup(context.Background())

	select {
	case err := <-errCh:
		// 运行期 Serve 异常退出（端口占用已在前面 net.Listen 处直接报错退出，不会走到这里）
		logger.Error("HTTP 服务异常退出", "err", err)
		os.Exit(1)
	case <-quit:
		logger.Info("收到退出信号，正在优雅关闭")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("优雅关闭超时", "err", err)
	}
	if srv.rateLimiter != nil {
		srv.rateLimiter.stop()
	}
	if err := srv.auditor.close(); err != nil {
		logger.Error("关闭审计日志失败", "err", err)
	}
	logger.Info("mailcas-go 已停止")
}

// newLogger 按日志级别构造 JSON 结构化日志器，输出到 stdout。
func newLogger(level string) *slog.Logger {
	var lv slog.Level
	switch level {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lv}))
}

// recoverMiddleware 兜住 handler 中未预料的 panic，避免单个请求拖垮整个进程。
//
// 响应策略与项目原则一致——**绝不向用户暴露错误页**：
//   - 登录入口（LOGIN_PATH 与根路径）panic 时 302 到 FALLBACK_URL，
//     用户看到的仍是邮箱登录页，而不是 500 白页；
//   - 内建运维端点（/healthz、/readyz、/metrics）panic 时仍返回 500，
//     因为这些端点的语义就是「如实反映进程状态」，用 302 掩盖故障会误导监控。
func recoverMiddleware(srv *server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				srv.logger.Error("handler panic",
					"path", r.URL.Path,
					"panic", fmt.Sprint(rec),
				)
				if srv.cfg != nil && srv.cfg.FallbackURL != "" && isLoginRequest(srv.cfg, r.URL.Path) {
					noStoreRedirect(w, r, srv.cfg.FallbackURL)
					return
				}
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// isLoginRequest 判断请求路径是否属于登录入口（LOGIN_PATH 或根路径兜底）。
func isLoginRequest(cfg *Config, path string) bool {
	if path == cfg.LoginPath {
		return true
	}
	// LOGIN_PATH 为 "/" 时根路径即登录入口；非 "/" 时 main.go 也把根路径指向登录入口
	return path == "/"
}
