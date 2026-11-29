package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/xinjay/TinyCron/internal/config"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/scheduler"
	"github.com/xinjay/TinyCron/internal/storage"
)

//go:embed web/static/* web/templates/*.html
var webFS embed.FS

const appVersion = "0.1.0"

// Server 封装 HTTP/HTTPS 路由、鉴权、REST API、SSE 与离线 Web UI。
type Server struct {
	cfg       *config.Config
	store     *storage.Store
	masterKey []byte
	sched     *scheduler.Engine
	notifier  *notify.Dispatcher
	limiter   *LoginLimiter
	mux       *http.ServeMux
	templates      *template.Template
	staticVer      string
	httpSrv        *http.Server
	acmeSrv        *http.Server
	registryClient *http.Client
	pluginMu       sync.Mutex
}

// New 创建并初始化 HTTP 服务端。
func New(cfg *config.Config, store *storage.Store, masterKey []byte, sched *scheduler.Engine, notifier *notify.Dispatcher) (*Server, error) {
	tmpl, err := template.New("").Funcs(templateFuncs()).ParseFS(webFS, "web/templates/*.html")
	if err != nil {
		return nil, err
	}

	ver := appVersion
	if cssBytes, readErr := webFS.ReadFile("web/static/style.css"); readErr == nil {
		sum := sha256.Sum256(cssBytes)
		ver = hex.EncodeToString(sum[:4])
	}

	s := &Server{
		cfg:       cfg,
		store:     store,
		masterKey: masterKey,
		sched:     sched,
		notifier:  notifier,
		limiter:   NewLoginLimiter(cfg.Security.LoginMaxFailures, cfg.Security.LoginLockMinutes),
		mux:       http.NewServeMux(),
		templates: tmpl,
		staticVer: ver,
	}
	s.registerRoutes()
	return s, nil
}

// Handler 返回带安全响应头的完整路由 Handler，便于测试时直接挂载到 httptest.Server。
func (s *Server) Handler() http.Handler {
	return withSecurityHeaders(s.mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	staticSub, _ := fs.Sub(webFS, "web/static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	// Webhook 外部触发入口
	s.mux.HandleFunc("POST /hooks/{task_id}", s.handleWebhookTrigger)
	s.mux.HandleFunc("GET /hooks/{task_id}", s.handleWebhookTrigger)

	// 公开认证接口
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAPILogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleAPILogout)

	// TOTP 管理（仅管理员 Session / admin Token）
	s.mux.HandleFunc("POST /api/v1/auth/totp/setup", s.requireAPI("admin", s.handleTOTPSetup))
	s.mux.HandleFunc("POST /api/v1/auth/totp/enable", s.requireAPI("admin", s.handleTOTPEnable))
	s.mux.HandleFunc("POST /api/v1/auth/totp/disable", s.requireAPI("admin", s.handleTOTPDisable))

	// 系统状态与配置
	s.mux.HandleFunc("GET /api/v1/system/status", s.requireAPI("readonly", s.handleSystemStatus))
	s.mux.HandleFunc("GET /api/v1/system/settings", s.requireAPI("admin", s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/v1/system/settings", s.requireAPI("admin", s.handlePutSettings))

	// API Tokens
	s.mux.HandleFunc("GET /api/v1/tokens", s.requireAPI("admin", s.handleListTokens))
	s.mux.HandleFunc("POST /api/v1/tokens", s.requireAPI("admin", s.handleCreateToken))
	s.mux.HandleFunc("DELETE /api/v1/tokens/{id}", s.requireAPI("admin", s.handleRevokeToken))

	// 插件管理与公共插件仓库
	s.mux.HandleFunc("GET /api/v1/plugins", s.requireAPI("readonly", s.handleListPlugins))
	s.mux.HandleFunc("POST /api/v1/plugins/upload", s.requireAPI("admin", s.handleUploadPlugin))
	s.mux.HandleFunc("POST /api/v1/plugins/{id}/toggle", s.requireAPI("admin", s.handleTogglePlugin))
	s.mux.HandleFunc("DELETE /api/v1/plugins/{id}", s.requireAPI("admin", s.handleDeletePlugin))
	s.mux.HandleFunc("GET /api/v1/registry/plugins", s.requireAPI("readonly", s.handleListRegistryPlugins))
	s.mux.HandleFunc("POST /api/v1/registry/install", s.requireAPI("admin", s.handleInstallRegistryPlugin))

	// 任务管理
	s.mux.HandleFunc("GET /api/v1/tasks", s.requireAPI("readonly", s.handleListTasks))
	s.mux.HandleFunc("POST /api/v1/tasks", s.requireAPI("admin", s.handleCreateTask))
	s.mux.HandleFunc("PUT /api/v1/tasks/{id}", s.requireAPI("admin", s.handleUpdateTask))
	s.mux.HandleFunc("DELETE /api/v1/tasks/{id}", s.requireAPI("admin", s.handleDeleteTask))
	s.mux.HandleFunc("POST /api/v1/tasks/{id}/toggle", s.requireAPI("operator", s.handleToggleTask))
	s.mux.HandleFunc("POST /api/v1/tasks/{id}/run", s.requireAPI("operator", s.handleRunTask))
	s.mux.HandleFunc("POST /api/v1/tasks/{id}/webhook/rotate", s.requireAPI("admin", s.handleRotateWebhook))

	// 执行流水与日志 SSE
	s.mux.HandleFunc("GET /api/v1/runs", s.requireAPI("readonly", s.handleListRuns))
	s.mux.HandleFunc("GET /api/v1/runs/{run_id}", s.requireAPI("readonly", s.handleGetRun))
	s.mux.HandleFunc("POST /api/v1/runs/{run_id}/cancel", s.requireAPI("operator", s.handleCancelRun))
	s.mux.HandleFunc("GET /api/v1/runs/{run_id}/logs", s.requireAPI("readonly", s.handleGetRunLogs))
	s.mux.HandleFunc("GET /api/v1/runs/{run_id}/stream", s.requireAPI("readonly", s.handleStreamRunLogs))

	// 通知渠道
	s.mux.HandleFunc("GET /api/v1/notify/channels", s.requireAPI("admin", s.handleListNotifyChannels))
	s.mux.HandleFunc("POST /api/v1/notify/channels", s.requireAPI("admin", s.handleCreateNotifyChannel))
	s.mux.HandleFunc("DELETE /api/v1/notify/channels/{id}", s.requireAPI("admin", s.handleDeleteNotifyChannel))
	s.mux.HandleFunc("POST /api/v1/notify/channels/test", s.requireAPI("admin", s.handleTestNotifyChannel))

	// Web UI 页面与 HTMX 片段
	s.registerUIRoutes()
}

// Start 根据配置启动内置 ACME HTTPS、自定义 TLS 或本地安全监听。
func (s *Server) Start() error {
	if s.cfg.Server.Domain != "" {
		domain := strings.TrimSpace(s.cfg.Server.Domain)
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(domain),
			Cache:      autocert.DirCache(s.cfg.CertsDir()),
			Email:      s.cfg.Server.ACMEEmail,
		}
		s.acmeSrv = &http.Server{
			Addr:              ":80",
			Handler:           m.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			slog.Info("启动 ACME HTTP-01 验证服务", "addr", ":80", "domain", domain)
			if err := s.acmeSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("ACME :80 监听异常", "error", err)
			}
		}()

		s.httpSrv = &http.Server{
			Addr:              ":443",
			Handler:           s.Handler(),
			ReadHeaderTimeout: 15 * time.Second,
			TLSConfig: &tls.Config{
				GetCertificate: m.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			},
		}
		slog.Info("启动自动 HTTPS 服务 (Let's Encrypt)", "addr", ":443", "domain", domain)
		return s.httpSrv.ListenAndServeTLS("", "")
	}

	if s.cfg.Server.CertFile != "" && s.cfg.Server.KeyFile != "" {
		s.httpSrv = &http.Server{
			Addr:              s.cfg.Server.ListenAddr,
			Handler:           s.Handler(),
			ReadHeaderTimeout: 15 * time.Second,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		}
		slog.Info("启动自定义证书 HTTPS 服务", "addr", s.cfg.Server.ListenAddr)
		return s.httpSrv.ListenAndServeTLS(s.cfg.Server.CertFile, s.cfg.Server.KeyFile)
	}

	addr := s.cfg.Server.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") && !strings.HasPrefix(addr, "localhost:") && !strings.HasPrefix(addr, "[::1]:") {
		slog.Warn("警告：未配置域名或 TLS 证书却监听非本机地址，存在明文传输风险！生产环境强烈建议配置 server.domain 启用自动 HTTPS", "addr", addr)
	}
	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	slog.Info("启动本地 HTTP 服务", "addr", addr)
	return s.httpSrv.ListenAndServe()
}

// Shutdown 优雅关闭 HTTP/ACME 服务。
func (s *Server) Shutdown(ctx context.Context) {
	if s.acmeSrv != nil {
		_ = s.acmeSrv.Shutdown(ctx)
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(ctx)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
