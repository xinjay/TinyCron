package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/xinjay/TinyCron/internal/config"
	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/scheduler"
	"github.com/xinjay/TinyCron/internal/server"
	"github.com/xinjay/TinyCron/internal/storage"
)

func main() {
	// 512MB VPS 低内存防护：若未显式设置 GOMEMLIMIT，强制默认软上限为 40MiB
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(40 * 1024 * 1024)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	args := os.Args[1:]
	if len(args) == 0 {
		printUsage()
		os.Exit(0)
	}

	var exitCode int
	switch args[0] {
	case "serve":
		exitCode = cmdServe(args[1:])
	case "init-admin":
		exitCode = cmdInitAdmin(args[1:])
	case "reset-password":
		exitCode = cmdResetPassword(args[1:])
	case "token":
		exitCode = cmdToken(args[1:])
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n", args[0])
		printUsage()
		exitCode = 2
	}
	os.Exit(exitCode)
}

func printUsage() {
	fmt.Println(`TinyCron Server - 轻量 VPS 自动化调度管理后端

用法:
  tinycron serve [-c config.yaml]
  tinycron init-admin [-c config.yaml] --username admin --password <pass>
  tinycron reset-password [-c config.yaml] --username admin --password <newpass>
  tinycron token create [-c config.yaml] --name <name> [--scope admin|operator|readonly] [--days 0]`)
}

func openCore(configPath string) (*config.Config, *storage.Store, []byte, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkDataDirOwnership(cfg.Storage.DataDir); err != nil {
		return nil, nil, nil, err
	}
	key, generated, err := crypto.LoadOrCreateMasterKey(cfg.Security.MasterKeyHex, cfg.MasterKeyPath())
	if err != nil {
		return nil, nil, nil, err
	}
	if generated {
		slog.Warn("已自动生成主密钥并保存，请妥善备份，丢失将无法解密已有 Secrets", "path", cfg.MasterKeyPath())
	}
	st, err := storage.Open(cfg.DBPath(), cfg.LogsDir())
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, st, key, nil
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("c", "", "配置文件路径 (YAML)")
	_ = fs.Parse(args)

	cfg, st, masterKey, err := openCore(*cfgPath)
	if err != nil {
		slog.Error("启动初始化失败", "error", err)
		return 1
	}
	defer st.Close()

	// 若尚未初始化管理员且通过环境变量提供了初始密码，则自动创建
	if cnt, _ := st.CountAdminUsers(); cnt == 0 {
		if initPass := os.Getenv("TINYCRON_INIT_ADMIN_PASS"); initPass != "" {
			if err := createAdminRecord(st, "admin", initPass); err != nil {
				slog.Error("自动创建管理员失败", "error", err)
				return 1
			}
			slog.Info("已通过 TINYCRON_INIT_ADMIN_PASS 初始化管理员账号", "username", "admin")
		} else {
			slog.Warn("尚未创建管理员账号！请运行 `tinycron init-admin --username admin --password <密码>`")
		}
	}

	notifier := notify.NewDispatcher(st, masterKey)
	defer notifier.Close()

	sched := scheduler.NewEngine(cfg, st, masterKey, notifier)
	if err := sched.Start(); err != nil {
		slog.Error("启动调度器失败", "error", err)
		return 1
	}
	defer sched.Stop()

	srv, err := server.New(cfg, st, masterKey, sched, notifier)
	if err != nil {
		slog.Error("初始化 HTTP 服务失败", "error", err)
		return 1
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		slog.Info("收到退出信号，正在优雅关闭...", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		srv.Shutdown(ctx)
		cancel()
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("服务异常退出", "error", err)
			return 1
		}
	}
	return 0
}

func createAdminRecord(st *storage.Store, username, password string) error {
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	idRnd, _ := crypto.RandomHex(8)
	return st.CreateAdminUser(&storage.AdminUser{
		ID:           "adm_" + idRnd,
		Username:     username,
		PasswordHash: hash,
	})
}

func cmdInitAdmin(args []string) int {
	fs := flag.NewFlagSet("init-admin", flag.ExitOnError)
	cfgPath := fs.String("c", "", "配置文件路径")
	user := fs.String("username", "admin", "管理员用户名")
	pass := fs.String("password", "", "管理员密码")
	_ = fs.Parse(args)

	if *pass == "" {
		fmt.Fprintln(os.Stderr, "错误: 必须指定 --password")
		return 2
	}
	_, st, _, err := openCore(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	defer st.Close()

	if cnt, _ := st.CountAdminUsers(); cnt > 0 {
		fmt.Fprintln(os.Stderr, "错误: 管理员已存在，如需修改密码请使用 reset-password")
		return 1
	}
	if err := createAdminRecord(st, *user, *pass); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	fmt.Printf("管理员 %q 初始化成功\n", *user)
	return 0
}

func cmdResetPassword(args []string) int {
	fs := flag.NewFlagSet("reset-password", flag.ExitOnError)
	cfgPath := fs.String("c", "", "配置文件路径")
	user := fs.String("username", "admin", "管理员用户名")
	pass := fs.String("password", "", "新密码")
	_ = fs.Parse(args)

	if *pass == "" {
		fmt.Fprintln(os.Stderr, "错误: 必须指定 --password")
		return 2
	}
	_, st, _, err := openCore(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	defer st.Close()

	hash, err := crypto.HashPassword(*pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	if err := st.UpdateAdminPassword(*user, hash); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	fmt.Printf("管理员 %q 密码已重置\n", *user)
	return 0
}

func cmdToken(args []string) int {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(os.Stderr, "用法: tinycron token create [-c config.yaml] --name cli --scope admin")
		return 2
	}
	fs := flag.NewFlagSet("token create", flag.ExitOnError)
	cfgPath := fs.String("c", "", "配置文件路径")
	name := fs.String("name", "cli", "Token 名称")
	scope := fs.String("scope", "admin", "权限范围 (readonly|operator|admin)")
	days := fs.Int("days", 0, "有效天数（0表示永不过期）")
	_ = fs.Parse(args[1:])

	_, st, _, err := openCore(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	defer st.Close()

	raw, prefix, hash, err := crypto.GenerateScopedToken(*scope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	var exp *int64
	if *days > 0 {
		v := time.Now().Add(time.Duration(*days) * 24 * time.Hour).UnixMilli()
		exp = &v
	}
	idRnd, _ := crypto.RandomHex(8)
	if err := st.CreateAPIToken(&storage.APIToken{
		ID:          "tok_" + idRnd,
		Name:        *name,
		TokenPrefix: prefix,
		TokenHash:   hash,
		Scope:       *scope,
		ExpiresAt:   exp,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		return 1
	}
	fmt.Printf("Token 创建成功（仅显示这一次明文）:\n%s\n", raw)
	return 0
}
