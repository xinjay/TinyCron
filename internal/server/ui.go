package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"runtime"
	"time"

	"github.com/xinjay/TinyCron/internal/plugin"
	"github.com/xinjay/TinyCron/internal/scheduler"
	"github.com/xinjay/TinyCron/internal/storage"
)

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"fmtTime": func(ms int64) string {
			if ms <= 0 {
				return "-"
			}
			return time.UnixMilli(ms).Local().Format("2006-01-02 15:04:05")
		},
		"fmtTimePtr": func(ms *int64) string {
			if ms == nil || *ms <= 0 {
				return "-"
			}
			return time.UnixMilli(*ms).Local().Format("2006-01-02 15:04:05")
		},
		"fmtDurPtr": func(ms *int64) string {
			if ms == nil {
				return "-"
			}
			if *ms < 1000 {
				return fmt.Sprintf("%dms", *ms)
			}
			return fmt.Sprintf("%.2fs", float64(*ms)/1000.0)
		},
		"fmtExitCode": func(code *int) string {
			if code == nil {
				return ""
			}
			return fmt.Sprintf("%d", *code)
		},
		"statusBadge": func(st string) string {
			switch st {
			case "success":
				return "badge-ok"
			case "running", "queued":
				return "badge-run"
			case "skipped":
				return "badge-skip"
			default:
				return "badge-err"
			}
		},
		"toJSON": func(v any) template.JS {
			b, _ := json.Marshal(v)
			return template.JS(b)
		},
	}
}

func (s *Server) renderPage(w http.ResponseWriter, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["StaticVer"] = s.staticVer
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if page == "login.html" {
		t, err := template.New("login.html").Funcs(templateFuncs()).ParseFS(webFS, "web/templates/login.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = t.Execute(w, data)
		return
	}
	t, err := template.New("layout.html").Funcs(templateFuncs()).ParseFS(webFS, "web/templates/layout.html", "web/templates/"+page)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) registerUIRoutes() {
	s.mux.HandleFunc("GET /login", s.handleLoginPage)
	s.mux.HandleFunc("GET /", s.requirePage(s.handleDashboardPage))
	s.mux.HandleFunc("GET /ui/dashboard-stats", s.requirePage(s.handleDashboardStatsPartial))
	s.mux.HandleFunc("GET /plugins", s.requirePage(s.handlePluginsPage))
	s.mux.HandleFunc("GET /tasks", s.requirePage(s.handleTasksPage))
	s.mux.HandleFunc("GET /runs", s.requirePage(s.handleRunsPage))
	s.mux.HandleFunc("GET /runs/{run_id}", s.requirePage(s.handleRunDetailPage))
	s.mux.HandleFunc("GET /settings", s.requirePage(s.handleSettingsPage))
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if info, ok := s.authenticateRequest(r); ok && info.Method == "session" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	adminCount, _ := s.store.CountAdminUsers()
	s.renderPage(w, "login.html", map[string]any{
		"HasAdmin": adminCount > 0,
	})
}

func (s *Server) handleDashboardPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data := s.collectDashboardData()
	data["ActiveNav"] = "dashboard"
	s.renderPage(w, "dashboard.html", data)
}

func (s *Server) handleDashboardStatsPartial(w http.ResponseWriter, r *http.Request) {
	t, err := template.New("dashboard_stats").Funcs(templateFuncs()).ParseFS(webFS, "web/templates/dashboard.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = t.ExecuteTemplate(w, "dashboard_stats", s.collectDashboardData())
}

func (s *Server) collectDashboardData() map[string]any {
	mem, _ := scheduler.ReadMemStats()
	running, maxConc, alertMB := s.sched.RuntimeStats()
	plugins, _ := s.store.ListPlugins()
	tasks, _ := s.store.ListTasks()
	runs, _ := s.store.ListTaskRuns("", "", 15, 0)

	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	usedPct := 0
	if mem.TotalMB > 0 {
		usedPct = (mem.TotalMB - mem.AvailableMB) * 100 / mem.TotalMB
	}
	return map[string]any{
		"MemTotalMB":     mem.TotalMB,
		"MemAvailableMB": mem.AvailableMB,
		"MemUsedPct":     usedPct,
		"SelfAllocMB":    fmt.Sprintf("%.1f", float64(m.Alloc)/(1024*1024)),
		"RunningTasks":   running,
		"MaxConcurrent":  maxConc,
		"AlertMemMB":     alertMB,
		"PluginCount":    len(plugins),
		"TaskCount":      len(tasks),
		"Runs":           runs,
	}
}

func (s *Server) handlePluginsPage(w http.ResponseWriter, r *http.Request) {
	plugins, _ := s.store.ListPlugins()
	type pluginView struct {
		storage.PluginRecord
		Manifest plugin.Manifest
	}
	views := make([]pluginView, 0, len(plugins))
	for _, p := range plugins {
		var m plugin.Manifest
		_ = json.Unmarshal([]byte(p.ManifestJSON), &m)
		views = append(views, pluginView{PluginRecord: p, Manifest: m})
	}
	s.renderPage(w, "plugins.html", map[string]any{
		"ActiveNav":       "plugins",
		"Plugins":         views,
		"RegistryEnabled": s.cfg.Registry.Enabled,
		"HostArch":        plugin.HostTargetArch(),
	})
}

func (s *Server) handleTasksPage(w http.ResponseWriter, r *http.Request) {
	plugins, _ := s.store.ListPlugins()
	tasks, _ := s.store.ListTasks()

	pluginSchemas := map[string]plugin.Manifest{}
	for _, p := range plugins {
		var m plugin.Manifest
		_ = json.Unmarshal([]byte(p.ManifestJSON), &m)
		pluginSchemas[p.ID] = m
	}
	dtos := make([]taskDTO, 0, len(tasks))
	for _, t := range tasks {
		dtos = append(dtos, s.toTaskDTO(t))
	}

	s.renderPage(w, "tasks.html", map[string]any{
		"ActiveNav":     "tasks",
		"Plugins":       plugins,
		"PluginSchemas": pluginSchemas,
		"Tasks":         dtos,
	})
}

func (s *Server) handleRunsPage(w http.ResponseWriter, r *http.Request) {
	taskFilter := r.URL.Query().Get("task_id")
	statusFilter := r.URL.Query().Get("status")
	runs, _ := s.store.ListTaskRuns(taskFilter, statusFilter, 80, 0)
	tasks, _ := s.store.ListTasks()
	s.renderPage(w, "runs.html", map[string]any{
		"ActiveNav":    "runs",
		"Runs":         runs,
		"Tasks":        tasks,
		"TaskFilter":   taskFilter,
		"StatusFilter": statusFilter,
	})
}

func (s *Server) handleRunDetailPage(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetTaskRun(r.PathValue("run_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.renderPage(w, "run_detail.html", map[string]any{
		"ActiveNav": "runs",
		"Run":       run,
	})
}

func (s *Server) handleSettingsPage(w http.ResponseWriter, r *http.Request) {
	auth := getAuthInfo(r)
	u, _ := s.store.GetAdminByID(auth.UserID)
	tokens, _ := s.store.ListAPITokens()
	channels, _ := s.store.ListNotifyChannels()
	_, maxConc, alertMB := s.sched.RuntimeStats()

	totpOn := false
	if u != nil {
		totpOn = u.TOTPEnabled
	}
	s.renderPage(w, "settings.html", map[string]any{
		"ActiveNav":      "settings",
		"TOTPEnabled":    totpOn,
		"Tokens":         tokens,
		"Channels":       channels,
		"MaxConcurrent":  maxConc,
		"AlertMemMB":     alertMB,
		"LogRetainDays":  s.cfg.Storage.LogRetentionDays,
		"MaxLogTotalMB":  s.cfg.Storage.MaxLogTotalMB,
	})
}
