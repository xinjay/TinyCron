package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/plugin"
	"github.com/xinjay/TinyCron/internal/registry"
	"github.com/xinjay/TinyCron/internal/scheduler"
	"github.com/xinjay/TinyCron/internal/storage"
)

func genID(prefix string) string {
	rnd, _ := crypto.RandomHex(8)
	return prefix + "_" + rnd
}

func (s *Server) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if locked, rem := s.limiter.IsLocked(ip); locked {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("登录失败次数过多，请 %d 秒后重试", int(rem.Seconds())+1))
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式错误")
		return
	}

	u, err := s.store.GetAdminByUsername(strings.TrimSpace(req.Username))
	if err != nil || !crypto.VerifyPassword(req.Password, u.PasswordHash) {
		s.limiter.RecordFailure(ip)
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	if u.TOTPEnabled {
		sec, decErr := crypto.DecryptGCM(s.masterKey, u.TOTPSecretEnc)
		if decErr != nil || !crypto.VerifyTOTP(string(sec), req.TOTPCode, time.Now()) {
			s.limiter.RecordFailure(ip)
			writeError(w, http.StatusUnauthorized, "动态验证码 (TOTP) 错误或未提供")
			return
		}
	}

	s.limiter.Clear(ip)
	rawSess, err := crypto.RandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	exp := time.Now().Add(time.Duration(s.cfg.Security.SessionTTLHours) * time.Hour)
	if err := s.store.CreateSession(&storage.Session{
		TokenHash: crypto.HashSHA256(rawSess),
		UserID:    u.ID,
		IP:        ip,
		UserAgent: r.UserAgent(),
		ExpiresAt: exp.UnixMilli(),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "持久化会话失败")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawSess,
		Path:     "/",
		Expires:  exp,
		HttpOnly: true,
		Secure:   s.isSecureCookie(r),
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": u.Username})
}

func (s *Server) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_ = s.store.DeleteSession(crypto.HashSHA256(c.Value))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.isSecureCookie(r),
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	auth := getAuthInfo(r)
	if auth.Method != "session" {
		writeError(w, http.StatusForbidden, "仅支持管理员 Web 会话设置 TOTP")
		return
	}
	u, err := s.store.GetAdminByID(auth.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	secret, uri, err := crypto.GenerateTOTPSecret("TinyCron", u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	enc, err := crypto.EncryptGCM(s.masterKey, []byte(secret))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.UpdateAdminTOTP(u.ID, enc, false); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "secret": secret, "otpauth_uri": uri})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	auth := getAuthInfo(r)
	if auth.Method != "session" {
		writeError(w, http.StatusForbidden, "仅支持管理员 Web 会话启用 TOTP")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效请求")
		return
	}
	u, err := s.store.GetAdminByID(auth.UserID)
	if err != nil || u.TOTPSecretEnc == "" {
		writeError(w, http.StatusBadRequest, "请先初始化 TOTP 密钥")
		return
	}
	sec, err := crypto.DecryptGCM(s.masterKey, u.TOTPSecretEnc)
	if err != nil || !crypto.VerifyTOTP(string(sec), req.Code, time.Now()) {
		writeError(w, http.StatusBadRequest, "验证码校验失败")
		return
	}
	if err := s.store.UpdateAdminTOTP(u.ID, u.TOTPSecretEnc, true); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	auth := getAuthInfo(r)
	if auth.Method != "session" {
		writeError(w, http.StatusForbidden, "仅支持管理员 Web 会话关闭 TOTP")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效请求")
		return
	}
	u, err := s.store.GetAdminByID(auth.UserID)
	if err != nil || !crypto.VerifyPassword(req.Password, u.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "密码验证失败")
		return
	}
	if err := s.store.UpdateAdminTOTP(u.ID, "", false); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": false})
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	mem, _ := scheduler.ReadMemStats()
	running, maxConc, alertMB := s.sched.RuntimeStats()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"version":                appVersion,
		"os_arch":                runtime.GOOS + "/" + runtime.GOARCH,
		"mem_total_mb":           mem.TotalMB,
		"mem_available_mb":       mem.AvailableMB,
		"self_alloc_mb":          float64(m.Alloc) / (1024 * 1024),
		"goroutines":             runtime.NumGoroutine(),
		"running_tasks":          running,
		"max_concurrent":         maxConc,
		"alert_mem_threshold_mb": alertMB,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	_, maxConc, alertMB := s.sched.RuntimeStats()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"max_concurrent":         maxConc,
		"alert_mem_threshold_mb": alertMB,
		"log_retention_days":     s.cfg.Storage.LogRetentionDays,
		"max_log_total_mb":       s.cfg.Storage.MaxLogTotalMB,
	})
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MaxConcurrent       int `json:"max_concurrent"`
		AlertMemThresholdMB int `json:"alert_mem_threshold_mb"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效 JSON")
		return
	}
	if req.MaxConcurrent < 1 || req.MaxConcurrent > 32 {
		writeError(w, http.StatusBadRequest, "max_concurrent 必须在 1~32 之间")
		return
	}
	if req.AlertMemThresholdMB < 0 || req.AlertMemThresholdMB > 450 {
		writeError(w, http.StatusBadRequest, "alert_mem_threshold_mb 必须在 0~450 之间")
		return
	}
	_ = s.store.SetSetting("max_concurrent", strconv.Itoa(req.MaxConcurrent))
	_ = s.store.SetSetting("alert_mem_threshold_mb", strconv.Itoa(req.AlertMemThresholdMB))
	s.sched.UpdateRuntimeLimits(req.MaxConcurrent, req.AlertMemThresholdMB)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListAPITokens()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tokens": tokens})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Scope       string `json:"scope"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效 JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "Token 名称不能为空")
		return
	}
	raw, prefix, hash, err := crypto.GenerateScopedToken(req.Scope)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var expMs *int64
	if req.ExpiresDays > 0 {
		v := time.Now().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour).UnixMilli()
		expMs = &v
	}
	tok := &storage.APIToken{
		ID:          genID("tok"),
		Name:        strings.TrimSpace(req.Name),
		TokenPrefix: prefix,
		TokenHash:   hash,
		Scope:       req.Scope,
		ExpiresAt:   expMs,
	}
	if err := s.store.CreateAPIToken(tok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":        true,
		"token":     tok,
		"raw_token": raw,
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RevokeAPIToken(id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Token 不存在或已吊销")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListPlugins(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListPlugins()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "plugins": items})
}

func (s *Server) handleUploadPlugin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, plugin.MaxPackageFileBytes+2*1024*1024)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "解析上传表单失败: "+err.Error())
		return
	}

	var tmpPath, filename string
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if tmpPath != "" {
				_ = os.Remove(tmpPath)
			}
			writeError(w, http.StatusBadRequest, "读取上传流失败: "+err.Error())
			return
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}

		filename = part.FileName()
		tmpFile, err := os.CreateTemp(s.cfg.PluginsDir(), ".upload-*")
		if err != nil {
			_ = part.Close()
			writeError(w, http.StatusInternalServerError, "创建上传临时文件失败")
			return
		}
		tmpPath = tmpFile.Name()
		n, copyErr := io.Copy(tmpFile, io.LimitReader(part, plugin.MaxPackageFileBytes+1))
		_ = part.Close()
		_ = tmpFile.Close()
		if copyErr != nil {
			_ = os.Remove(tmpPath)
			writeError(w, http.StatusBadRequest, "写入上传文件失败: "+copyErr.Error())
			return
		}
		if n > plugin.MaxPackageFileBytes {
			_ = os.Remove(tmpPath)
			writeError(w, http.StatusBadRequest, "插件包体积超出限制")
			return
		}
		break
	}
	if tmpPath == "" {
		writeError(w, http.StatusBadRequest, "缺少 file 上传字段")
		return
	}
	defer os.Remove(tmpPath)

	m, sha, err := s.installPluginFile(tmpPath, filename)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"plugin": m,
		"sha256": sha,
	})
}

func (s *Server) getRegistryHTTPClient() *http.Client {
	if s.registryClient != nil {
		return s.registryClient
	}
	return registry.NewHTTPClient(60 * time.Second)
}

func (s *Server) handleListRegistryPlugins(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Registry.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"enabled":   false,
			"host_arch": plugin.HostTargetArch(),
			"plugins":   []any{},
		})
		return
	}
	idx, err := registry.FetchAndVerifyIndex(
		r.Context(),
		s.getRegistryHTTPClient(),
		s.cfg.Registry.IndexURL,
		s.cfg.Registry.PublicKeyHex,
		s.cfg.Registry.MirrorPrefix,
	)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	installed, _ := s.store.ListPlugins()
	instVer := make(map[string]string, len(installed))
	for _, p := range installed {
		instVer[p.ID] = p.Version
	}

	hostArch := plugin.HostTargetArch()
	type registryPluginView struct {
		registry.PluginEntry
		HostArch         string `json:"host_arch"`
		Supported        bool   `json:"supported"`
		InstalledVersion string `json:"installed_version"`
		UpdateAvailable  bool   `json:"update_available"`
	}
	items := make([]registryPluginView, 0, len(idx.Plugins))
	for _, entry := range idx.Plugins {
		_, _, supported := registry.SelectArtifact(entry, hostArch)
		curVer := instVer[entry.ID]
		items = append(items, registryPluginView{
			PluginEntry:      entry,
			HostArch:         hostArch,
			Supported:        supported,
			InstalledVersion: curVer,
			UpdateAvailable:  curVer != "" && curVer != entry.Version,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"enabled":      true,
		"host_arch":    hostArch,
		"generated_at": idx.GeneratedAt,
		"plugins":      items,
	})
}

func (s *Server) handleInstallRegistryPlugin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Registry.Enabled {
		writeError(w, http.StatusForbidden, "配置文件已禁用公共插件仓库 (registry.enabled=false)")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效的 JSON 请求")
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		writeError(w, http.StatusBadRequest, "插件 id 不能为空")
		return
	}

	client := s.getRegistryHTTPClient()
	idx, err := registry.FetchAndVerifyIndex(
		r.Context(),
		client,
		s.cfg.Registry.IndexURL,
		s.cfg.Registry.PublicKeyHex,
		s.cfg.Registry.MirrorPrefix,
	)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	var target *registry.PluginEntry
	for i := range idx.Plugins {
		if idx.Plugins[i].ID == id {
			target = &idx.Plugins[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("官方仓库中未找到插件 %q（或该插件不符合 3A 零特权规范已被过滤）", id))
		return
	}

	hostArch := plugin.HostTargetArch()
	_, art, ok := registry.SelectArtifact(*target, hostArch)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("插件 %q 暂未提供适配当前宿主机架构 %s 的构建包", id, hostArch))
		return
	}

	tmpPath, filename, err := registry.DownloadArtifactToTemp(
		r.Context(),
		client,
		art,
		s.cfg.Registry.MirrorPrefix,
		s.cfg.PluginsDir(),
	)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer os.Remove(tmpPath)

	m, sha, err := s.installPluginFileExpected(tmpPath, filename, target.ID, target.Version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"plugin": m,
		"sha256": sha,
		"source": "registry",
	})
}

func (s *Server) installPluginFile(pkgPath, filename string) (*plugin.Manifest, string, error) {
	return s.installPluginFileExpected(pkgPath, filename, "", "")
}

func (s *Server) installPluginFileExpected(pkgPath, filename, expectedID, expectedVersion string) (*plugin.Manifest, string, error) {
	stageDir, err := os.MkdirTemp(s.cfg.PluginsDir(), ".stage-*")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(stageDir)

	m, sha, err := plugin.ExtractAndValidateFile(pkgPath, filename, stageDir)
	if err != nil {
		return nil, "", err
	}
	if err := plugin.ValidateHostCompatibility(m); err != nil {
		return nil, "", err
	}
	if err := plugin.CheckMinTinyCronVersion(appVersion, m.MinTinyCronVersion); err != nil {
		return nil, "", err
	}
	if expectedID != "" && m.ID != expectedID {
		return nil, "", fmt.Errorf("插件包内部 ID (%s) 与仓库索引 (%s) 不一致", m.ID, expectedID)
	}
	if expectedVersion != "" && m.Version != expectedVersion {
		return nil, "", fmt.Errorf("插件包内部版本 (%s) 与仓库索引 (%s) 不一致", m.Version, expectedVersion)
	}

	s.pluginMu.Lock()
	defer s.pluginMu.Unlock()

	targetDir := filepath.Join(s.cfg.PluginsDir(), m.ID)
	backupDir := filepath.Join(s.cfg.PluginsDir(), ".bak-"+m.ID)
	_ = os.RemoveAll(backupDir)
	hadOld := false
	if _, statErr := os.Stat(targetDir); statErr == nil {
		if err := os.Rename(targetDir, backupDir); err != nil {
			return nil, "", fmt.Errorf("备份旧插件目录失败: %w", err)
		}
		hadOld = true
	}
	if err := os.Rename(stageDir, targetDir); err != nil {
		if hadOld {
			_ = os.Rename(backupDir, targetDir)
		}
		return nil, "", fmt.Errorf("原子替换插件目录失败: %w", err)
	}
	_ = os.RemoveAll(backupDir)

	manifestJSON, _ := json.Marshal(m)
	rec := &storage.PluginRecord{
		ID:           m.ID,
		Name:         m.Name,
		Version:      m.Version,
		Description:  m.Description,
		RuntimeType:  m.Runtime,
		Entrypoint:   m.Entrypoint,
		ManifestJSON: string(manifestJSON),
		BinSHA256:    sha,
		Enabled:      true,
	}
	if err := s.store.UpsertPlugin(rec); err != nil {
		return nil, "", err
	}
	return m, sha, nil
}

func (s *Server) handleTogglePlugin(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPlugin(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "插件不存在")
		return
	}
	p.Enabled = !p.Enabled
	if err := s.store.UpsertPlugin(p); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": p.Enabled})
}

func (s *Server) handleDeletePlugin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.pluginMu.Lock()
	defer s.pluginMu.Unlock()
	if err := s.store.DeletePlugin(id); err != nil {
		if errors.Is(err, storage.ErrPluginInUse) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "插件不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.RemoveAll(filepath.Join(s.cfg.PluginsDir(), id))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type taskDTO struct {
	storage.TaskRecord
	Config     map[string]any `json:"config"`
	SecretKeys []string       `json:"secret_keys"`
}

func (s *Server) toTaskDTO(t storage.TaskRecord) taskDTO {
	cfg := map[string]any{}
	if t.ConfigJSON != "" {
		_ = json.Unmarshal([]byte(t.ConfigJSON), &cfg)
	}
	var secKeys []string
	if t.SecretsEnc != "" {
		if plain, err := crypto.DecryptGCM(s.masterKey, t.SecretsEnc); err == nil {
			sec := map[string]any{}
			if json.Unmarshal(plain, &sec) == nil {
				for k := range sec {
					secKeys = append(secKeys, k)
				}
			}
		}
	}
	return taskDTO{
		TaskRecord: t,
		Config:     cfg,
		SecretKeys: secKeys,
	}
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.store.ListTasks()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos := make([]taskDTO, 0, len(tasks))
	for _, t := range tasks {
		dtos = append(dtos, s.toTaskDTO(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tasks": dtos})
}

type taskUpsertReq struct {
	PluginID      string         `json:"plugin_id"`
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	CronExpr      string         `json:"cron_expr"`
	Enabled       *bool          `json:"enabled"`
	OverlapPolicy string         `json:"overlap_policy"`
	TimeoutSec    int            `json:"timeout_sec"`
	MaxRetries    int            `json:"max_retries"`
	RetryDelaySec int            `json:"retry_delay_sec"`
	Config        map[string]any `json:"config"`
	Secrets       map[string]any `json:"secrets"`
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var req taskUpsertReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效 JSON")
		return
	}
	rec, err := s.buildAndSaveTask("", req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.sched.ReloadTasks()
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "task": s.toTaskDTO(*rec)})
}

func (s *Server) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req taskUpsertReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效 JSON")
		return
	}
	rec, err := s.buildAndSaveTask(id, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.sched.ReloadTasks()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "task": s.toTaskDTO(*rec)})
}

func (s *Server) buildAndSaveTask(existingID string, req taskUpsertReq) (*storage.TaskRecord, error) {
	var existing *storage.TaskRecord
	if existingID != "" {
		var err error
		existing, err = s.store.GetTask(existingID)
		if err != nil {
			return nil, errors.New("任务不存在")
		}
		if req.PluginID == "" {
			req.PluginID = existing.PluginID
		}
	}

	plugRec, err := s.store.GetPlugin(req.PluginID)
	if err != nil {
		return nil, fmt.Errorf("插件 %q 不存在", req.PluginID)
	}
	var m plugin.Manifest
	if err := json.Unmarshal([]byte(plugRec.ManifestJSON), &m); err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.Name) == "" {
		return nil, errors.New("任务名称不能为空")
	}
	if err := scheduler.ValidateCron(req.CronExpr); err != nil {
		return nil, fmt.Errorf("Cron 表达式无效: %w", err)
	}
	overlap := req.OverlapPolicy
	if overlap == "" {
		overlap = "skip"
	}
	if overlap != "skip" && overlap != "queue" && overlap != "replace" {
		return nil, errors.New("overlap_policy 仅允许 skip / queue / replace")
	}
	timeout := req.TimeoutSec
	if timeout <= 0 {
		timeout = m.DefaultTimeoutSec
	}

	// 合并已有 Secrets（未变更的保持不变）
	mergedSecrets := map[string]any{}
	if existing != nil && existing.SecretsEnc != "" {
		if plain, decErr := crypto.DecryptGCM(s.masterKey, existing.SecretsEnc); decErr == nil {
			_ = json.Unmarshal(plain, &mergedSecrets)
		}
	}
	for k, v := range req.Secrets {
		sv := fmt.Sprint(v)
		if sv == "******" {
			continue
		}
		if sv == "" {
			delete(mergedSecrets, k)
		} else {
			mergedSecrets[k] = sv
		}
	}

	normCfg, normSec, err := m.ValidateTaskInputs(req.Config, mergedSecrets)
	if err != nil {
		return nil, err
	}
	cfgBytes, _ := json.Marshal(normCfg)
	secEnc := ""
	if len(normSec) > 0 {
		secPlain, _ := json.Marshal(normSec)
		secEnc, err = crypto.EncryptGCM(s.masterKey, secPlain)
		if err != nil {
			return nil, err
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}

	if existing == nil {
		rec := &storage.TaskRecord{
			ID:            genID("tsk"),
			PluginID:      plugRec.ID,
			Name:          strings.TrimSpace(req.Name),
			Description:   req.Description,
			CronExpr:      strings.TrimSpace(req.CronExpr),
			Enabled:       enabled,
			OverlapPolicy: overlap,
			TimeoutSec:    timeout,
			MaxRetries:    req.MaxRetries,
			RetryDelaySec: req.RetryDelaySec,
			ConfigJSON:    string(cfgBytes),
			SecretsEnc:    secEnc,
		}
		if err := s.store.CreateTask(rec); err != nil {
			return nil, err
		}
		return rec, nil
	}

	existing.Name = strings.TrimSpace(req.Name)
	existing.Description = req.Description
	existing.CronExpr = strings.TrimSpace(req.CronExpr)
	existing.Enabled = enabled
	existing.OverlapPolicy = overlap
	existing.TimeoutSec = timeout
	existing.MaxRetries = req.MaxRetries
	existing.RetryDelaySec = req.RetryDelaySec
	existing.ConfigJSON = string(cfgBytes)
	existing.SecretsEnc = secEnc
	if err := s.store.UpdateTask(existing); err != nil {
		return nil, err
	}
	return existing, nil
}

func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, err := s.store.GetTask(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	s.sched.CancelTask(id)
	if err := s.store.DeleteTask(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.sched.ReloadTasks()
	_ = os.RemoveAll(filepath.Join(s.cfg.PluginDataDir(), t.PluginID, t.ID))
	_ = os.RemoveAll(filepath.Join(s.cfg.LogsDir(), t.ID))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleToggleTask(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTask(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	t.Enabled = !t.Enabled
	if err := s.store.UpdateTask(t); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.sched.ReloadTasks()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": t.Enabled})
}

func (s *Server) handleRunTask(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OverrideConfig map[string]any `json:"override_config"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body)
	}
	runID, err := s.sched.TriggerTask(r.PathValue("id"), "manual", body.OverrideConfig)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "run_id": runID})
}

func (s *Server) handleRotateWebhook(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTask(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	rawTok, err := crypto.RandomHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.WebhookEnabled = true
	t.WebhookTokenHash = crypto.HashSHA256(rawTok)
	if err := s.store.UpdateTask(t); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"webhook_token": rawTok,
		"hook_path":     fmt.Sprintf("/hooks/%s?token=%s", t.ID, rawTok),
	})
}

func (s *Server) handleWebhookTrigger(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("task_id")
	token := r.Header.Get("X-TinyCron-Token")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if token == "" {
		writeError(w, http.StatusUnauthorized, "缺少 Webhook Token")
		return
	}
	t, err := s.store.GetTask(taskID)
	if err != nil || !t.WebhookEnabled || t.WebhookTokenHash == "" {
		writeError(w, http.StatusNotFound, "Webhook 未启用或任务不存在")
		return
	}
	actualHash := crypto.HashSHA256(token)
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(t.WebhookTokenHash)) != 1 {
		writeError(w, http.StatusUnauthorized, "Webhook Token 无效")
		return
	}
	runID, err := s.sched.TriggerTask(t.ID, "webhook", nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "run_id": runID})
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	runs, err := s.store.ListTaskRuns(q.Get("task_id"), q.Get("status"), limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "runs": runs})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetTaskRun(r.PathValue("run_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "运行记录不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "run": run})
}

func (s *Server) handleCancelRun(w http.ResponseWriter, r *http.Request) {
	canceled := s.sched.CancelRun(r.PathValue("run_id"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": canceled})
}

func (s *Server) handleGetRunLogs(w http.ResponseWriter, r *http.Request) {
	run, err := s.store.GetTaskRun(r.PathValue("run_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "运行记录不存在")
		return
	}
	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	if tail <= 0 {
		tail = 500
	}
	lines, err := storage.ReadLogLines(run.LogPath, tail)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"run":       run,
		"lines":     lines,
		"truncated": run.Truncated,
	})
}

func (s *Server) handleStreamRunLogs(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("run_id")
	run, err := s.store.GetTaskRun(runID)
	if err != nil {
		writeError(w, http.StatusNotFound, "运行记录不存在")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "不支持流式推送")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// 先订阅再读取历史，避免切换窗口期丢行
	ch, cancel := s.sched.Broadcaster().Subscribe(runID)
	defer cancel()

	if lines, readErr := storage.ReadLogLines(run.LogPath, 500); readErr == nil {
		for _, line := range lines {
			fmt.Fprintf(w, "event: log\ndata: %s\n\n", line)
		}
		flusher.Flush()
	}

	latest, _ := s.store.GetTaskRun(runID)
	if latest != nil && latest.Status != "queued" && latest.Status != "running" {
		fmt.Fprintf(w, "event: done\ndata: {\"status\":%q}\n\n", latest.Status)
		flusher.Flush()
		return
	}

	keepAlive := time.NewTicker(25 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepAlive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case line, open := <-ch:
			if !open {
				finalRun, _ := s.store.GetTaskRun(runID)
				st := "done"
				if finalRun != nil {
					st = finalRun.Status
				}
				fmt.Fprintf(w, "event: done\ndata: {\"status\":%q}\n\n", st)
				flusher.Flush()
				return
			}
			fmt.Fprintf(w, "event: log\ndata: %s\n\n", line)
			flusher.Flush()
		}
	}
}

func (s *Server) handleListNotifyChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := s.store.ListNotifyChannels()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channels": channels})
}

func (s *Server) handleCreateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string            `json:"name"`
		Type   string            `json:"type"`
		Config map[string]string `json:"config"`
		Events []string          `json:"events"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效 JSON")
		return
	}
	if req.Name == "" || (req.Type != "webhook" && req.Type != "telegram" && req.Type != "bark") {
		writeError(w, http.StatusBadRequest, "渠道名称或类型不合法")
		return
	}
	cfgRaw, _ := json.Marshal(req.Config)
	cfgEnc, err := crypto.EncryptGCM(s.masterKey, cfgRaw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(req.Events) == 0 {
		req.Events = []string{"task_failed", "task_timeout", "oom_rejected"}
	}
	evRaw, _ := json.Marshal(req.Events)
	ch := &storage.NotifyChannel{
		ID:         genID("ntf"),
		Name:       req.Name,
		Type:       req.Type,
		Enabled:    true,
		ConfigEnc:  cfgEnc,
		EventsJSON: string(evRaw),
	}
	if err := s.store.CreateNotifyChannel(ch); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "channel": ch})
}

func (s *Server) handleDeleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteNotifyChannel(r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "通知渠道不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestNotifyChannel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type   string            `json:"type"`
		Config map[string]string `json:"config"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效 JSON")
		return
	}
	err := s.notifier.SendDirect(r.Context(), req.Type, req.Config, notify.Event{
		Type:      "test",
		Title:     "TinyCron 通知测试",
		Message:   "如果您看到此消息，说明告警渠道配置正确。",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
