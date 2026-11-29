package server

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/storage"
)

const sessionCookieName = "tinycron_session"

type contextKey string

const authContextKey contextKey = "tinycron_auth"

// AuthInfo 保存当前请求通过鉴权后的身份与权限级别。
type AuthInfo struct {
	Method string // session | token
	UserID string
	Scope  string // readonly | operator | admin
}

var scopeRank = map[string]int{
	"readonly": 1,
	"operator": 2,
	"admin":    3,
}

// LoginLimiter 实现基于 IP 的内存级登录防爆破限流器。
type LoginLimiter struct {
	mu          sync.Mutex
	maxFailures int
	lockDur     time.Duration
	records     map[string]*failRecord
}

type failRecord struct {
	count       int
	lockedUntil time.Time
	lastFail    time.Time
}

func NewLoginLimiter(maxFailures, lockMinutes int) *LoginLimiter {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if lockMinutes <= 0 {
		lockMinutes = 10
	}
	return &LoginLimiter{
		maxFailures: maxFailures,
		lockDur:     time.Duration(lockMinutes) * time.Minute,
		records:     make(map[string]*failRecord),
	}
}

func (l *LoginLimiter) IsLocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.records) > 1000 {
		for k, r := range l.records {
			if now.Sub(r.lastFail) > 2*l.lockDur && now.After(r.lockedUntil) {
				delete(l.records, k)
			}
		}
	}
	rec, ok := l.records[ip]
	if !ok {
		return false, 0
	}
	if now.Before(rec.lockedUntil) {
		return true, rec.lockedUntil.Sub(now)
	}
	return false, 0
}

func (l *LoginLimiter) RecordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	rec, ok := l.records[ip]
	if !ok || now.Sub(rec.lastFail) > l.lockDur {
		rec = &failRecord{}
		l.records[ip] = rec
	}
	rec.count++
	rec.lastFail = now
	if rec.count >= l.maxFailures {
		rec.lockedUntil = now.Add(l.lockDur)
		rec.count = 0
	}
}

func (l *LoginLimiter) Clear(ip string) {
	l.mu.Lock()
	delete(l.records, ip)
	l.mu.Unlock()
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.Security.TrustCFHeader {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if parsed := net.ParseIP(cfIP); parsed != nil {
				return parsed.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) authenticateRequest(r *http.Request) (*AuthInfo, bool) {
	nowMs := time.Now().UnixMilli()

	// 1. 优先校验 Bearer API Token
	if authHdr := r.Header.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
		rawTok := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		if rawTok == "" {
			return nil, false
		}
		tok, err := s.store.GetActiveTokenByHash(crypto.HashSHA256(rawTok), nowMs)
		if err != nil {
			return nil, false
		}
		return &AuthInfo{
			Method: "token",
			UserID: tok.ID,
			Scope:  tok.Scope,
		}, true
	}

	// 2. 校验 Web Session Cookie
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	sess, err := s.store.GetSession(crypto.HashSHA256(c.Value))
	if err != nil || sess.ExpiresAt <= nowMs {
		if err == nil {
			_ = s.store.DeleteSession(sess.TokenHash)
		}
		return nil, false
	}
	return &AuthInfo{
		Method: "session",
		UserID: sess.UserID,
		Scope:  "admin",
	}, true
}

func (s *Server) requireAPI(minScope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := s.authenticateRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "未登录或 Token 无效")
			return
		}
		// 对浏览器 Session 发起的非幂等请求校验同源，防止 CSRF
		if info.Method == "session" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !isSameOriginRequest(r) {
				writeError(w, http.StatusForbidden, "跨站请求被拦截 (CSRF)")
				return
			}
		}
		if scopeRank[info.Scope] < scopeRank[minScope] {
			writeError(w, http.StatusForbidden, "权限不足，需要 "+minScope+" 及以上作用域")
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey, info)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requirePage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := s.authenticateRequest(r)
		if !ok || info.Method != "session" {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !isSameOriginRequest(r) {
			http.Error(w, "Forbidden (CSRF)", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey, info)
		next(w, r.WithContext(ctx))
	}
}

func isSameOriginRequest(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	if referer := r.Header.Get("Referer"); referer != "" {
		u, err := url.Parse(referer)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	return r.Header.Get("HX-Request") == "true"
}

func getAuthInfo(r *http.Request) *AuthInfo {
	if v, ok := r.Context().Value(authContextKey).(*AuthInfo); ok {
		return v
	}
	return nil
}

func (s *Server) isSecureCookie(r *http.Request) bool {
	return r.TLS != nil || s.cfg.Server.Domain != ""
}

var _ = (*storage.AdminUser)(nil)
