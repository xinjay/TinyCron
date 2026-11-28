package storage

import (
	"database/sql"
	"errors"
)

var ErrNotFound = errors.New("record not found")

func (s *Store) CountAdminUsers() (int, error) {
	var cnt int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM admin_users`).Scan(&cnt)
	return cnt, err
}

func (s *Store) CreateAdminUser(u *AdminUser) error {
	now := nowMilli()
	if u.CreatedAt == 0 {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO admin_users (id, username, password_hash, totp_secret_enc, totp_enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordHash, u.TOTPSecretEnc, boolToInt(u.TOTPEnabled), u.CreatedAt, u.UpdatedAt,
	)
	return err
}

func (s *Store) GetAdminByUsername(username string) (*AdminUser, error) {
	var u AdminUser
	var totpOn int
	err := s.db.QueryRow(`
		SELECT id, username, password_hash, totp_secret_enc, totp_enabled, created_at, updated_at
		FROM admin_users WHERE username = ?`, username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecretEnc, &totpOn, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	u.TOTPEnabled = totpOn == 1
	return &u, err
}

func (s *Store) GetAdminByID(id string) (*AdminUser, error) {
	var u AdminUser
	var totpOn int
	err := s.db.QueryRow(`
		SELECT id, username, password_hash, totp_secret_enc, totp_enabled, created_at, updated_at
		FROM admin_users WHERE id = ?`, id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecretEnc, &totpOn, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	u.TOTPEnabled = totpOn == 1
	return &u, err
}

func (s *Store) UpdateAdminPassword(username, newHash string) error {
	res, err := s.db.Exec(`UPDATE admin_users SET password_hash = ?, updated_at = ? WHERE username = ?`, newHash, nowMilli(), username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateAdminTOTP(userID, secretEnc string, enabled bool) error {
	_, err := s.db.Exec(`UPDATE admin_users SET totp_secret_enc = ?, totp_enabled = ?, updated_at = ? WHERE id = ?`,
		secretEnc, boolToInt(enabled), nowMilli(), userID)
	return err
}

func (s *Store) CreateSession(sess *Session) error {
	if sess.CreatedAt == 0 {
		sess.CreatedAt = nowMilli()
	}
	_, err := s.db.Exec(`
		INSERT INTO sessions (token_hash, user_id, ip, user_agent, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, sess.IP, sess.UserAgent, sess.ExpiresAt, sess.CreatedAt,
	)
	return err
}

func (s *Store) GetSession(tokenHash string) (*Session, error) {
	var sess Session
	err := s.db.QueryRow(`
		SELECT token_hash, user_id, ip, user_agent, expires_at, created_at
		FROM sessions WHERE token_hash = ?`, tokenHash,
	).Scan(&sess.TokenHash, &sess.UserID, &sess.IP, &sess.UserAgent, &sess.ExpiresAt, &sess.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &sess, err
}

func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) PruneExpiredSessions(nowMs int64) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, nowMs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) CreateAPIToken(tok *APIToken) error {
	if tok.CreatedAt == 0 {
		tok.CreatedAt = nowMilli()
	}
	_, err := s.db.Exec(`
		INSERT INTO api_tokens (id, name, token_prefix, token_hash, scope, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.Name, tok.TokenPrefix, tok.TokenHash, tok.Scope, tok.ExpiresAt, tok.CreatedAt,
	)
	return err
}

func (s *Store) ListAPITokens() ([]APIToken, error) {
	rows, err := s.db.Query(`
		SELECT id, name, token_prefix, token_hash, scope, expires_at, last_used_at, revoked_at, created_at
		FROM api_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.TokenHash, &t.Scope, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetActiveTokenByHash(tokenHash string, nowMs int64) (*APIToken, error) {
	var t APIToken
	err := s.db.QueryRow(`
		SELECT id, name, token_prefix, token_hash, scope, expires_at, last_used_at, revoked_at, created_at
		FROM api_tokens
		WHERE token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		tokenHash, nowMs,
	).Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.TokenHash, &t.Scope, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_, _ = s.db.Exec(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, nowMs, t.ID)
	return &t, nil
}

func (s *Store) RevokeAPIToken(id string) error {
	res, err := s.db.Exec(`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, nowMilli(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
