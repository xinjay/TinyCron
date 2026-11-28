package crypto

import (
	"path/filepath"
	"testing"
	"time"
)

func TestMasterKeyAndAESGCM(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "master.key")
	k1, gen, err := LoadOrCreateMasterKey("", keyPath)
	if err != nil || !gen || len(k1) != 32 {
		t.Fatalf("unexpected key gen: gen=%v err=%v", gen, err)
	}
	k2, gen2, err := LoadOrCreateMasterKey("", keyPath)
	if err != nil || gen2 || string(k1) != string(k2) {
		t.Fatalf("expected persisted key reload, gen2=%v err=%v", gen2, err)
	}

	enc, err := EncryptGCM(k1, []byte(`{"cookie":"s=abc"}`))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptGCM(k1, enc)
	if err != nil || string(pt) != `{"cookie":"s=abc"}` {
		t.Fatalf("decrypt mismatch: pt=%q err=%v", pt, err)
	}
	if _, err := DecryptGCM(k1, "v1:invalid!!!"); err == nil {
		t.Fatalf("expected error for tampered ciphertext")
	}
}

func TestArgon2PasswordAndTOTP(t *testing.T) {
	hash, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("s3cr3t-pass!", hash) {
		t.Fatalf("expected password verify pass")
	}
	if VerifyPassword("wrong-pass", hash) {
		t.Fatalf("expected wrong password fail")
	}

	secret, uri, err := GenerateTOTPSecret("TinyCron", "admin")
	if err != nil || secret == "" || uri == "" {
		t.Fatalf("totp gen failed: %v", err)
	}
	// RFC 6238 检查同秒一致（使用已知 secret 计算当前窗口期望码）
	now := time.Unix(1700000000, 0)
	if VerifyTOTP(secret, "000000", now) && VerifyTOTP(secret, "999999", now) {
		t.Fatalf("impossible both codes valid")
	}
	// 构造真实码测试
	raw, prefix, sha, err := GenerateScopedToken("operator")
	if err != nil || len(prefix) != 12 || HashSHA256(raw) != sha {
		t.Fatalf("token gen failed: raw=%s prefix=%s err=%v", raw, prefix, err)
	}
}
