package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const cipherPrefixV1 = "v1:"

// LoadOrCreateMasterKey 优先使用传入的 64 位 Hex 主密钥；否则从 keyPath 加载或自动生成 0600 密钥文件。
func LoadOrCreateMasterKey(hexKey, keyPath string) (key []byte, generated bool, err error) {
	if strings.TrimSpace(hexKey) != "" {
		k, err := hex.DecodeString(strings.TrimSpace(hexKey))
		if err != nil || len(k) != 32 {
			return nil, false, errors.New("TINYCRON_MASTER_KEY 必须是 64 位十六进制字符串（32 字节）")
		}
		return k, false, nil
	}

	if raw, readErr := os.ReadFile(keyPath); readErr == nil {
		k, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(k) != 32 {
			return nil, false, fmt.Errorf("主密钥文件 %s 格式损坏", keyPath)
		}
		return k, false, nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, false, readErr
	}

	k := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, false, fmt.Errorf("写入主密钥文件失败: %w", err)
	}
	return k, true, nil
}

// EncryptGCM 使用 AES-256-GCM 加密明文，输出格式为 v1:<base64(nonce|ciphertext)>。
func EncryptGCM(key, plaintext []byte) (string, error) {
	if len(key) != 32 {
		return "", errors.New("AES-256 密钥长度必须为 32 字节")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return cipherPrefixV1 + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptGCM 解密 EncryptGCM 产生的密文。
func DecryptGCM(key []byte, encoded string) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 密钥长度必须为 32 字节")
	}
	if !strings.HasPrefix(encoded, cipherPrefixV1) {
		return nil, errors.New("未知的密文版本前缀")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, cipherPrefixV1))
	if err != nil {
		return nil, fmt.Errorf("密文 base64 解码失败: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("密文长度不足")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("密文解密校验失败: %w", err)
	}
	return pt, nil
}

// HashPassword 使用适配 512MB VPS 的 Argon2id 参数（16MB 内存）对密码进行哈希。
func HashPassword(password string) (string, error) {
	if len(password) < 6 {
		return "", errors.New("密码长度至少需要 6 位")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	const (
		timeCost   uint32 = 2
		memoryKiB  uint32 = 16 * 1024 // 16MB
		threads    uint8  = 1
		keyLen     uint32 = 32
	)
	hash := argon2.IDKey([]byte(password), salt, timeCost, memoryKiB, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memoryKiB, timeCost, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword 常量时间校验 Argon2id 密码哈希。
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// RandomHex 生成指定字节数的密码学安全随机十六进制字符串。
func RandomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateScopedToken 生成带权限前缀的 API Token（仅返回一次明文，服务端存 SHA-256）。
func GenerateScopedToken(scope string) (raw string, prefix string, sha256Hex string, err error) {
	abbr := "ro"
	switch scope {
	case "operator":
		abbr = "op"
	case "admin":
		abbr = "ad"
	case "readonly":
		abbr = "ro"
	default:
		return "", "", "", fmt.Errorf("无效的 scope %q", scope)
	}
	rnd, err := RandomHex(20)
	if err != nil {
		return "", "", "", err
	}
	raw = fmt.Sprintf("tc_%s_%s", abbr, rnd)
	prefix = raw[:12]
	return raw, prefix, HashSHA256(raw), nil
}

// HashSHA256 计算输入字符串的十六进制 SHA-256 摘要。
func HashSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// GenerateTOTPSecret 生成 Base32 编码的 20 字节 TOTP 密钥与 otpauth URI。
func GenerateTOTPSecret(issuer, account string) (secretBase32, otpauthURI string, err error) {
	b := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", "", err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	uri := fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(account), secret, url.QueryEscape(issuer))
	return secret, uri, nil
}

// VerifyTOTP 验证 6 位 TOTP 验证码（允许前后 ±1 个 30 秒时间窗口以容忍时钟微小漂移）。
func VerifyTOTP(secretBase32, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secretBase32)))
	if err != nil {
		return false
	}
	counter := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		if hotpCode(key, uint64(counter+delta)) == code {
			return true
		}
	}
	return false
}

func hotpCode(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", binCode%1000000)
}
