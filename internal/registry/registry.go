package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/internal/plugin"
)

const (
	// DefaultIndexURL 为官方策展插件仓库（方案 A）的默认签名索引地址。
	DefaultIndexURL = "https://github.com/xinjay/tinycron-plugins/releases/latest/download/index.json"
	// DefaultPublicKeyHex 为官方插件仓发布签名的内置 Ed25519 公钥（32 字节 Hex）。
	DefaultPublicKeyHex = "92e1581d03d86d1610ce4cb6063f4b6d636b1f1103eefeedbc7c7d2f63bdfbcd"
	// MaxIndexBytes 限制索引文件读取上限，防止异常响应耗尽 512MB 内存。
	MaxIndexBytes = 2 * 1024 * 1024
)

// Index 描述官方/自定义插件仓库的元数据与多架构构件索引。
type Index struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Plugins       []PluginEntry `json:"plugins"`
}

// PluginEntry 描述公共仓库中单个受审开源插件条目。
type PluginEntry struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Version            string              `json:"version"`
	Description        string              `json:"description"`
	Author             string              `json:"author,omitempty"`
	License            string              `json:"license,omitempty"`
	SourceURL          string              `json:"source_url,omitempty"`
	Runtime            string              `json:"runtime"`
	MinTinyCronVersion string              `json:"min_tinycron_version,omitempty"`
	Privilege          string              `json:"privilege"` // 按方案 3A 强制为 "standard"
	Tags               []string            `json:"tags,omitempty"`
	Artifacts          map[string]Artifact `json:"artifacts"`
}

// Artifact 描述特定目标架构下的插件发布包及其完整性摘要。
type Artifact struct {
	URL       string `json:"url"`
	PkgSHA256 string `json:"pkg_sha256"`
	BinSHA256 string `json:"bin_sha256,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
}

// SignIndex 使用 Hex 编码的 64 字节 Ed25519 私钥对原始 index.json 字节流生成 Base64 签名。
func SignIndex(rawIndex []byte, privKeyHex string) (string, error) {
	privBytes, err := hex.DecodeString(strings.TrimSpace(privKeyHex))
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return "", errors.New("无效的 Ed25519 私钥格式（须为 128 位 Hex）")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), rawIndex)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyIndex 使用公钥（64 位 Hex）校验 index.json 原始字节与对应签名（支持 Base64 / Hex / 64B 原文）。
func VerifyIndex(rawIndex, sigRaw []byte, pubKeyHex string) error {
	pubBytes, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("无效的仓库公钥配置（须为 64 位 Hex Ed25519 公钥）")
	}

	var sig []byte
	trimmed := strings.TrimSpace(string(sigRaw))
	switch {
	case len(sigRaw) == ed25519.SignatureSize:
		sig = sigRaw
	case len(trimmed) == ed25519.SignatureSize*2:
		if decoded, err := hex.DecodeString(trimmed); err == nil {
			sig = decoded
		}
	default:
		if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == ed25519.SignatureSize {
			sig = decoded
		}
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("索引签名格式无效")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), rawIndex, sig) {
		return errors.New("插件仓库索引签名校验失败，文件可能已被篡改或公钥不匹配")
	}
	return nil
}

// ApplyMirror 按配置为 GitHub 等下载链接应用反代镜像前缀；镜像仅做网络中转，完整性仍由签名与 SHA-256 保障。
func ApplyMirror(rawURL, mirrorPrefix string) string {
	mirror := strings.TrimSpace(mirrorPrefix)
	if mirror == "" {
		return rawURL
	}
	if strings.Contains(mirror, "{url}") {
		return strings.ReplaceAll(mirror, "{url}", rawURL)
	}
	return strings.TrimRight(mirror, "/") + "/" + rawURL
}

// NewHTTPClient 构建带重定向安全约束（禁止 https->http 协议降级）的仓库请求客户端。
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("重定向次数过多")
			}
			if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("拒绝不安全的重定向协议降级 (https -> " + req.URL.Scheme + ")")
			}
			return nil
		},
	}
}

func defaultHTTPClient() *http.Client {
	return NewHTTPClient(30 * time.Second)
}

func fetchLimited(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "TinyCron-Registry-Client/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("响应体超出 %d 字节上限", maxBytes)
	}
	return data, nil
}

// FetchAndVerifyIndex 拉取仓库 index.json 及 index.json.sig，强制完成 Ed25519 验签与 3A 零特权校验。
func FetchAndVerifyIndex(ctx context.Context, client *http.Client, indexURL, pubKeyHex, mirrorPrefix string) (*Index, error) {
	if strings.TrimSpace(indexURL) == "" {
		return nil, errors.New("未配置插件仓库索引地址")
	}
	if client == nil {
		client = defaultHTTPClient()
	}

	resolvedIndexURL := ApplyMirror(indexURL, mirrorPrefix)
	sigURL := indexURL + ".sig"
	if u, err := url.Parse(indexURL); err == nil && u.RawQuery != "" {
		u.Path += ".sig"
		sigURL = u.String()
	}
	resolvedSigURL := ApplyMirror(sigURL, mirrorPrefix)

	rawIndex, err := fetchLimited(ctx, client, resolvedIndexURL, MaxIndexBytes)
	if err != nil {
		return nil, fmt.Errorf("拉取插件仓库索引失败: %w", err)
	}
	sigRaw, err := fetchLimited(ctx, client, resolvedSigURL, 4096)
	if err != nil {
		return nil, fmt.Errorf("拉取插件仓库签名文件失败: %w", err)
	}
	if err := VerifyIndex(rawIndex, sigRaw, pubKeyHex); err != nil {
		return nil, err
	}

	var idx Index
	if err := json.Unmarshal(rawIndex, &idx); err != nil {
		return nil, fmt.Errorf("解析索引 JSON 失败: %w", err)
	}
	if idx.SchemaVersion != 1 {
		return nil, fmt.Errorf("不支持的仓库索引版本: %d", idx.SchemaVersion)
	}

	filtered := make([]PluginEntry, 0, len(idx.Plugins))
	for _, p := range idx.Plugins {
		if p.Privilege != "standard" {
			// 按方案 3A 强制忽略/拒绝非零特权条目，防止绕过审计红线
			continue
		}
		if p.ID == "" || p.Version == "" || len(p.Artifacts) == 0 {
			continue
		}
		filtered = append(filtered, p)
	}
	idx.Plugins = filtered
	return &idx, nil
}

// SelectArtifact 根据宿主机目标架构挑选匹配的下载构件。
func SelectArtifact(entry PluginEntry, targetArch string) (string, Artifact, bool) {
	if targetArch != "" {
		if art, ok := entry.Artifacts[targetArch]; ok {
			return targetArch, art, true
		}
	}
	if entry.Runtime == "shell" {
		if art, ok := entry.Artifacts["any"]; ok {
			return "any", art, true
		}
	}
	return "", Artifact{}, false
}

// DownloadArtifactToTemp 将构件流式下载至临时文件，并严格校对 SHA-256 摘要，避免大包占满内存。
func DownloadArtifactToTemp(ctx context.Context, client *http.Client, art Artifact, mirrorPrefix, tmpDir string) (tmpPath string, filename string, err error) {
	if client == nil {
		client = NewHTTPClient(120 * time.Second)
	}
	if !strings.HasPrefix(art.URL, "https://") && !strings.HasPrefix(art.URL, "http://") {
		return "", "", fmt.Errorf("无效的构件下载地址协议: %q", art.URL)
	}
	if strings.TrimSpace(art.PkgSHA256) == "" || len(strings.TrimSpace(art.PkgSHA256)) != 64 {
		return "", "", errors.New("仓库索引缺少合法的 pkg_sha256 摘要")
	}

	resolvedURL := ApplyMirror(art.URL, mirrorPrefix)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, resolvedURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "TinyCron-Registry-Client/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("下载插件包失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("下载插件包返回 HTTP %d", resp.StatusCode)
	}

	filename = "plugin.tar.gz"
	if u, parseErr := url.Parse(art.URL); parseErr == nil {
		base := path.Base(u.Path)
		if base != "" && base != "." && base != "/" {
			filename = base
		}
	}

	f, err := os.CreateTemp(tmpDir, ".reg-dl-*")
	if err != nil {
		return "", "", err
	}
	tmpPath = f.Name()
	cleanup := func(e error) (string, string, error) {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", "", e
	}

	h := sha256.New()
	limited := io.LimitReader(resp.Body, plugin.MaxPackageFileBytes+1)
	n, copyErr := io.Copy(f, io.TeeReader(limited, h))
	if copyErr != nil {
		return cleanup(fmt.Errorf("流式写入插件包失败: %w", copyErr))
	}
	if n > plugin.MaxPackageFileBytes {
		return cleanup(fmt.Errorf("插件包体积超出 %d 字节上限", plugin.MaxPackageFileBytes))
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", "", err
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actualSHA, strings.TrimSpace(art.PkgSHA256)) {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("插件包 SHA-256 校验失败: 期望 %s，实际 %s", art.PkgSHA256, actualSHA)
	}
	return tmpPath, filename, nil
}

// VerifyFileSHA256 计算本地文件的 SHA-256 Hex（供签名工具或测试复用）。
func VerifyFileSHA256(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(bytes.Clone(h.Sum(nil))), n, nil
}
