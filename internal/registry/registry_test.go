package registry

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestSignVerifyAndDownloadFlow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	privHex := hex.EncodeToString(priv)

	pkgBytes := []byte("fake-tar-gz-payload-bytes")
	sum := sha256.Sum256(pkgBytes)
	pkgSHA := hex.EncodeToString(sum[:])

	var serverURL string
	var sigText string
	var rawIdx []byte

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_, _ = w.Write(rawIdx)
		case "/index.json.sig":
			_, _ = w.Write([]byte(sigText))
		case "/mirror/https://github.com/xinjay/tinycron-plugins/releases/download/v1/ssl-cert-watch-linux-amd64.tar.gz":
			_, _ = w.Write(pkgBytes)
		case "/tampered.tar.gz":
			_, _ = w.Write([]byte("tampered"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	serverURL = ts.URL

	idxObj := Index{
		SchemaVersion: 1,
		GeneratedAt:   "2026-11-29T12:00:00Z",
		Plugins: []PluginEntry{
			{
				ID:        "ssl-cert-watch",
				Name:      "SSL 证书到期巡检",
				Version:   "0.1.0",
				Runtime:   "binary",
				Privilege: "standard",
				Artifacts: map[string]Artifact{
					"linux/amd64": {
						URL:       "https://github.com/xinjay/tinycron-plugins/releases/download/v1/ssl-cert-watch-linux-amd64.tar.gz",
						PkgSHA256: pkgSHA,
						SizeBytes: int64(len(pkgBytes)),
					},
				},
			},
			{
				ID:        "bad-elevated-plugin",
				Name:      "高危插件应被过滤",
				Version:   "0.1.0",
				Runtime:   "binary",
				Privilege: "elevated",
				Artifacts: map[string]Artifact{
					"linux/amd64": {URL: serverURL + "/tampered.tar.gz", PkgSHA256: pkgSHA},
				},
			},
		},
	}
	rawIdx, _ = json.Marshal(idxObj)
	sigText, err = SignIndex(rawIdx, privHex)
	if err != nil {
		t.Fatal(err)
	}

	gotIdx, err := FetchAndVerifyIndex(context.Background(), ts.Client(), serverURL+"/index.json", pubHex, "")
	if err != nil {
		t.Fatalf("FetchAndVerifyIndex failed: %v", err)
	}
	if len(gotIdx.Plugins) != 1 || gotIdx.Plugins[0].ID != "ssl-cert-watch" {
		t.Fatalf("expected elevated plugin filtered out, got: %+v", gotIdx.Plugins)
	}

	// 错误公钥必须拒绝
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := FetchAndVerifyIndex(context.Background(), ts.Client(), serverURL+"/index.json", hex.EncodeToString(otherPub), ""); err == nil {
		t.Fatalf("expected signature failure for wrong public key")
	}

	// 镜像前缀 + SHA-256 校验流式下载
	art := gotIdx.Plugins[0].Artifacts["linux/amd64"]
	tmpPath, filename, err := DownloadArtifactToTemp(context.Background(), ts.Client(), art, serverURL+"/mirror/", t.TempDir())
	if err != nil {
		t.Fatalf("DownloadArtifactToTemp failed: %v", err)
	}
	defer os.Remove(tmpPath)
	if filename != "ssl-cert-watch-linux-amd64.tar.gz" {
		t.Fatalf("unexpected filename: %s", filename)
	}

	// 篡改包必须因 SHA-256 不匹配被拦截
	tamperedArt := Artifact{URL: serverURL + "/tampered.tar.gz", PkgSHA256: pkgSHA}
	if _, _, err := DownloadArtifactToTemp(context.Background(), ts.Client(), tamperedArt, "", t.TempDir()); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}

	// 禁止 https -> http 重定向降级校验
	c := NewHTTPClient(0)
	prevReq, _ := http.NewRequest(http.MethodGet, "https://github.com/a", nil)
	nextReq, _ := http.NewRequest(http.MethodGet, "http://insecure.example.com/a", nil)
	if err := c.CheckRedirect(nextReq, []*http.Request{prevReq}); err == nil {
		t.Fatalf("expected CheckRedirect to block https->http downgrade")
	}
}
