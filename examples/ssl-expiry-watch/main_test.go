package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseTargets(t *testing.T) {
	raw := "https://example.com/path,\nexample.com\n api.example.org:8443 ;  "
	got := parseTargets(raw)
	if len(got) != 2 || got[0] != "example.com" || got[1] != "api.example.org:8443" {
		t.Fatalf("unexpected parsed targets: %#v", got)
	}
}

func TestCheckTargetCertLocalTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}

	// httptest 默认证书有效，若阈值设为 10000 天应触发临期告警；设为 1 天应正常
	resOK := checkTargetCert(context.Background(), addr, 1, 5*time.Second, time.Now(), tlsCfg)
	if resOK.Error != "" || resOK.Alert {
		t.Fatalf("expected healthy cert, got: %#v", resOK)
	}

	resAlert := checkTargetCert(context.Background(), addr, 100000, 5*time.Second, time.Now(), tlsCfg)
	if resAlert.Error != "" || !resAlert.Alert {
		t.Fatalf("expected expiry alert when warn_days is high, got: %#v", resAlert)
	}
}
