package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withAuthGlobals(t *testing.T, requireSign bool) {
	t.Helper()
	priorCfg, priorKeys := cfg, keys
	cfg = Config{Token: "test-token", RequireSign: requireSign}
	keys = &keyStore{keys: map[string]ApprovedKey{}, seen: map[string]time.Time{}, path: t.TempDir() + "/keys.json"}
	t.Cleanup(func() { cfg, keys = priorCfg, priorKeys })
}

func TestAuthRejectsOversizedBodyRatherThanTruncating(t *testing.T) {
	withAuthGlobals(t, false)
	called := false
	handler := auth(func(http.ResponseWriter, *http.Request) { called = true })
	req := httptest.NewRequest(http.MethodPost, "https://agent.example/mcp", bytes.NewReader(make([]byte, (1<<20)+1)))
	req.Header.Set("Authorization", "Bearer test-token")
	recorder := httptest.NewRecorder()
	handler(recorder, req)
	if recorder.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("status=%d called=%v", recorder.Code, called)
	}
}

func TestAuthRejectsDuplicateHeadersAndUnsignedRequiredMode(t *testing.T) {
	withAuthGlobals(t, false)
	handler := auth(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodGet, "https://agent.example/metrics", nil)
	req.Header.Add("Authorization", "Bearer test-token")
	req.Header.Add("Authorization", "Bearer test-token")
	recorder := httptest.NewRecorder()
	handler(recorder, req)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate header status=%d", recorder.Code)
	}

	cfg.RequireSign = true
	req = httptest.NewRequest(http.MethodGet, "https://agent.example/metrics", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	recorder = httptest.NewRecorder()
	handler(recorder, req)
	if recorder.Code != http.StatusUnauthorized || !strings.Contains(recorder.Body.String(), "signing required") {
		t.Fatalf("required-sign response=%d %q", recorder.Code, recorder.Body.String())
	}
}

func TestMethodGuardAndMinimalHealth(t *testing.T) {
	handler := allowMethods(handleHealth, http.MethodGet, http.MethodHead)
	recorder := httptest.NewRecorder()
	handler(recorder, httptest.NewRequest(http.MethodPost, "https://agent.example/health", nil))
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("method response=%d allow=%q", recorder.Code, recorder.Header().Get("Allow"))
	}
	recorder = httptest.NewRecorder()
	handler(recorder, httptest.NewRequest(http.MethodGet, "https://agent.example/health", nil))
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"name", "os", "arch", "uptimeSec", "mode", "fingerprint"} {
		if _, ok := body[forbidden]; ok {
			t.Errorf("health exposed %q", forbidden)
		}
	}
	for _, required := range []string{"ok", "version", "schema"} {
		if _, ok := body[required]; !ok {
			t.Errorf("health omitted %q", required)
		}
	}
}

func TestSecurityHeadersAndServerLimits(t *testing.T) {
	handler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://agent.example/health", nil))
	for name, want := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if got := recorder.Header().Get(name); got != want {
			t.Errorf("%s=%q", name, got)
		}
	}
	server := newServer(tlsCertificateForTest(t))
	if server.ReadHeaderTimeout <= 0 || server.IdleTimeout <= 0 || server.MaxHeaderBytes != 64<<10 || server.ConnState == nil {
		t.Fatalf("server limits idle=%v headers=%d conn-set=%t", server.IdleTimeout, server.MaxHeaderBytes, server.ConnState != nil)
	}
}

func tlsCertificateForTest(t *testing.T) tls.Certificate {
	t.Helper()
	cert, _, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestOfflineEnrollmentPersistsBoundedReadOnlyKey(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(nil)
	state := t.TempDir()
	if err := enrollLocalKey(state, []string{"--public-key", base64.StdEncoding.EncodeToString(public), "--allow-classical", "--label", "operator"}); err != nil {
		t.Fatal(err)
	}
	store, err := newKeyStore(state + "/keys.json")
	if err != nil {
		t.Fatal(err)
	}
	if store.count() != 1 {
		t.Fatalf("key count=%d", store.count())
	}
}

func TestOfflineEnrollmentRefusesToOverwriteCorruptKeyStore(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(nil)
	state := t.TempDir()
	path := filepath.Join(state, "keys.json")
	original := []byte(`{"not":"a key list"}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newKeyStore(path); err == nil {
		t.Fatal("corrupt key store was silently accepted")
	}
	if err := enrollLocalKey(state, []string{
		"--public-key", base64.StdEncoding.EncodeToString(public), "--allow-classical", "--label", "operator",
	}); err == nil {
		t.Fatal("enrollment overwrote a corrupt key store")
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, original) {
		t.Fatalf("corrupt store changed: %q err=%v", stored, err)
	}
}

func TestRequestAndConnectionBudgetsRemainBounded(t *testing.T) {
	now := time.Unix(1700000000, 0)
	requests := newRequestBudget()
	if ok, _ := requests.allow("read", "10.0.0.2", 1, time.Minute, now); !ok {
		t.Fatal("first request refused")
	}
	if ok, retry := requests.allow("read", "10.0.0.2", 1, time.Minute, now); ok || retry <= 0 {
		t.Fatalf("second request ok=%v retry=%v", ok, retry)
	}
	connections := newConnectionBudget(10, 1, 1)
	if !connections.admit("10.0.0.2", now) || connections.admit("10.0.0.2", now) {
		t.Fatal("connection concurrency limit failed")
	}
	connections.release("10.0.0.2")
}
