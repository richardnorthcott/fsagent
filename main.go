// TLS hardening. go.mod's `go 1.27` line already selects these defaults; they are pinned here so a
// change to that line cannot silently weaken them.
//   tlsmlkem / tlssecpmlkem = 1  offer hybrid post-quantum X25519MLKEM768 / SecP256r1MLKEM768
//   tls3des / tlsrsakex = 0      no 3DES and no non-forward-secret RSA key exchange suites
//   tlssha1 = 0                  no SHA-1 signatures in TLS 1.2 handshakes
//   tls10server = 0              server minimum TLS 1.2 by default (also set explicitly in newServer)
//   tlsunsafeekm = 0             no keying-material export without Extended Master Secret
//   rsa1024min = 1               refuse RSA keys under 1024 bits
// Verify a build with: go version -m <binary> | grep DefaultGODEBUG
//go:debug tlsmlkem=1
//go:debug tlssecpmlkem=1
//go:debug tls3des=0
//go:debug tlsrsakex=0
//go:debug tlssha1=0
//go:debug tls10server=0
//go:debug tlsunsafeekm=0
//go:debug rsa1024min=1

// fsagent exposes read-only host health over HTTPS.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.1.0"

var (
	cfg     Config
	certFP  string
	agentID string
	keys    *keyStore
)

type Config struct {
	Listen       string
	Token        string
	StateDir     string
	Name         string
	Mode         []string
	ControlURL   string
	ControlToken string
	IntervalSec  int
	Thresholds   Thresholds
	Notifiers    []Notifier
	Services     []string
	RequireSign  bool
}

func loadConfig() (Config, error) {
	c := Config{
		Listen:      getenv("FSAGENT_LISTEN", "127.0.0.1:8799"),
		Token:       os.Getenv("FSAGENT_TOKEN"),
		StateDir:    getenv("FSAGENT_STATE", "/var/lib/fsagent"),
		Name:        getenv("FSAGENT_NAME", hostname()),
		RequireSign: os.Getenv("FSAGENT_REQUIRE_SIGN") == "1",
	}
	p := os.Getenv("FSAGENT_CONFIG")
	if p == "" {
		if exe, err := os.Executable(); err == nil {
			candidate := filepath.Join(filepath.Dir(exe), "agent.conf")
			if _, err := os.Stat(candidate); err == nil {
				p = candidate
			}
		}
	}
	if p != "" && !strings.HasSuffix(strings.ToLower(p), ".json") {
		b, err := readRegularFileBounded(p, maxConfigBytes)
		if err != nil {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		seen := map[string]bool{}
		for lineNumber, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return Config{}, fmt.Errorf("invalid config line %d", lineNumber+1)
			}
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.Trim(strings.TrimSpace(v), `"`)
			if seen[k] {
				return Config{}, fmt.Errorf("duplicate config key %q", k)
			}
			seen[k] = true
			switch k {
			case "listen":
				c.Listen = v
			case "token":
				if c.Token == "" {
					c.Token = v
				}
			case "name":
				c.Name = v
			case "state":
				c.StateDir = v
			case "require_sign":
				if v != "0" && v != "1" && !strings.EqualFold(v, "true") && !strings.EqualFold(v, "false") {
					return Config{}, fmt.Errorf("invalid require_sign value")
				}
				c.RequireSign = v == "1" || strings.EqualFold(v, "true")
			default:
				return Config{}, fmt.Errorf("unknown config key %q", k)
			}
		}
	}
	if err := c.applyJSON(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func main() {
	var err error
	cfg, err = loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsagent: configuration:", err)
		os.Exit(2)
	}
	if len(os.Args) > 1 && os.Args[1] == "enroll-key" {
		if err := enrollLocalKey(cfg.StateDir, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "fsagent: enroll-key:", err)
			os.Exit(2)
		}
		return
	}
	if err := cfg.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "fsagent:", err)
		os.Exit(2)
	}
	cert, fp, err := loadOrCreateCert(cfg.StateDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsagent: TLS certificate:", err)
		os.Exit(1)
	}
	certFP = fp
	agentID, err = loadOrCreateID(cfg.StateDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsagent: agent identity:", err)
		os.Exit(1)
	}
	keys, err = newKeyStore(filepath.Join(cfg.StateDir, "keys.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsagent: approved keys:", err)
		os.Exit(1)
	}
	if cfg.RequireSign && keys.count() == 0 {
		fmt.Fprintln(os.Stderr, "fsagent: require_sign=true but no key is enrolled; run fsagent enroll-key locally")
		os.Exit(2)
	}
	if os.Getenv("FSAGENT_NO_HARDEN") != "1" {
		hardenProcess()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.hasMode("reporter") || cfg.hasMode("autonomous") {
		go monitorLoop(ctx)
	}
	srv := newServer(cert)
	fmt.Printf("fsagent %s listening on https://%s (cert sha256=%s)\n", version, cfg.Listen, certFP)
	if err := serveUntilCancelled(ctx, srv); err != nil {
		fmt.Fprintln(os.Stderr, "fsagent:", err)
		os.Exit(1)
	}
}

func enrollLocalKey(stateDir string, args []string) error {
	flags := flag.NewFlagSet("enroll-key", flag.ContinueOnError)
	publicKey := flags.String("public-key", "", "base64 Ed25519 public key")
	mldsaKey := flags.String("mldsa-public-key", "", "base64 raw ML-DSA-65 public key (1952 bytes)")
	allowClassical := flags.Bool("allow-classical", false, "enroll an Ed25519-only key without post-quantum protection")
	label := flags.String("label", "local controller", "local key label")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *publicKey == "" {
		return fmt.Errorf("usage: fsagent enroll-key --public-key BASE64 --mldsa-public-key BASE64 [--label LABEL]")
	}
	if *mldsaKey == "" && !*allowClassical {
		return fmt.Errorf("--mldsa-public-key is required: keys are hybrid Ed25519 + ML-DSA-65 by default (pass --allow-classical to enroll an Ed25519-only key)")
	}
	if *mldsaKey != "" && *allowClassical {
		return fmt.Errorf("--allow-classical cannot be combined with --mldsa-public-key")
	}
	if stateDir == "" || len(stateDir) > maxConfigString || hasControlCharacter(stateDir) {
		return fmt.Errorf("invalid state directory")
	}
	store, err := newKeyStore(filepath.Join(stateDir, "keys.json"))
	if err != nil {
		return err
	}
	key, err := store.add(*publicKey, *mldsaKey, *label)
	if err != nil {
		return err
	}
	kind := "hybrid Ed25519 + ML-DSA-65"
	if key.MLDSAPub == "" {
		kind = "classical Ed25519-only"
	}
	fmt.Printf("Enrolled read-only %s key %s in %s\n", kind, key.KeyID, stateDir)
	return nil
}

func serveUntilCancelled(ctx context.Context, srv *http.Server) error {
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func newServer(cert tls.Certificate) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", allowMethods(handleHealth, http.MethodGet, http.MethodHead))
	mux.HandleFunc("/metrics", auth(allowMethods(handleMetrics, http.MethodGet)))
	mux.HandleFunc("/services", auth(allowMethods(handleServices, http.MethodGet)))
	mux.HandleFunc("/audit", auth(allowMethods(handleAudit, http.MethodGet)))
	mux.HandleFunc("/logs", auth(allowMethods(handleLogs, http.MethodGet)))
	mux.HandleFunc("/events", auth(allowMethods(handleEvents, http.MethodGet)))
	mux.HandleFunc("/mcp", auth(allowMethods(handleMCP, http.MethodPost)))
	connections := newConnectionBudget(600, 32, 256)
	return &http.Server{
		Addr: cfg.Listen, Handler: securityHeaders(rateLimitRequests(mux)),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10,
		ConnState: connections.observe,
	}
}

func allowMethods(next http.HandlerFunc, methods ...string) http.HandlerFunc {
	allowed := make(map[string]bool, len(methods))
	for _, method := range methods {
		allowed[method] = true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowed[r.Method] {
			w.Header().Set("Allow", strings.Join(methods, ", "))
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, header := range []string{"Authorization", hdrKey, hdrTime, hdrNonce, hdrSign, hdrSignPQ} {
			if len(r.Header.Values(header)) > 1 {
				http.Error(w, "duplicate authentication header", http.StatusUnauthorized)
				return
			}
		}
		var body []byte
		if r.Body != nil {
			const maxRequestBody = int64(1 << 20)
			var err error
			body, err = io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
			_ = r.Body.Close()
			if err != nil || int64(len(body)) > maxRequestBody {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		result, key, msg := keys.verifySigned(
			r.Method, r.URL.RequestURI(), body,
			r.Header.Get(hdrKey), r.Header.Get(hdrTime),
			r.Header.Get(hdrNonce), r.Header.Get(hdrSign), r.Header.Get(hdrSignPQ), time.Now(),
		)
		switch result {
		case signOK:
			_ = key
			h(w, r)
		case signFailed:
			http.Error(w, "signature: "+msg, http.StatusUnauthorized)
		case signUnsigned:
			if cfg.RequireSign {
				http.Error(w, "request signing required", http.StatusUnauthorized)
				return
			}
			if subtleConstEq(r.Header.Get("Authorization"), "Bearer "+cfg.Token) {
				h(w, r)
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	}
}

func subtleConstEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "server"
	}
	return h
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"ok": true, "version": version, "schema": 1,
	})
}

func handleMetrics(w http.ResponseWriter, _ *http.Request) { writeJSON(w, collectMetrics()) }
func handleServices(w http.ResponseWriter, _ *http.Request) {
	s := collectMetrics()
	writeJSON(w, map[string]any{"services": s.Services, "firewall": s.Firewall, "ips": s.IPS})
}
func handleAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{"schema": 1, "audit": runAudit()})
}
func handleLogs(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if n <= 0 {
		n = 100
	}
	if n > 1000 {
		n = 1000
	}
	source := r.URL.Query().Get("source")
	if source == "" {
		source = "os"
	}
	writeJSON(w, map[string]any{"schema": 1, "content": readLog(source, n)})
}
