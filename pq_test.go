package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type hybridTestKey struct {
	ed       ed25519.PrivateKey
	pq       *mldsa.PrivateKey
	edB64    string
	mldsaB64 string
}

func newHybridTestKey(t *testing.T, seedByte byte) hybridTestKey {
	t.Helper()
	if !pqAvailable() {
		t.Skip("crypto/mldsa is unavailable in this build")
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	ed := ed25519.NewKeyFromSeed(seed)
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return hybridTestKey{
		ed:       ed,
		pq:       pq,
		edB64:    base64.StdEncoding.EncodeToString(ed.Public().(ed25519.PublicKey)),
		mldsaB64: base64.StdEncoding.EncodeToString(pq.PublicKey().Bytes()),
	}
}

func (k hybridTestKey) sign(t *testing.T, canonical string) (string, string) {
	t.Helper()
	pqSig, err := k.pq.Sign(nil, []byte(canonical), nil)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k.ed, []byte(canonical))),
		base64.StdEncoding.EncodeToString(pqSig)
}

func TestHybridKeyRequiresBothSignatures(t *testing.T) {
	key := newHybridTestKey(t, 1)
	other := newHybridTestKey(t, 50)
	ks := &keyStore{keys: map[string]ApprovedKey{}, seen: map[string]time.Time{}, path: t.TempDir() + "/keys.json"}
	approved, err := ks.add(key.edB64, key.mldsaB64, "hybrid")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	ts := strconv.FormatInt(now.Unix(), 10)
	body := []byte(`{"jsonrpc":"2.0"}`)
	verify := func(nonce, edSig, pqSig string) (signResult, string) {
		result, _, message := ks.verifySigned("POST", "/mcp", body, approved.KeyID, ts, nonce, edSig, pqSig, now)
		return result, message
	}

	canonical := canonicalString("POST", "/mcp", ts, "nonce-hybrid-1", body)
	edSig, pqSig := key.sign(t, canonical)
	if result, message := verify("nonce-hybrid-1", edSig, ""); result != signFailed || message != "post-quantum signature required for this key" {
		t.Fatalf("Ed25519-only request on a hybrid key: %d %q", result, message)
	}
	_, foreignPQ := other.sign(t, canonical)
	if result, message := verify("nonce-hybrid-1", edSig, foreignPQ); result != signFailed || message != "post-quantum signature mismatch" {
		t.Fatalf("foreign ML-DSA signature: %d %q", result, message)
	}
	// A rejected attempt must not burn the nonce.
	if result, message := verify("nonce-hybrid-1", edSig, pqSig); result != signOK {
		t.Fatalf("valid hybrid request refused: %d %q", result, message)
	}
	if result, message := verify("nonce-hybrid-1", edSig, pqSig); result != signFailed || message != "nonce replay" {
		t.Fatalf("hybrid replay: %d %q", result, message)
	}

	tampered := canonicalString("POST", "/mcp", ts, "nonce-hybrid-2", []byte("EVIL"))
	edTampered, _ := key.sign(t, tampered)
	_, pqGood := key.sign(t, canonicalString("POST", "/mcp", ts, "nonce-hybrid-2", body))
	if result, _ := verify("nonce-hybrid-2", edTampered, pqGood); result != signFailed {
		t.Fatal("mismatched Ed25519 signature accepted")
	}
}

func TestClassicalKeyIgnoresButBoundsPQHeader(t *testing.T) {
	key := newHybridTestKey(t, 9)
	ks := &keyStore{keys: map[string]ApprovedKey{}, seen: map[string]time.Time{}, path: t.TempDir() + "/keys.json"}
	approved, err := ks.add(key.edB64, "", "classical")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	canonical := canonicalString("GET", "/metrics", "1700000000", "nonce-classic", nil)
	edSig, pqSig := key.sign(t, canonical)
	if result, _, message := ks.verifySigned("GET", "/metrics", nil, approved.KeyID, "1700000000", "nonce-classic", edSig, pqSig, now); result != signOK {
		t.Fatalf("classical key with extra PQ header: %d %q", result, message)
	}
}

func TestEnrollmentPinsMLDSAKeyAndRefusesReplacement(t *testing.T) {
	key := newHybridTestKey(t, 20)
	other := newHybridTestKey(t, 80)
	state := t.TempDir()
	if err := enrollLocalKey(state, []string{"--public-key", key.edB64, "--label", "operator"}); err == nil ||
		!strings.Contains(err.Error(), "--mldsa-public-key is required") {
		t.Fatalf("classical enrollment without opt-in: %v", err)
	}
	if err := enrollLocalKey(state, []string{"--public-key", key.edB64, "--mldsa-public-key", key.mldsaB64, "--allow-classical"}); err == nil {
		t.Fatal("contradictory flags accepted")
	}
	if err := enrollLocalKey(state, []string{"--public-key", key.edB64, "--mldsa-public-key", "AAAA"}); err == nil {
		t.Fatal("malformed ML-DSA key accepted")
	}
	if err := enrollLocalKey(state, []string{"--public-key", key.edB64, "--mldsa-public-key", key.mldsaB64, "--label", "operator"}); err != nil {
		t.Fatal(err)
	}
	// Re-enrolling the Ed25519 key alone keeps the pinned ML-DSA key; a different one is refused.
	if err := enrollLocalKey(state, []string{"--public-key", key.edB64, "--allow-classical", "--label", "renamed"}); err != nil {
		t.Fatal(err)
	}
	if err := enrollLocalKey(state, []string{"--public-key", key.edB64, "--mldsa-public-key", other.mldsaB64}); err == nil {
		t.Fatal("pinned ML-DSA key was replaced")
	}
	data, err := os.ReadFile(filepath.Join(state, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stored []ApprovedKey
	if err := json.Unmarshal(data, &stored); err != nil || len(stored) != 1 {
		t.Fatalf("stored keys=%v err=%v", stored, err)
	}
	if stored[0].MLDSAPub != key.mldsaB64 || stored[0].Label != "renamed" || !stored[0].ReadOnly {
		t.Fatalf("stored entry lost its ML-DSA key or flags: %+v", stored[0])
	}
	if _, err := newKeyStore(filepath.Join(state, "keys.json")); err != nil {
		t.Fatalf("reload: %v", err)
	}
}

func TestKeyStoreRefusesCorruptMLDSAEntry(t *testing.T) {
	key := newHybridTestKey(t, 30)
	path := filepath.Join(t.TempDir(), "keys.json")
	entry := []ApprovedKey{{
		KeyID: keyIDFor(key.ed.Public().(ed25519.PublicKey)), PublicKey: key.edB64, Label: "x",
		AddedAt: "2026-01-01T00:00:00Z", ReadOnly: true, MLDSAPub: "not-a-key",
	}}
	data, _ := json.Marshal(entry)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newKeyStore(path); err == nil {
		t.Fatal("corrupt ML-DSA entry accepted; it would silently downgrade the key")
	}
}

func TestAuthPassesPQHeaderAndRejectsDuplicates(t *testing.T) {
	key := newHybridTestKey(t, 40)
	withAuthGlobals(t, true)
	approved, err := keys.add(key.edB64, key.mldsaB64, "hybrid")
	if err != nil {
		t.Fatal(err)
	}
	handler := auth(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	build := func(nonce string, includePQ, duplicatePQ bool) *http.Request {
		edSig, pqSig := key.sign(t, canonicalString("GET", "/metrics", ts, nonce, nil))
		req := httptest.NewRequest(http.MethodGet, "https://agent.example/metrics", nil)
		req.Header.Set("X-FS-Key", approved.KeyID)
		req.Header.Set("X-FS-Timestamp", ts)
		req.Header.Set("X-FS-Nonce", nonce)
		req.Header.Set("X-FS-Sign", edSig)
		if includePQ {
			req.Header.Add("X-FS-Sign-PQ", pqSig)
		}
		if duplicatePQ {
			req.Header.Add("X-FS-Sign-PQ", pqSig)
		}
		return req
	}
	for _, c := range []struct {
		name            string
		pq, duplicatePQ bool
		want            int
	}{
		{"ed25519 only", false, false, http.StatusUnauthorized},
		{"duplicate pq header", true, true, http.StatusUnauthorized},
		{"hybrid", true, false, http.StatusNoContent},
	} {
		recorder := httptest.NewRecorder()
		handler(recorder, build("nonce-"+strings.ReplaceAll(c.name, " ", "-"), c.pq, c.duplicatePQ))
		if recorder.Code != c.want {
			t.Errorf("%s: status=%d body=%q", c.name, recorder.Code, recorder.Body.String())
		}
	}
}
