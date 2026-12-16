package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Cross-language known-answer test. The same constants are asserted by the
// FrontierStack app's Swift client tests. Both must
// agree byte-for-byte on the deterministic derivations; the Go-produced
// signature here is what the Swift test verifies (CryptoKit signing is
// randomized, so the verify path is the contract).
func TestSignKAT(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i) // 00 01 02 … 1f — identical to the Swift seed
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	const (
		wantPub      = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
		wantKeyID    = "56475aa75463474c0285df5dbf2bcab7"
		wantCanonStr = "FS1\nPOST\n/api/control\n1700000000\nZm9vYmFyZm9vYmFyMTI\nddc2c73d07cd914b223cdba7fd64cc358ffc573777a82cfe9e43ba5180ba271c"
	)

	if got := base64.StdEncoding.EncodeToString(pub); got != wantPub {
		t.Fatalf("pubkey mismatch:\n got %s\nwant %s", got, wantPub)
	}
	if got := keyIDFor(pub); got != wantKeyID {
		t.Fatalf("keyID mismatch: got %s want %s", got, wantKeyID)
	}

	body := []byte(`{"target":"apache","action":"restart"}`)
	canon := canonicalString("POST", "/api/control", "1700000000", "Zm9vYmFyZm9vYmFyMTI", body)
	if canon != wantCanonStr {
		t.Fatalf("canonical mismatch:\n got %q\nwant %q", canon, wantCanonStr)
	}

	// Deterministic signature — print it so it can be frozen into the Swift test.
	sig := ed25519.Sign(priv, []byte(canon))
	t.Logf("GO_SIG_B64=%s", base64.StdEncoding.EncodeToString(sig))
	t.Logf("bodySHA=%s", canon[len(canon)-64:])

	// Sanity: it must verify in Go too.
	if !ed25519.Verify(pub, []byte(canon), sig) {
		t.Fatal("go failed to verify its own signature")
	}

	// Closing the loop the other way: a signature PRODUCED by Swift's CryptoKit
	// (randomized Ed25519) over the same canonical message must verify here.
	// Captured from SigningTests.testKnownAnswerVector's printed `KAT sigB64`.
	swiftSig, _ := base64.StdEncoding.DecodeString(
		"W3s6CvROjiyGHxbGReKL+L9OX0kXP/UaUo2b6bmsOeJZ5yhBoU+PvaZsmIJnl2uZEKOl8Kfb/W/Fh3/FtMBuAA==")
	if !ed25519.Verify(pub, []byte(canon), swiftSig) {
		t.Fatal("go failed to verify a Swift-produced signature — cross-language break")
	}
}

// End-to-end verify path through the keyStore (approve → sign → verify, replay).
func TestKeyStoreVerify(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(100 + i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	ks := &keyStore{keys: map[string]ApprovedKey{}, seen: map[string]time.Time{}, path: t.TempDir() + "/keys.json"}
	ak, err := ks.add(pubB64, "", "test")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1700000000, 0)
	body := []byte(`{"op":"service_action"}`)
	target := "/action"
	canon := canonicalString("POST", target, "1700000000", "nonce-abc", body)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canon)))

	res, key, msg := ks.verifySigned("POST", target, body, ak.KeyID, "1700000000", "nonce-abc", sig, "", now)
	if res != signOK {
		t.Fatalf("expected signOK, got %d (%s)", res, msg)
	}
	if key.Label != "test" {
		t.Fatalf("wrong key returned")
	}

	// Replay of the same nonce must fail.
	res2, _, msg2 := ks.verifySigned("POST", target, body, ak.KeyID, "1700000000", "nonce-abc", sig, "", now)
	if res2 != signFailed || msg2 != "nonce replay" {
		t.Fatalf("expected nonce replay failure, got %d (%s)", res2, msg2)
	}

	// Tampered body must fail.
	res3, _, _ := ks.verifySigned("POST", target, []byte("EVIL"), ak.KeyID, "1700000000", "nonce-xyz", sig, "", now)
	if res3 != signFailed {
		t.Fatalf("expected signature failure on tampered body, got %d", res3)
	}

	// Unknown key must fail.
	res4, _, msg4 := ks.verifySigned("POST", target, body, "deadbeefdeadbeefdeadbeefdeadbeef", "1700000000", "nonce-unknown", sig, "", now)
	if res4 != signFailed || msg4 != "signing key not approved" {
		t.Fatalf("expected failure for unknown key, got %d (%s)", res4, msg4)
	}

	// No headers → unsigned (token fallback).
	res5, _, _ := ks.verifySigned("GET", "/metrics", nil, "", "", "", "", "", now)
	if res5 != signUnsigned {
		t.Fatalf("expected signUnsigned, got %d", res5)
	}
	_ = hex.EncodeToString // keep import if unused above
}

func TestSigningHeaderAndReplayCachesAreBounded(t *testing.T) {
	ks := &keyStore{keys: map[string]ApprovedKey{}, seen: map[string]time.Time{}}
	now := time.Unix(1700000000, 0)
	validID := "0123456789abcdef0123456789abcdef"
	validSig := strings.Repeat("A", 86) + "=="
	for _, c := range []struct{ key, ts, nonce, sig, pq, want string }{
		{"key", "1700000000", "nonce-ok-1", validSig, "", "invalid signing key id"},
		{validID, "17000000001700000000x", "nonce-ok-1", validSig, "", "invalid signing timestamp"},
		{validID, "-1700000000", "nonce-ok-1", validSig, "", "invalid signing timestamp"},
		{validID, "1700000000", string(make([]byte, 257)), validSig, "", "invalid signing nonce"},
		{validID, "1700000000", "short", validSig, "", "invalid signing nonce"},
		{validID, "1700000000", "nonce with space", validSig, "", "invalid signing nonce"},
		{validID, "1700000000", "nonce-ok-1", strings.Repeat("A", 257), "", "invalid signing signature"},
		{validID, "1700000000", "nonce-ok-1", validSig, "tiny", "invalid post-quantum signature"},
		{"", "", "", "", strings.Repeat("A", mldsa65SignatureB64Len), "incomplete signing headers"},
	} {
		result, _, message := ks.verifySigned("GET", "/metrics", nil, c.key, c.ts, c.nonce, c.sig, c.pq, now)
		if result != signFailed || message != c.want {
			t.Errorf("headers %q/%q: result=%d message=%q want %q", c.key, c.nonce, result, message, c.want)
		}
	}
	for i := 0; i < maxSeenNonces; i++ {
		ks.seen[string(rune(i+1))] = now
	}
	if ks.registerNonce("new-nonce", now) {
		t.Fatal("replay cache grew beyond its hard limit")
	}
}
