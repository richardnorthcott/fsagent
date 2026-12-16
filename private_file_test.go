package main

import (
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicPrivateFileReplacesSymlinkWithoutFollowingIt(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside")
	if err := os.WriteFile(target, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := writePrivateFileAtomicVerified(path, []byte("inside")); err != nil {
		t.Fatal(err)
	}
	outside, _ := os.ReadFile(target)
	inside, _ := os.ReadFile(path)
	if string(outside) != "outside" || string(inside) != "inside" {
		t.Fatalf("outside=%q inside=%q", outside, inside)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o", info.Mode().Perm())
	}
}

func TestTLSIdentityPersistsPrivatelyWithLoopbackSANs(t *testing.T) {
	state := t.TempDir()
	first, fingerprint, err := loadOrCreateCert(state)
	if err != nil {
		t.Fatal(err)
	}
	_, secondFingerprint, err := loadOrCreateCert(state)
	if err != nil || fingerprint == "" || secondFingerprint != fingerprint {
		t.Fatalf("identity did not persist: first=%q second=%q err=%v", fingerprint, secondFingerprint, err)
	}
	leaf, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("localhost"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname(net.IPv4(127, 0, 0, 1).String()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agent-cert.pem", "agent-key.pem"} {
		info, err := os.Stat(filepath.Join(state, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode/error=%v/%v", name, info, err)
		}
	}
}

func TestTLSIdentityDoesNotSilentlyRotateWhenIncomplete(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, "agent-cert.pem"), []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateCert(state); err == nil {
		t.Fatal("incomplete TLS identity was silently replaced")
	}
}

func TestAgentIDPersistenceFailsClosed(t *testing.T) {
	state := t.TempDir()
	first, err := loadOrCreateID(state)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateID(state)
	if err != nil || first != second {
		t.Fatalf("agent id first=%q second=%q err=%v", first, second, err)
	}
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateID(filepath.Join(blocker, "state")); err == nil {
		t.Fatal("unpersistable agent id accepted")
	}
	invalid := t.TempDir()
	if err := os.WriteFile(filepath.Join(invalid, "agent-id"), []byte("not-an-id"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateID(invalid); err == nil {
		t.Fatal("invalid persisted agent id was silently replaced")
	}
}
