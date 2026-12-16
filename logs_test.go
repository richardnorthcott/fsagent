package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func withApprovedLogRoot(t *testing.T, root string) {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	prior := approvedLogRoots
	approvedLogRoots = []string{strings.ToLower(filepath.ToSlash(resolved))}
	t.Cleanup(func() { approvedLogRoots = prior })
}

func TestCanonicalLogPathRequiresExistingRegularLogInsideRoot(t *testing.T) {
	root := t.TempDir()
	withApprovedLogRoot(t, root)
	logPath := filepath.Join(root, "service.log")
	if err := os.WriteFile(logPath, []byte("one\ntwo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := canonicalLogPath(logPath); !ok || got != want {
		t.Fatalf("regular log rejected: %q %v", got, ok)
	}
	for _, path := range []string{
		filepath.Join(root, "missing.log"), filepath.Join(root, "secret.txt"), root,
		filepath.Join(root, "..", "outside.log"), "relative.log", "",
	} {
		if _, ok := canonicalLogPath(path); ok {
			t.Errorf("unsafe log path accepted: %q", path)
		}
	}
}

func TestCanonicalLogPathRejectsEscapingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation commonly requires extra Windows privileges")
	}
	root := t.TempDir()
	outside := t.TempDir()
	withApprovedLogRoot(t, root)
	secret := filepath.Join(outside, "secret.log")
	if err := os.WriteFile(secret, []byte("TOP-SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "harmless.log")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if _, ok := canonicalLogPath(link); ok {
		t.Fatal("escaping symlink accepted")
	}
	if output := readLog("path:"+link, 20); strings.Contains(output, "TOP-SECRET") || !strings.Contains(output, "refused") {
		t.Fatalf("unsafe path output=%q", output)
	}
}

func TestTailVerifiedRegularFileIsLineAndByteBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	content := strings.Repeat("x", maxLogOutputBytes+64) + "\nlast-one\nlast-two\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := tailVerifiedRegularFile(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if out != "last-one\nlast-two\n" || len(out) > maxLogOutputBytes {
		t.Fatalf("unexpected bounded tail length=%d suffix=%q", len(out), out)
	}
}

func TestReadLogRejectsInvalidSourceBeforeExecution(t *testing.T) {
	for _, source := range []string{strings.Repeat("x", 257), "nginx\npath:/etc/passwd", "nginx\x00other"} {
		if output := readLog(source, 20); output != "refused: invalid log source" {
			t.Fatalf("invalid source returned %q", output)
		}
	}
}

func TestApprovedRootComparisonRejectsLookalikes(t *testing.T) {
	prior := approvedLogRoots
	approvedLogRoots = []string{"/var/log", "/programdata"}
	t.Cleanup(func() { approvedLogRoots = prior })
	for _, path := range []string{"/var/log/app.log", "/programdata/fsagent/app.log"} {
		if !pathInsideApprovedLogRoot(path) {
			t.Errorf("approved path rejected: %q", path)
		}
	}
	for _, path := range []string{"/var/logger/app.log", "/programdatabase/app.log"} {
		if pathInsideApprovedLogRoot(path) {
			t.Errorf("lookalike root accepted: %q", path)
		}
	}
}
