package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	commandTimeout        = 8 * time.Second
	maxCommandOutputBytes = 1 << 20
	maxLogOutputBytes     = 8 << 20
)

// boundedBuffer accepts all writes so child processes do not see a synthetic
// pipe failure, while retaining only the configured number of bytes in memory.
type boundedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (w *boundedBuffer) Write(p []byte) (int, error) {
	if remaining := w.limit - w.buf.Len(); remaining > 0 {
		if remaining < len(p) {
			_, _ = w.buf.Write(p[:remaining])
		} else {
			_, _ = w.buf.Write(p)
		}
	}
	return len(p), nil
}

func commandOutput(limit int, name string, args ...string) string {
	if limit < 1 {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	return commandOutputContext(ctx, limit, name, args...)
}

func commandOutputContext(ctx context.Context, limit int, name string, args ...string) string {
	executable, err := resolveExecutable(name, os.Environ())
	if err != nil {
		return ""
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	configureCommandCancellation(cmd)
	cmd.Env = safeCommandEnvironment(os.Environ())
	stdout := &boundedBuffer{limit: limit}
	stderr := &boundedBuffer{limit: 16 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	_ = cmd.Run()
	return strings.TrimSpace(stdout.buf.String())
}

func commandSucceeds(name string, args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	executable, err := resolveExecutable(name, os.Environ())
	if err != nil {
		return false
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	configureCommandCancellation(cmd)
	cmd.Env = safeCommandEnvironment(os.Environ())
	cmd.Stdout = &boundedBuffer{limit: 4 << 10}
	cmd.Stderr = &boundedBuffer{limit: 4 << 10}
	return cmd.Run() == nil
}

func resolveExecutable(name string, base []string) (string, error) {
	if filepath.IsAbs(name) {
		info, err := os.Stat(name)
		if err == nil && info.Mode().IsRegular() {
			return name, nil
		}
		return "", exec.ErrNotFound
	}
	if filepath.Base(name) != name {
		return "", exec.ErrNotFound
	}
	extensions := []string{""}
	if runtime.GOOS == "windows" && filepath.Ext(name) == "" {
		extensions = []string{".exe", ".com"}
	}
	for _, dir := range filepath.SplitList(safeExecutableSearchPath(base)) {
		for _, extension := range extensions {
			candidate := filepath.Join(dir, name+extension)
			info, err := os.Stat(candidate)
			if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0o111 != 0) {
				return candidate, nil
			}
		}
	}
	return "", exec.ErrNotFound
}
