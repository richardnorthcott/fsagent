package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

const maxPrivateStateBytes = 1 << 20

func ensurePrivateDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("private state path is not a directory")
	}
	return os.Chmod(dir, 0o700)
}

// readRegularFileBounded refuses links, non-regular objects, replacement races,
// and files larger than the caller's explicit limit.
func readRegularFileBounded(path string, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, fmt.Errorf("invalid read limit")
	}
	expected, err := os.Lstat(path)
	if err != nil || !expected.Mode().IsRegular() || expected.Size() > limit {
		return nil, fmt.Errorf("not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(expected, opened) || opened.Size() > limit {
		return nil, fmt.Errorf("file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds read limit")
	}
	return b, nil
}

func readFileBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds read limit")
	}
	return b, nil
}

// writePrivateFileAtomicVerified replaces a small security-sensitive state file
// with mode 0600 and verifies the bytes after the rename.
func writePrivateFileAtomicVerified(path string, data []byte) error {
	if len(data) > maxPrivateStateBytes {
		return fmt.Errorf("private state exceeds size limit")
	}
	dir := filepath.Dir(path)
	if err := ensurePrivateDirectory(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	keepTemp := true
	defer func() {
		if keepTemp {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	written, writeErr := f.Write(data)
	if writeErr == nil && written != len(data) {
		writeErr = fmt.Errorf("short private-state write")
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return writeErr
	}
	if err := os.Rename(tmp, path); err != nil {
		if runtime.GOOS != "windows" {
			return err
		}
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			return removeErr
		}
		if err = os.Rename(tmp, path); err != nil {
			return err
		}
	}
	keepTemp = false
	stored, err := readRegularFileBounded(path, maxPrivateStateBytes)
	if err != nil || !bytes.Equal(stored, data) {
		return fmt.Errorf("private-state verification failed")
	}
	return os.Chmod(path, 0o600)
}
