//go:build windows

package main

import (
	"path/filepath"
	"strings"
)

func safeExecutableSearchPath(base []string) string {
	root := environmentValue(base, "SystemRoot")
	if root == "" {
		root = environmentValue(base, "WINDIR")
	}
	if root == "" {
		return ""
	}
	paths := []string{
		filepath.Join(root, "System32"), root,
		filepath.Join(root, "System32", "WindowsPowerShell", "v1.0"),
	}
	if programFiles := environmentValue(base, "ProgramFiles"); programFiles != "" {
		paths = append(paths, filepath.Join(programFiles, "NVIDIA Corporation", "NVSMI"))
	}
	return strings.Join(paths, string(filepath.ListSeparator))
}
