//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// taskkill /T is the Windows process-tree equivalent of killing a Unix process
// group. Resolve it from SystemRoot rather than the caller-controlled PATH.
func configureCommandCancellation(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		root := os.Getenv("SystemRoot")
		if root == "" {
			return cmd.Process.Kill()
		}
		taskkill := filepath.Join(root, "System32", "taskkill.exe")
		if info, err := os.Stat(taskkill); err != nil || !info.Mode().IsRegular() {
			return cmd.Process.Kill()
		}
		killer := exec.Command(taskkill, "/T", "/F", "/PID", fmt.Sprint(cmd.Process.Pid))
		killer.Env = safeCommandEnvironment(os.Environ())
		return killer.Run()
	}
	cmd.WaitDelay = 2 * time.Second
}
