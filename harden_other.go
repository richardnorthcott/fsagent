//go:build !linux

package main

// No-op on non-Linux targets (macOS/Windows agents). The Linux build clears PR_SET_DUMPABLE.
func hardenProcess() {}
