//go:build linux

package main

import "syscall"

// PR_SET_DUMPABLE — when cleared, the kernel disallows ptrace-attach by a non-root process and
// suppresses core dumps of this process, raising the cost of inspecting/dumping the running agent
// on the box. Opt out with FSAGENT_NO_HARDEN=1 during development.
const prSetDumpable = 4

func hardenProcess() {
	_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, uintptr(prSetDumpable), 0, 0)
}
