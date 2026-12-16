//go:build !windows

package main

func safeExecutableSearchPath(_ []string) string {
	return "/opt/homebrew/bin:/usr/local/bin:/opt/rocm/bin:/usr/bin:/bin:/usr/sbin:/sbin"
}
