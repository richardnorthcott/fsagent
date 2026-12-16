package main

import (
	"testing"
	"time"
)

func TestCountRecentBansUsesOneHourWindow(t *testing.T) {
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.Local)
	content := "" +
		"2026-08-02 11:59:59 fail2ban.actions [1]: NOTICE [sshd] Ban 192.0.2.1\n" +
		"2026-08-02 11:00:00 fail2ban.actions [1]: NOTICE [sshd] Ban 192.0.2.2\n" +
		"2026-08-02 10:59:59 fail2ban.actions [1]: NOTICE [sshd] Ban 192.0.2.3\n" +
		"2026-08-02 12:00:01 fail2ban.actions [1]: NOTICE [sshd] Ban 192.0.2.4\n" +
		"malformed Ban 192.0.2.5\n"
	if got := countRecentBans(content, now); got != 2 {
		t.Fatalf("recent bans=%d, want 2", got)
	}
}
