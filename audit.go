package main

import (
	"io"
	"os"
	"strings"
)

// runAudit produces a read-only security-audit report. It never elevates
// privileges; checks the service account cannot perform are reported unavailable.
func runAudit() string {
	var b strings.Builder
	sec := func(title string) { b.WriteString("\n== " + title + " ==\n") }
	line := func(s string) { b.WriteString(s + "\n") }

	b.WriteString("===== SECURITY AUDIT (fsagent) =====\n")
	sec("System")
	line(osPretty())
	line(run("uname", "-srm"))

	sec("Pending updates")
	switch {
	case hasCmd("apt-get"):
		out := run("apt-get", "--simulate", "--no-download", "-o", "Debug::NoLocking=1", "upgrade")
		line(filterContains(out, "secur", 15, "run apt update for an accurate list"))
	case hasCmd("dnf"):
		line(headN(run("dnf", "--cacheonly", "updateinfo", "list", "security"), 15))
	case hasCmd("yum"):
		line(headN(run("yum", "--cacheonly", "--security", "check-update"), 15))
	default:
		line("no supported package manager detected")
	}

	sec("Disk encryption")
	if enc := run("lsblk", "-o", "NAME,TYPE,MOUNTPOINT"); strings.Contains(enc, "crypt") {
		line(filterContains(enc, "crypt", 10, ""))
	} else {
		line("no LUKS crypt devices found (lsblk)")
	}

	sec("Firewall")
	if hasCmd("ufw") {
		if s := run("ufw", "status", "verbose"); s != "" {
			line(s)
		} else {
			line("ufw: status unavailable to service user")
		}
	} else if s := run("iptables", "-S"); s != "" {
		line(headN(s, 20))
	} else {
		line("iptables: unavailable to service user or not present")
	}

	sec("SSH hardening (sshd_config)")
	keys := []string{"PermitRootLogin", "PasswordAuthentication", "PubkeyAuthentication",
		"PermitEmptyPasswords", "ChallengeResponseAuthentication", "X11Forwarding",
		"MaxAuthTries", "AllowUsers", "AllowGroups", "Port"}
	if cfg := readFileSafe("/etc/ssh/sshd_config"); cfg != "" {
		for _, l := range strings.Split(cfg, "\n") {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			for _, k := range keys {
				if strings.HasPrefix(strings.ToLower(t), strings.ToLower(k)+" ") {
					line(t)
				}
			}
		}
	} else {
		line("cannot read /etc/ssh/sshd_config")
	}

	sec("Listening ports")
	if s := run("ss", "-tlnH"); s != "" {
		line(headN(s, 40))
	} else {
		line(headN(run("netstat", "-tln"), 40))
	}

	sec("Privileged accounts (UID 0)")
	if pw := readFileSafe("/etc/passwd"); pw != "" {
		for _, l := range strings.Split(pw, "\n") {
			f := strings.Split(l, ":")
			if len(f) >= 3 && f[2] == "0" {
				line(f[0])
			}
		}
	}

	sec("Passwordless sudo (NOPASSWD)")
	if s := run("grep", "-rhE", "NOPASSWD", "/etc/sudoers", "/etc/sudoers.d"); s != "" {
		line(headN(s, 20))
	} else {
		line("cannot read sudoers without admin")
	}

	sec("Intrusion prevention")
	if hasCmd("fail2ban-client") {
		if s := run("fail2ban-client", "status"); s != "" {
			line(s)
		} else {
			line("fail2ban installed (status needs admin)")
		}
	} else {
		line("fail2ban not installed")
	}

	sec("Recent failed logins")
	if s := run("lastb"); s != "" {
		line(headN(s, 10))
	} else {
		line("(no failed-login source available without admin)")
	}

	return b.String()
}

// --- helpers ---

func hasCmd(name string) bool { _, err := resolveExecutable(name, os.Environ()); return err == nil }

func readFileSafe(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	const maxAuditConfigBytes = 1 << 20
	b, err := io.ReadAll(io.LimitReader(file, maxAuditConfigBytes+1))
	if err != nil || len(b) > maxAuditConfigBytes {
		return ""
	}
	return string(b)
}

func headN(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

func filterContains(s, sub string, n int, fallback string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(strings.ToLower(l), strings.ToLower(sub)) {
			out = append(out, l)
			if len(out) >= n {
				break
			}
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return strings.Join(out, "\n")
}
