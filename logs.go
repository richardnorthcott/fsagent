package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// readLog returns the tail of a log, mirroring the app's read_logs sources:
//
//	"os"            → journalctl (or /var/log/syslog|messages)
//	"path:/file"    → verified tail of a regular file in an approved log root
//	"<service>"     → journalctl -u <unit> + common /var/log paths
func readLog(source string, lines int) string {
	source = strings.TrimSpace(source)
	if len(source) > 256 || strings.ContainsAny(source, "\x00\r\n") {
		return "refused: invalid log source"
	}
	if lines < 1 {
		lines = 1
	} else if lines > 1000 {
		lines = 1000
	}
	n := strconv.Itoa(lines)
	if runtime.GOOS == "windows" {
		return readLogWindows(source, lines)
	}
	if runtime.GOOS == "darwin" {
		return readLogDarwin(source, lines)
	}
	switch {
	case source == "os" || source == "system":
		if out := shell("journalctl -n " + n + " --no-pager 2>/dev/null"); out != "" {
			return out
		}
		return shell("tail -n " + n + " /var/log/syslog 2>/dev/null || tail -n " + n + " /var/log/messages 2>/dev/null")
	case strings.HasPrefix(source, "path:"):
		raw := strings.TrimSpace(strings.TrimPrefix(source, "path:"))
		return readPathLog(raw, lines)
	default:
		unit := shellQuote(serviceToken(source))
		files := serviceFiles(source)
		cmd := "journalctl -u " + unit + " -n " + n + " --no-pager 2>/dev/null"
		if files != "" {
			cmd += "; tail -n " + n + " " + files + " 2>/dev/null"
		}
		out := shell(cmd)
		if strings.TrimSpace(out) == "" {
			return "(no log found for " + source + ")"
		}
		return out
	}
}

// readLogWindows tails the Windows Event Log (System/Application) or a file via PowerShell.
func readLogWindows(source string, lines int) string {
	n := strconv.Itoa(lines)
	switch {
	case source == "os" || source == "system":
		return logCommand("powershell", "-NoProfile", "-NonInteractive", "-Command", `Get-WinEvent -LogName System -MaxEvents `+n+` | Sort-Object TimeCreated | Format-Table -AutoSize TimeCreated,LevelDisplayName,ProviderName,Message | Out-String -Width 240`)
	case strings.HasPrefix(source, "path:"):
		raw := strings.TrimSpace(strings.TrimPrefix(source, "path:"))
		return readPathLog(raw, lines)
	default:
		// Treat the source as an event-log provider name (e.g. a service) on the Application log.
		return logCommand("powershell", "-NoProfile", "-NonInteractive", "-Command", `Get-WinEvent -FilterHashtable @{LogName='Application'} -MaxEvents `+n+
			` | Where-Object { $_.ProviderName -like '*`+psEscape(source)+`*' } | Sort-Object TimeCreated | Format-Table -AutoSize TimeCreated,LevelDisplayName,Message | Out-String -Width 240`)
	}
}

func psQuote(s string) string  { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func psEscape(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "'", ""), "*", "") }

// readLogDarwin reads only files available to the dedicated service identity.
func readLogDarwin(source string, lines int) string {
	n := strconv.Itoa(lines)
	switch {
	case source == "os" || source == "system":
		out := shell("log show --last 30m --style syslog 2>/dev/null | tail -n " + n)
		if strings.TrimSpace(out) == "" {
			out = shell("tail -n " + n + " /var/log/system.log 2>/dev/null")
		}
		if strings.TrimSpace(out) == "" {
			return "(no system log output)"
		}
		return out
	case strings.HasPrefix(source, "path:"):
		raw := strings.TrimSpace(strings.TrimPrefix(source, "path:"))
		return readPathLog(raw, lines)
	default:
		return readLogDarwinService(source, n)
	}
}

// readLogDarwinService tails the common macOS log locations for a service (Homebrew prefix, the
// official MySQL .pkg data dir, system paths), then falls back to the unified log filtered by process.
func readLogDarwinService(name, n string) string {
	b := strings.TrimSpace(shell("brew --prefix 2>/dev/null"))
	if b == "" {
		b = "/opt/homebrew"
	}
	low := strings.ToLower(name)
	var files []string
	switch {
	case strings.Contains(low, "nginx"):
		files = []string{b + "/var/log/nginx/error.log", b + "/var/log/nginx/access.log", "/var/log/nginx/*.log"}
	case strings.Contains(low, "apache") || strings.Contains(low, "httpd"):
		files = []string{b + "/var/log/httpd/*log", "/var/log/apache2/*.log", "/var/log/apache2/error.log"}
	case strings.Contains(low, "mysql"):
		files = []string{"/usr/local/mysql/data/*.err", b + "/var/mysql/*.err", "/usr/local/var/mysql/*.err", "/opt/homebrew/var/mysql/*.err"}
	case strings.Contains(low, "postgres"):
		files = []string{b + "/var/log/postgres*.log", b + "/var/postgres*/log/*.log"}
	case strings.Contains(low, "redis"):
		files = []string{b + "/var/log/redis.log"}
	case strings.Contains(low, "php"):
		files = []string{b + "/var/log/php-fpm.log", "/var/log/php-fpm.log"}
	case strings.Contains(low, "postfix"):
		files = []string{"/var/log/mail.log"}
	default:
		files = []string{b + "/var/log/" + sanitizeProc(low) + ".log"}
	}
	out := shell("tail -n " + n + " " + strings.Join(files, " ") + " 2>/dev/null")
	if strings.TrimSpace(out) == "" {
		// Fall back to the unified log filtered by the process name.
		proc := sanitizeProc(low)
		out = shell("log show --predicate 'process == \"" + proc + "\"' --last 30m --style syslog 2>/dev/null | tail -n " + n)
	}
	if strings.TrimSpace(out) == "" {
		return "(no log found for " + name + " on macOS)"
	}
	return out
}

// sanitizeProc keeps only characters safe inside a `log show` predicate process name.
func sanitizeProc(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return -1
	}, s)
}

// canonicalLogPath returns the exact resolved regular log file that may be
// opened. Missing paths and symlinks escaping an approved root fail closed.
func canonicalLogPath(input string) (string, bool) {
	input = strings.TrimSpace(input)
	if input == "" || !filepath.IsAbs(input) || strings.Contains(input, "..") {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(input))
	if err != nil {
		return "", false
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	normalized := strings.ToLower(filepath.ToSlash(resolved))
	if volume := strings.ToLower(filepath.ToSlash(filepath.VolumeName(resolved))); volume != "" {
		normalized = strings.TrimPrefix(normalized, volume)
	}
	for _, sensitive := range []string{"/.ssh/", "shadow", "/etc/passwd", "/etc/sudoers", "id_rsa", "id_ed25519", ".pem", ".key", "kcpassword", ".env"} {
		if strings.Contains(normalized, sensitive) {
			return "", false
		}
	}
	if !strings.HasSuffix(normalized, ".log") && !strings.HasSuffix(normalized, ".err") && !strings.HasSuffix(normalized, ".out") {
		return "", false
	}
	if !pathInsideApprovedLogRoot(normalized) {
		return "", false
	}
	return resolved, true
}

var approvedLogRoots = []string{
	"/var/log", "/private/var/log", "/library/logs", "/usr/local/var",
	"/opt/homebrew/var", "/usr/local/mysql/data", "/programdata",
}

func pathInsideApprovedLogRoot(normalized string) bool {
	normalized = strings.ToLower(strings.TrimSuffix(normalized, "/"))
	for _, root := range approvedLogRoots {
		root = strings.TrimSuffix(root, "/")
		if normalized == root || strings.HasPrefix(normalized, root+"/") {
			return true
		}
	}
	return false
}

func allowedLogPath(input string) (string, bool) { return canonicalLogPath(input) }

func readPathLog(raw string, lines int) string {
	canonical, ok := canonicalLogPath(raw)
	if !ok {
		return "refused: only regular log files in approved directories may be read"
	}
	out, err := tailVerifiedRegularFile(canonical, lines)
	if err != nil {
		return "cannot read log: " + err.Error()
	}
	if out == "" {
		return "(log is empty)"
	}
	return out
}

func tailVerifiedRegularFile(path string, lines int) (string, error) {
	expected, err := os.Lstat(path)
	if err != nil || !expected.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(expected, opened) {
		return "", fmt.Errorf("file changed while opening")
	}
	if lines < 1 {
		lines = 1
	}
	start := opened.Size() - int64(maxLogOutputBytes)
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(maxLogOutputBytes)))
	if err != nil {
		return "", err
	}
	text := string(b)
	if start > 0 {
		if newline := strings.IndexByte(text, '\n'); newline >= 0 {
			text = text[newline+1:]
		} else {
			text = ""
		}
	}
	trailingNewline := strings.HasSuffix(text, "\n")
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return "", nil
	}
	parts := strings.Split(text, "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	out := strings.Join(parts, "\n")
	if trailingNewline {
		out += "\n"
	}
	return out, nil
}

func serviceToken(name string) string {
	t := strings.ToLower(name)
	switch t {
	case "mysqld", "mysql":
		return "mysql"
	case "postgres", "postgresql":
		return "postgresql"
	case "httpd":
		return "httpd"
	case "redis-server":
		return "redis-server"
	default:
		return t
	}
}

func serviceFiles(name string) string {
	switch strings.ToLower(name) {
	case "nginx":
		return "/var/log/nginx/error.log /var/log/nginx/access.log"
	case "httpd", "apache2":
		return "/var/log/apache2/error.log /var/log/httpd/error_log"
	case "mysqld", "mysql":
		return "/var/log/mysql/error.log /var/log/mysqld.log"
	case "postgres", "postgresql":
		return "/var/log/postgresql/*.log"
	case "redis-server", "redis":
		return "/var/log/redis/redis-server.log"
	case "postfix":
		return "/var/log/mail.log /var/log/maillog"
	default:
		return ""
	}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// shell runs a command line through /bin/sh -c and returns combined stdout.
func shell(cmd string) string {
	return logCommand("/bin/sh", "-c", cmd)
}

func logCommand(name string, args ...string) string {
	return strings.TrimRight(commandOutput(maxLogOutputBytes, name, args...), "\n")
}
