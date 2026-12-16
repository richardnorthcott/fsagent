package main

import "strings"

// Child diagnostics inherit only ordinary locale/platform variables. Agent
// bearer tokens, notifier credentials, API keys and SSH-agent sockets stay in
// the daemon rather than being copied into every utility process.
func safeCommandEnvironment(base []string) []string {
	allowed := map[string]bool{
		"HOME": true, "USER": true, "LOGNAME": true,
		"LANG": true, "LANGUAGE": true, "TZ": true,
		"TMPDIR": true, "TEMP": true, "TMP": true,
		"SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true,
		"PATHEXT": true, "PSMODULEPATH": true,
	}
	result := []string{"PATH=" + safeExecutableSearchPath(base)}
	seen := map[string]bool{"PATH": true}
	for _, item := range base {
		index := strings.IndexByte(item, '=')
		if index <= 0 {
			continue
		}
		upper := strings.ToUpper(item[:index])
		if seen[upper] || (!allowed[upper] && !strings.HasPrefix(upper, "LC_")) {
			continue
		}
		// A NUL byte cannot be passed to a child process and would truncate or corrupt the value.
		if strings.IndexByte(item[index+1:], 0) >= 0 {
			continue
		}
		seen[upper] = true
		result = append(result, item)
	}
	return result
}

func environmentValue(base []string, wanted string) string {
	for _, item := range base {
		if index := strings.IndexByte(item, '='); index > 0 && strings.EqualFold(item[:index], wanted) {
			return item[index+1:]
		}
	}
	return ""
}
