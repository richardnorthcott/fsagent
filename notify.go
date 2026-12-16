package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// notifyAll sends an event directly through the configured notifiers — used in autonomous mode when
// the control plane (the app) isn't receiving our pushes, so alerts continue while the Mac is down.
func notifyAll(e Event) {
	for _, n := range cfg.Notifiers {
		switch strings.ToLower(n.Kind) {
		case "ntfy":
			sendNtfy(n, e)
		case "webhook":
			sendWebhook(n, e)
		}
	}
}

func title(e Event) string {
	prefix := "⚠️"
	if e.Severity == "critical" {
		prefix = "🚨"
	}
	if e.Cleared {
		prefix = "✅"
		return prefix + " Resolved: " + e.Kind + " on " + cfg.Name
	}
	return prefix + " " + cfg.Name + ": " + e.Kind
}

func sendNtfy(n Notifier, e Event) {
	req, err := http.NewRequest("POST", n.URL, strings.NewReader(e.Detail))
	if err != nil {
		return
	}
	req.Header.Set("Title", title(e))
	if n.Priority != "" {
		req.Header.Set("Priority", n.Priority)
	}
	req.Header.Set("Tags", e.Kind)
	if resp, err := notifierHTTPClient.Do(req); err == nil {
		resp.Body.Close()
	}
}

func sendWebhook(n Notifier, e Event) {
	payload := map[string]any{"host": cfg.Name, "agent": agentID, "title": title(e), "event": e}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", n.URL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if resp, err := notifierHTTPClient.Do(req); err == nil {
		resp.Body.Close()
	}
}
