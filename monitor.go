package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Event mirrors the spec's event model (schema 1).
type Event struct {
	Schema   int     `json:"schema"`
	ID       string  `json:"id"`
	TS       string  `json:"ts"`
	Kind     string  `json:"kind"`
	Severity string  `json:"severity"`
	Detail   string  `json:"detail"`
	Value    float64 `json:"value"`
	Cleared  bool    `json:"cleared"`
}

type cond struct {
	kind, severity, detail string
	value                  float64
}

var (
	evMu               sync.Mutex
	recent             []Event // ring for GET /events
	pending            []Event // not yet delivered to the control plane (push retry)
	prevActive         = map[string]cond{}
	maxNet             = 0
	reporterHTTPClient = newOutboundHTTPClient()
	notifierHTTPClient = newOutboundHTTPClient()
)

func handleEvents(w http.ResponseWriter, r *http.Request) {
	evMu.Lock()
	out := append([]Event{}, recent...)
	evMu.Unlock()
	writeJSON(w, map[string]any{"schema": 1, "events": out})
}

// monitorLoop samples on an interval, derives events (with raise/clear hysteresis), pushes to the
// control plane in reporter mode, and — in autonomous mode — alerts directly via notifiers whenever
// the control plane isn't delivering (i.e. the app is down).
func monitorLoop(ctx context.Context) {
	interval := time.Duration(cfg.IntervalSec) * time.Second
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		snap := collectMetrics()
		changed := evaluate(snap)

		evMu.Lock()
		recent = append(recent, changed...)
		if len(recent) > 200 {
			recent = recent[len(recent)-200:]
		}
		pending = append(pending, changed...)
		if len(pending) > 500 {
			pending = pending[len(pending)-500:]
		}
		toPush := append([]Event{}, pending...)
		evMu.Unlock()

		controlDelivering := false
		if cfg.hasMode("reporter") && cfg.ControlURL != "" {
			if err := pushIngest(snap, toPush); err == nil {
				evMu.Lock()
				pending = nil
				evMu.Unlock()
				controlDelivering = true
			}
		}

		// Autonomous: when the app isn't receiving our pushes, alert directly.
		if cfg.hasMode("autonomous") && !controlDelivering {
			for _, e := range changed {
				if e.Severity == "warning" || e.Severity == "critical" || e.Cleared {
					notifyAll(e)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// evaluate diffs current threshold conditions against the previous cycle and returns raise/clear events.
func evaluate(s MetricsSnapshot) []Event {
	cur := map[string]cond{}

	if s.CPUPct != nil && *s.CPUPct >= cfg.Thresholds.CPUPct {
		sev := "warning"
		if *s.CPUPct >= 95 {
			sev = "critical"
		}
		cur["cpu_high"] = cond{"cpu_high", sev, fmtPct("CPU", *s.CPUPct, cfg.Thresholds.CPUPct), *s.CPUPct}
	}
	for _, d := range s.Disks {
		if d.TotalBytes > 0 {
			pct := d.UsedBytes / d.TotalBytes * 100
			if pct >= cfg.Thresholds.DiskPct {
				cur["disk_high:"+d.Mount] = cond{"disk_high", "warning", fmtPct("Disk "+d.Mount, pct, cfg.Thresholds.DiskPct), pct}
			}
		}
	}
	if cfg.Thresholds.NetLoss {
		if s.Net.UpInterfaces > maxNet {
			maxNet = s.Net.UpInterfaces
		}
		if maxNet > 0 && s.Net.UpInterfaces < maxNet {
			cur["net_loss"] = cond{"net_loss", "critical", fmtInt("network interfaces down", maxNet-s.Net.UpInterfaces), float64(maxNet - s.Net.UpInterfaces)}
		}
	}
	for _, want := range cfg.Services {
		running := false
		for _, sv := range s.Services {
			if strings.EqualFold(sv.Name, want) && sv.Running {
				running = true
			}
		}
		if !running {
			cur["service_down:"+want] = cond{"service_down", "critical", want + " is not running", 0}
		}
	}
	if cfg.Thresholds.GPUTempC > 0 {
		for _, g := range s.GPUs {
			if g.TempC >= cfg.Thresholds.GPUTempC {
				sev := "warning"
				if g.TempC >= cfg.Thresholds.GPUTempC+10 {
					sev = "critical"
				}
				detail := "GPU " + itoa(g.Index) + " (" + g.Name + ") at " + itoa(int(g.TempC)) + "°C (≥ " + itoa(int(cfg.Thresholds.GPUTempC)) + "°C)"
				cur["gpu_hot:"+itoa(g.Index)] = cond{"gpu_hot", sev, detail, g.TempC}
			}
		}
	}
	if cfg.Thresholds.Fail2banPerHour > 0 && s.IPS.BansLastHour > cfg.Thresholds.Fail2banPerHour {
		cur["fail2ban_spike"] = cond{"fail2ban_spike", "warning", fmtInt("fail2ban bans in the last hour", s.IPS.BansLastHour), float64(s.IPS.BansLastHour)}
	}
	if s.Firewall.UFWActive != nil && !*s.Firewall.UFWActive {
		cur["ufw_inactive"] = cond{"ufw_inactive", "warning", "UFW firewall is inactive", 0}
	}

	var events []Event
	// raises (new) + ongoing keep the same condition id so the app dedups
	for k, c := range cur {
		if _, was := prevActive[k]; !was {
			events = append(events, mkEvent(c, false))
		}
	}
	// clears
	for k, c := range prevActive {
		if _, still := cur[k]; !still {
			events = append(events, mkEvent(c, true))
		}
	}
	prevActive = cur
	// stable order
	sort.Slice(events, func(i, j int) bool { return events[i].ID < events[j].ID })
	return events
}

func mkEvent(c cond, cleared bool) Event {
	return Event{
		Schema: 1, ID: agentID + ":" + condKey(c), TS: time.Now().UTC().Format(time.RFC3339),
		Kind: c.kind, Severity: c.severity, Detail: c.detail, Value: c.value, Cleared: cleared,
	}
}
func condKey(c cond) string { return c.kind + ":" + strings.ReplaceAll(c.detail, " ", "_") }

func fmtPct(label string, v, thr float64) string {
	return label + " " + itoa(int(v)) + "% (≥ " + itoa(int(thr)) + "% threshold)"
}
func fmtInt(label string, n int) string { return itoa(n) + " " + label }
func itoa(n int) string                 { return jsonNumber(n) }
func jsonNumber(n int) string           { b, _ := json.Marshal(n); return string(b) }

// pushIngest POSTs a snapshot + buffered events to the app's collector (reporter mode).
func pushIngest(s MetricsSnapshot, events []Event) error {
	payload := map[string]any{"schema": 1, "agent": agentID, "name": cfg.Name,
		"ts": time.Now().UTC().Format(time.RFC3339), "metrics": s, "events": events}
	body, _ := json.Marshal(payload)
	url := strings.TrimRight(cfg.ControlURL, "/") + "/ingest"
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.ControlToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.ControlToken)
	}
	resp, err := reporterHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &httpError{resp.StatusCode}
	}
	return nil
}

type httpError struct{ code int }

func (e *httpError) Error() string { return "control returned " + itoa(e.code) }

// loadOrCreateID returns a stable per-install agent id (persisted in the state dir).
func loadOrCreateID(stateDir string) (string, error) {
	if err := ensurePrivateDirectory(stateDir); err != nil {
		return "", err
	}
	p := filepath.Join(stateDir, "agent-id")
	info, statErr := os.Lstat(p)
	if statErr == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("stored agent identity is not regular")
		}
		b, err := readRegularFileBounded(p, 256)
		if err != nil {
			return "", fmt.Errorf("stored agent identity cannot be read safely")
		}
		id := strings.TrimSpace(string(b))
		if len(id) == 32 {
			if _, err := hex.DecodeString(id); err == nil {
				if err := writePrivateFileAtomicVerified(p, []byte(id)); err != nil {
					return "", err
				}
				return id, nil
			}
		}
		return "", fmt.Errorf("stored agent identity is invalid")
	}
	if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("stored agent identity cannot be inspected")
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	if err := writePrivateFileAtomicVerified(p, []byte(id)); err != nil {
		return "", fmt.Errorf("persist agent id: %w", err)
	}
	return id, nil
}
