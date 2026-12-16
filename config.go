package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxConfigBytes    = 1 << 20
	maxModes          = 3
	maxNotifiers      = 32
	maxServices       = 128
	maxConfigString   = 2048
	maxCredentialText = 4096
)

type Thresholds struct {
	CPUPct          float64 `json:"cpuPct"`
	DiskPct         float64 `json:"diskPct"`
	NetLoss         bool    `json:"netLoss"`
	Fail2banPerHour int     `json:"fail2banPerHour"`
	GPUTempC        float64 `json:"gpuTempC"`
}

type Notifier struct {
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Priority string `json:"priority"`
}

type jsonConfig struct {
	Mode    []string `json:"mode"`
	Control struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	} `json:"control"`
	IntervalSec int        `json:"intervalSec"`
	Thresholds  Thresholds `json:"thresholds"`
	Notifiers   []Notifier `json:"notifiers"`
	Services    []string   `json:"services"`
}

func (c *Config) applyJSON() error {
	path := os.Getenv("FSAGENT_CONFIG")
	if path == "" || !strings.HasSuffix(strings.ToLower(path), ".json") {
		path = os.Getenv("FSAGENT_CONFIG_JSON")
	}
	if path != "" {
		b, err := readRegularFileBounded(path, maxConfigBytes)
		if err != nil {
			return fmt.Errorf("read JSON config: %w", err)
		}
		j, err := parseJSONConfig(b)
		if err != nil {
			return fmt.Errorf("parse JSON config: %w", err)
		}
		c.Mode, c.ControlURL, c.ControlToken = j.Mode, j.Control.URL, j.Control.Token
		c.IntervalSec, c.Thresholds = j.IntervalSec, j.Thresholds
		c.Notifiers, c.Services = j.Notifiers, j.Services
	}
	if c.IntervalSec <= 0 {
		c.IntervalSec = 30
	}
	if c.Thresholds.CPUPct == 0 {
		c.Thresholds.CPUPct = 90
	}
	if c.Thresholds.DiskPct == 0 {
		c.Thresholds.DiskPct = 90
	}
	if c.Thresholds.Fail2banPerHour == 0 {
		c.Thresholds.Fail2banPerHour = 20
	}
	if c.Thresholds.GPUTempC == 0 {
		c.Thresholds.GPUTempC = 85
	}
	if len(c.Mode) == 0 {
		c.Mode = []string{"endpoint"}
	}
	return nil
}

func parseJSONConfig(data []byte) (jsonConfig, error) {
	var j jsonConfig
	if len(data) > maxConfigBytes {
		return j, fmt.Errorf("config exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&j); err != nil {
		return j, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return j, fmt.Errorf("config contains trailing data")
	}
	if len(j.Mode) > maxModes || len(j.Notifiers) > maxNotifiers || len(j.Services) > maxServices {
		return j, fmt.Errorf("config contains too many records")
	}
	seenModes := map[string]bool{}
	for i, mode := range j.Mode {
		mode = strings.ToLower(strings.TrimSpace(mode))
		if mode != "endpoint" && mode != "reporter" && mode != "autonomous" {
			return j, fmt.Errorf("unsupported mode %q", mode)
		}
		if seenModes[mode] {
			return j, fmt.Errorf("duplicate mode %q", mode)
		}
		seenModes[mode] = true
		j.Mode[i] = mode
	}
	if len(j.Control.Token) > maxCredentialText || hasControlCharacter(j.Control.Token) {
		return j, fmt.Errorf("invalid control token")
	}
	if j.Control.URL != "" {
		u, err := validateOutboundURL(strings.TrimRight(strings.TrimSpace(j.Control.URL), "/"), false)
		if err != nil {
			return j, fmt.Errorf("invalid control URL: %w", err)
		}
		j.Control.URL = strings.TrimRight(u.String(), "/")
	}
	for i, notifier := range j.Notifiers {
		normalized, err := normalizedNotifier(notifier)
		if err != nil {
			return j, err
		}
		j.Notifiers[i] = normalized
	}
	for i, service := range j.Services {
		service = strings.TrimSpace(service)
		if service == "" || len(service) > 128 || hasControlCharacter(service) {
			return j, fmt.Errorf("invalid service name")
		}
		j.Services[i] = service
	}
	if j.IntervalSec < 0 || j.IntervalSec > 86400 {
		return j, fmt.Errorf("invalid interval")
	}
	return j, nil
}

func (c Config) validate() error {
	for label, value := range map[string]string{
		"listen": c.Listen, "state": c.StateDir, "name": c.Name,
	} {
		if value == "" || len(value) > maxConfigString || hasControlCharacter(value) {
			return fmt.Errorf("invalid %s setting", label)
		}
	}
	if len(c.Token) < 32 || len(c.Token) > maxCredentialText || hasControlCharacter(c.Token) {
		return fmt.Errorf("FSAGENT_TOKEN must contain 32 to %d characters without controls", maxCredentialText)
	}
	if len(c.Name) > 128 {
		return fmt.Errorf("agent name is too long")
	}
	if !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("state directory must be absolute")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen must be host:port")
	}
	host = strings.Trim(host, "[]")
	loopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
	}
	if !loopback && !c.RequireSign {
		return fmt.Errorf("non-loopback listen requires require_sign=true and an offline-enrolled signing key")
	}
	return nil
}

func (c Config) hasMode(mode string) bool {
	for _, value := range c.Mode {
		if value == mode {
			return true
		}
	}
	return false
}
