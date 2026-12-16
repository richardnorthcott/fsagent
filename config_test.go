package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSONConfigRejectsUnknownFieldsAndRecordFloods(t *testing.T) {
	for _, input := range []string{
		`{"unknown":true}`,
		`{"control":{"url":"https://control.example","unknown":true}}`,
		`{"mode":["endpoint","endpoint"]}`,
		`{"mode":["mutation"]}`,
		`{} {}`,
	} {
		if _, err := parseJSONConfig([]byte(input)); err == nil {
			t.Errorf("unsafe config accepted: %s", input)
		}
	}
	if _, err := parseJSONConfig(bytes.Repeat([]byte(" "), maxConfigBytes+1)); err == nil {
		t.Fatal("oversized JSON config accepted")
	}
	services := make([]string, maxServices+1)
	for i := range services {
		services[i] = "service"
	}
	data, _ := json.Marshal(map[string]any{"services": services})
	if _, err := parseJSONConfig(data); err == nil {
		t.Fatal("oversized service list accepted")
	}
}

func TestLoadConfigReportsInvalidExplicitJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FSAGENT_CONFIG", "")
	t.Setenv("FSAGENT_CONFIG_JSON", path)
	if _, err := loadConfig(); err == nil {
		t.Fatal("invalid explicit JSON config was silently ignored")
	}
}

func TestJSONConfigEnforcesOutboundDestinationPolicy(t *testing.T) {
	for _, raw := range []string{
		`{"control":{"url":"http://public.example"}}`,
		`{"control":{"url":"https://user:secret@control.example"}}`,
		`{"notifiers":[{"kind":"webhook","url":"http://public.example/hook"}]}`,
		`{"notifiers":[{"kind":"ntfy","url":"https://alerts.example","priority":"high\r\nInjected: yes"}]}`,
	} {
		if _, err := parseJSONConfig([]byte(raw)); err == nil {
			t.Errorf("unsafe outbound config accepted: %s", raw)
		}
	}
	valid := `{"mode":["reporter"],"control":{"url":"https://control.example/base/","token":"token"},"notifiers":[{"kind":"ntfy","url":"http://127.0.0.1:8080/topic"}]}`
	parsed, err := parseJSONConfig([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Control.URL != "https://control.example/base" {
		t.Fatalf("control URL=%q", parsed.Control.URL)
	}
}

func TestConfigRequiresSigningForNonLoopbackListen(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8799", Token: strings.Repeat("a", 32), StateDir: "/tmp/fsagent", Name: "test"}
	if err := base.validate(); err != nil {
		t.Fatalf("loopback config rejected: %v", err)
	}
	base.Listen = "0.0.0.0:8799"
	if err := base.validate(); err == nil {
		t.Fatal("unsigned wildcard listener accepted")
	}
	base.RequireSign = true
	if err := base.validate(); err != nil {
		t.Fatalf("signed wildcard listener rejected: %v", err)
	}
}
