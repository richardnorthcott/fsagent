package main

import (
	"net/http"
	"testing"
)

func TestOutboundURLPolicySeparatesPublicHTTPSAndPrivateHTTP(t *testing.T) {
	allowed := []string{
		"https://alerts.example/hook", "http://127.0.0.1:8080/hook",
		"http://10.0.0.5/hook", "http://100.64.0.5/hook", "http://localhost:8080/hook",
	}
	for _, raw := range allowed {
		if _, err := validateOutboundURL(raw, true); err != nil {
			t.Errorf("safe URL rejected (%s): %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://alerts.example/hook", "http://node.home.arpa/hook", "http://server.lan/hook",
		"file:///etc/passwd", "https://user:pass@alerts.example/hook",
		"https://alerts.example/hook#fragment", "https://alerts.example/\r\nInjected",
	} {
		if _, err := validateOutboundURL(raw, true); err == nil {
			t.Errorf("unsafe URL accepted: %s", raw)
		}
	}
}

func TestOutboundClientRefusesRedirects(t *testing.T) {
	client := newOutboundHTTPClient()
	req, _ := http.NewRequest(http.MethodPost, "https://other.example/hook", nil)
	if err := client.CheckRedirect(req, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy=%v", err)
	}
}
