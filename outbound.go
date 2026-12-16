package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func newOutboundHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func hasControlCharacter(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func privateDestinationHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	}
	return false
}

func validateOutboundURL(raw string, allowQuery bool) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 || hasControlCharacter(raw) {
		return nil, fmt.Errorf("URL is missing, too long, or contains control characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("URL must be HTTP(S) without credentials or a fragment")
	}
	if !allowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return nil, fmt.Errorf("base URL must not contain a query")
	}
	if u.Scheme == "http" && !privateDestinationHost(u.Hostname()) {
		return nil, fmt.Errorf("public destinations require HTTPS")
	}
	return u, nil
}

func normalizedNotifier(n Notifier) (Notifier, error) {
	n.Kind = strings.ToLower(strings.TrimSpace(n.Kind))
	n.URL = strings.TrimSpace(n.URL)
	n.Priority = strings.TrimSpace(n.Priority)
	if n.Kind != "ntfy" && n.Kind != "webhook" {
		return Notifier{}, fmt.Errorf("notifier kind must be ntfy or webhook")
	}
	if _, err := validateOutboundURL(n.URL, true); err != nil {
		return Notifier{}, fmt.Errorf("invalid notifier URL: %w", err)
	}
	if len(n.Priority) > 32 || hasControlCharacter(n.Priority) {
		return Notifier{}, fmt.Errorf("invalid notifier priority")
	}
	return n, nil
}
