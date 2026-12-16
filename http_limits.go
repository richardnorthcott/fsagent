package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type requestWindow struct {
	accepted    []time.Time
	retainUntil time.Time
}

type requestBudget struct {
	mu      sync.Mutex
	states  map[string]requestWindow
	maxKeys int
}

func newRequestBudget() *requestBudget {
	return &requestBudget{states: map[string]requestWindow{}, maxKeys: 4096}
}

func (b *requestBudget) allow(bucket, source string, limit int, window time.Duration, now time.Time) (bool, time.Duration) {
	key := bucket + "|" + source
	cutoff := now.Add(-window)
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, known := b.states[key]; !known && len(b.states) >= b.maxKeys {
		for candidate, state := range b.states {
			if state.retainUntil.Before(now) {
				delete(b.states, candidate)
			}
		}
		if len(b.states) >= b.maxKeys {
			return false, window
		}
	}
	state := b.states[key]
	recent := state.accepted[:0]
	for _, accepted := range state.accepted {
		if !accepted.Before(cutoff) {
			recent = append(recent, accepted)
		}
	}
	if len(recent) >= limit {
		retry := recent[0].Add(window).Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		state.accepted = recent
		b.states[key] = state
		return false, retry
	}
	state.accepted = append(recent, now)
	state.retainUntil = now.Add(window)
	b.states[key] = state
	return true, 0
}

func requestPolicy(path string) (string, int, time.Duration) {
	switch path {
	case "/health":
		return "health", 120, time.Minute
	case "/logs", "/audit":
		return "expensive-read", 30, time.Minute
	case "/mcp":
		return "mcp", 120, time.Minute
	default:
		return "read", 300, time.Minute
	}
}

func rateLimitRequests(next http.Handler) http.Handler {
	budget := newRequestBudget()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bucket, limit, window := requestPolicy(r.URL.Path)
		source := remoteHost(r.RemoteAddr)
		allowed, retry := budget.allow(bucket, source, limit, window, time.Now())
		if !allowed {
			seconds := int(retry.Round(time.Second) / time.Second)
			if seconds < 1 {
				seconds = 1
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", fmt.Sprintf("%d", seconds))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"request rate limit exceeded"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

type connectionBudget struct {
	mu          sync.Mutex
	perMinute   int
	perSource   int
	totalLimit  int
	totalActive int
	accepted    map[string][]time.Time
	active      map[string]int
	tracked     map[net.Conn]string
}

func newConnectionBudget(perMinute, perSource, total int) *connectionBudget {
	return &connectionBudget{
		perMinute: perMinute, perSource: perSource, totalLimit: total,
		accepted: map[string][]time.Time{}, active: map[string]int{}, tracked: map[net.Conn]string{},
	}
}

func (b *connectionBudget) admit(source string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	if _, known := b.accepted[source]; !known && len(b.accepted) >= 4096 {
		for candidate, history := range b.accepted {
			if b.active[candidate] == 0 && (len(history) == 0 || history[len(history)-1].Before(cutoff)) {
				delete(b.accepted, candidate)
				delete(b.active, candidate)
			}
		}
		if len(b.accepted) >= 4096 {
			return false
		}
	}
	recent := b.accepted[source][:0]
	for _, accepted := range b.accepted[source] {
		if !accepted.Before(cutoff) {
			recent = append(recent, accepted)
		}
	}
	if len(recent) >= b.perMinute || b.active[source] >= b.perSource || b.totalActive >= b.totalLimit {
		b.accepted[source] = recent
		return false
	}
	b.accepted[source] = append(recent, now)
	b.active[source]++
	b.totalActive++
	return true
}

func (b *connectionBudget) release(source string) {
	b.mu.Lock()
	if b.active[source] > 0 {
		b.active[source]--
		b.totalActive--
	}
	b.mu.Unlock()
}

func (b *connectionBudget) observe(conn net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew:
		source := remoteHost(conn.RemoteAddr().String())
		if !b.admit(source, time.Now()) {
			fmt.Fprintf(os.Stderr, "fsagent: connection budget refused %s\n", source)
			_ = conn.Close()
			return
		}
		b.mu.Lock()
		b.tracked[conn] = source
		b.mu.Unlock()
	case http.StateClosed, http.StateHijacked:
		b.mu.Lock()
		source, tracked := b.tracked[conn]
		if tracked {
			delete(b.tracked, conn)
		}
		b.mu.Unlock()
		if tracked {
			b.release(source)
		}
	}
}

func remoteHost(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return strings.Trim(host, "[]")
	}
	address = strings.TrimSpace(strings.Trim(address, "[]"))
	if address == "" {
		return "unknown"
	}
	return address
}
