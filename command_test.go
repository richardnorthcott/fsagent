package main

import (
	"strings"
	"testing"
)

func TestBoundedBufferCapsRetainedOutput(t *testing.T) {
	buffer := &boundedBuffer{limit: 8}
	input := []byte("0123456789abcdef")
	if written, err := buffer.Write(input); err != nil || written != len(input) {
		t.Fatalf("write=%d err=%v", written, err)
	}
	if got := buffer.buf.String(); got != "01234567" {
		t.Fatalf("retained %q", got)
	}
}

func TestSafeCommandEnvironmentDropsAgentSecrets(t *testing.T) {
	env := safeCommandEnvironment([]string{
		"PATH=/usr/bin:/bin", "HOME=/tmp/home", "LANG=C", "LC_ALL=C",
		"FSAGENT_TOKEN=secret", "AWS_SECRET_ACCESS_KEY=secret", "SSH_AUTH_SOCK=/tmp/socket",
	})
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"FSAGENT_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"} {
		if strings.Contains(joined, secret) {
			t.Errorf("child environment retained %s", secret)
		}
	}
	for _, required := range []string{"PATH=", "HOME=/tmp/home", "LANG=C", "LC_ALL=C"} {
		if !strings.Contains(joined, required) {
			t.Errorf("child environment omitted %s", required)
		}
	}
}
