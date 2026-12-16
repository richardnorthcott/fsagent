//go:build !windows

package main

import (
	"context"
	"testing"
	"time"
)

func TestCommandCancellationTerminatesProcessGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	_ = commandOutputContext(ctx, 1024, "/bin/sh", "-c", "sleep 30 & wait")
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("cancelled process group took %v", elapsed)
	}
}
