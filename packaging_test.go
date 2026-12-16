package main

import (
	"os"
	"strings"
	"testing"
)

func TestPackagedServiceHasNoPrivilegeBroker(t *testing.T) {
	service, err := os.ReadFile("packaging/fsagent.service")
	if err != nil {
		t.Fatal(err)
	}
	text := string(service)
	for _, required := range []string{
		"NoNewPrivileges=true", "ProtectSystem=full", "ProtectHome=true",
		"ReadWritePaths=/var/lib/fsagent", "UMask=0077",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("service is missing %q", required)
		}
	}
	for _, forbidden := range []string{"AmbientCapabilities=", "CapabilityBoundingSet=", "ExecStartPre=sudo", "NOPASSWD"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("service contains privilege mechanism %q", forbidden)
		}
	}
}

func TestInstallerRequiresOfflineKeyForRemoteListener(t *testing.T) {
	installer, err := os.ReadFile("packaging/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(installer)
	for _, required := range []string{
		"FSAGENT_SIGNING_PUBLIC_KEY", "non-loopback installs require",
		"enroll-key", "FSAGENT_REQUIRE_SIGN=$REQUIRE_SIGN",
		"FSAGENT_SIGNING_MLDSA_PUBLIC_KEY", "--mldsa-public-key", "FSAGENT_ALLOW_CLASSICAL",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("installer is missing %q", required)
		}
	}
	if strings.Contains(text, "NOPASSWD") {
		t.Fatal("installer grants passwordless sudo")
	}
}
