package main

import (
	"net"
	"testing"
)

func TestBaselineEmailOTPUsesTheDedicatedLocalProfile(t *testing.T) {
	for _, operation := range []string{"serve", "migrate"} {
		args := []string{operation, "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn"}
		ordinary, err := parseOptions(args)
		if err != nil {
			t.Fatal(err)
		}
		selected, err := parseOptions(append(args, "--email-otp"))
		if err != nil || ordinary.emailOTP || !selected.emailOTP || migrationRequestName(selected) == migrationRequestName(ordinary) {
			t.Fatal("email OTP reused the default profile or migration request", err)
		}
		if _, err := parseOptions(append(args, "--email-otp", "--password-change")); err == nil {
			t.Fatal("combined profile selected without a qualified migration history")
		}
	}
}

func TestBaselinePasswordChangeRequiresExplicitSelection(t *testing.T) {
	for _, operation := range []string{"serve", "migrate", "exercise-change"} {
		args := []string{operation, "--local-capture", "--password-change", "--directory", "private-run"}
		if operation != "exercise-change" {
			args = append(args, "--dsn-file", "private-dsn")
		}
		if _, err := parseOptions(args); err != nil {
			t.Fatal("explicit password change profile rejected", err)
		}
	}
	if _, err := parseOptions([]string{"exercise-change", "--local-capture", "--directory", "private-run"}); err == nil {
		t.Fatal("password change exercise accepted without feature selection")
	}
}

func TestBaselineResetRequiresExplicitFeatureSelection(t *testing.T) {
	for _, operation := range []string{"serve", "migrate", "exercise-reset"} {
		args := []string{operation, "--local-capture", "--password-reset", "--directory", "private-run"}
		if operation != "exercise-reset" {
			args = append(args, "--dsn-file", "private-dsn")
		}
		if _, err := parseOptions(args); err != nil {
			t.Fatal("explicit reset profile rejected", err)
		}
	}
	if _, err := parseOptions([]string{"exercise-reset", "--local-capture", "--directory", "private-run"}); err == nil {
		t.Fatal("reset exercise accepted without explicit feature selection")
	}
}

func TestLocalCaptureRequiresExplicitLoopbackSelection(t *testing.T) {
	valid := []string{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://127.0.0.1:8443"}
	if _, err := parseOptions(valid); err != nil {
		t.Fatal("explicit local profile rejected", err)
	}
	for _, args := range [][]string{
		{"serve", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://127.0.0.1:8443"},
		{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "http://127.0.0.1:8443"},
		{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://0.0.0.0:8443"},
		{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://public.example:8443"},
		{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://user:secret@localhost:8443"},
		{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://localhost:8443/path"},
		{"serve", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--origin", "https://localhost:8443", "extra"},
	} {
		if _, err := parseOptions(args); err == nil {
			t.Fatal("unsafe or implicit profile accepted")
		}
	}
}

func FuzzLocalProfileNeverSelectsPublicListener(f *testing.F) {
	for _, seed := range []string{"https://localhost:8443", "https://127.0.0.1:8443", "https://[::1]:8443", "https://0.0.0.0:8443", "http://public.example:443", "https://localhost:8443/path", "https://user:private@localhost:8443"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, origin string) {
		o, err := parseOptions([]string{"serve", "--local-capture", "--directory", "private", "--dsn-file", "private-dsn", "--origin", origin})
		if err != nil {
			return
		}
		host, _, err := net.SplitHostPort(o.address)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			t.Fatal("selected listener is not literal loopback")
		}
	})
}
