package session_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func durableLastLoginConfig() session.LastLoginMethodPolicyConfig {
	return session.LastLoginMethodPolicyConfig{
		Namespace: "login.example", NoticeVersion: "notice-v1", Retention: time.Hour,
		Methods: []session.LoginMethodID{"password", "oidc:custom"}, DefaultMethod: "password",
	}
}

func TestLastLoginMethodPolicyRejectsUnselectedAndDisambiguatesDefault(t *testing.T) {
	for _, change := range []func(*session.LastLoginMethodPolicyConfig){
		func(c *session.LastLoginMethodPolicyConfig) { c.Namespace = "" },
		func(c *session.LastLoginMethodPolicyConfig) { c.NoticeVersion = "notice v1" },
		func(c *session.LastLoginMethodPolicyConfig) { c.Retention = 0 },
		func(c *session.LastLoginMethodPolicyConfig) { c.Retention = 366 * 24 * time.Hour },
		func(c *session.LastLoginMethodPolicyConfig) { c.Retention = 2 * time.Second / 3 },
		func(c *session.LastLoginMethodPolicyConfig) { c.Methods = nil },
		func(c *session.LastLoginMethodPolicyConfig) {
			c.Methods = []session.LoginMethodID{"password", "password"}
		},
		func(c *session.LastLoginMethodPolicyConfig) {
			c.Methods = []session.LoginMethodID{"password", "OIDC:INVALID"}
		},
		func(c *session.LastLoginMethodPolicyConfig) { c.DefaultMethod = "not-selected" },
	} {
		cfg := durableLastLoginConfig()
		change(&cfg)
		if _, err := session.NewLastLoginMethodPolicy(cfg); !errors.Is(err, session.ErrInvalidPolicy) {
			t.Fatal("invalid durable method policy selected", err)
		}
	}
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	policy, err := session.NewLastLoginMethodPolicy(durableLastLoginConfig())
	if err != nil {
		t.Fatal(err)
	}
	view, err := policy.Resolve(now, session.LastLoginMethodObservation{})
	if err != nil || view.Method != "password" || view.Observed || view.Matches("password") {
		t.Fatal("default hint manufactured a successful signin observation", err)
	}
	if _, err := policy.Observe("not-selected", now); !errors.Is(err, session.ErrLastLoginMethodUnavailable) {
		t.Fatal("unconfigured method accepted", err)
	}
	var zero session.LastLoginMethodPolicy
	if _, err := zero.Resolve(now, session.LastLoginMethodObservation{}); !errors.Is(err, session.ErrInvalidPolicy) {
		t.Fatal("zero policy supplied a default or last method", err)
	}
}

func TestLastLoginMethodPolicyRetainsExactOriginalScopeAndExpiry(t *testing.T) {
	authenticatedAt := time.Date(2026, 12, 3, 10, 0, 0, 123, time.UTC)
	cfg := durableLastLoginConfig()
	policy, err := session.NewLastLoginMethodPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Options remain caller-owned; a mutable allowlist cannot alter a live deployment.
	cfg.Methods[1] = "other"
	obs, err := policy.Observe("oidc:custom", authenticatedAt)
	if err != nil || obs.Namespace != "login.example" || obs.NoticeVersion != "notice-v1" || !obs.AuthenticatedAt.Equal(authenticatedAt) || !obs.ExpiresAt.Equal(authenticatedAt.Add(time.Hour)) {
		t.Fatal("original successful method or exclusive expiry lost", err)
	}
	got, err := policy.Resolve(authenticatedAt.Add(time.Minute), obs)
	if err != nil || !got.Observed || got.Method != "oidc:custom" || !got.Matches("oidc:custom") || got.Matches("password") {
		t.Fatal("valid observed method did not override the fallback", err)
	}
	for _, tc := range []struct {
		name   string
		at     time.Time
		change func(*session.LastLoginMethodObservation)
	}{
		{"expiry", obs.ExpiresAt, func(*session.LastLoginMethodObservation) {}},
		{"future event", authenticatedAt.Add(-time.Nanosecond), func(*session.LastLoginMethodObservation) {}},
		{"wrong scope", authenticatedAt, func(v *session.LastLoginMethodObservation) { v.Namespace = "other-origin" }},
		{"withdrawn notice", authenticatedAt, func(v *session.LastLoginMethodObservation) { v.NoticeVersion = "prior-notice" }},
		{"unselected method", authenticatedAt, func(v *session.LastLoginMethodObservation) { v.Method = "other" }},
		{"missing timestamp", authenticatedAt, func(v *session.LastLoginMethodObservation) { v.AuthenticatedAt = time.Time{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := obs
			tc.change(&candidate)
			view, err := policy.Resolve(tc.at, candidate)
			if err != nil || view.Observed || view.Matches(candidate.Method) || view.Method != "password" {
				t.Fatal("inapplicable observation became an observed method", err)
			}
		})
	}

	updated := durableLastLoginConfig()
	updated.Retention = 10 * time.Minute
	shorter, err := session.NewLastLoginMethodPolicy(updated)
	if err != nil {
		t.Fatal(err)
	}
	if view, err := shorter.Resolve(authenticatedAt.Add(updated.Retention), obs); err != nil || view.Observed {
		t.Fatal("reduced retention did not shorten existing visibility", err)
	}
	updated.Retention = 2 * time.Hour
	longer, err := session.NewLastLoginMethodPolicy(updated)
	if err != nil {
		t.Fatal(err)
	}
	if view, err := longer.Resolve(obs.ExpiresAt, obs); err != nil || view.Observed {
		t.Fatal("increased retention renewed original observation", err)
	}
}

func TestLastLoginMethodPolicyListsMethods(t *testing.T) {
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: "app", NoticeVersion: "v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "email-otp", "oidc:custom"}})
	if err != nil {
		t.Fatal(err)
	}
	got := policy.Methods()
	if len(got) != 3 || got[0] != "email-otp" || got[1] != "oidc:custom" || got[2] != "password" {
		t.Fatal("configured methods not listed in order", got)
	}
	got[0] = "mutated"
	if !policy.Allows("email-otp") || policy.Methods()[0] != "email-otp" {
		t.Fatal("caller mutation changed the policy")
	}
	if (session.LastLoginMethodPolicy{}).Methods() != nil {
		t.Fatal("zero policy listed methods")
	}
}
