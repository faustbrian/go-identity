package mfa_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func trustedDevicePolicyFixture(t *testing.T) (mfa.TrustedDevicePolicy, mfa.TrustedDevice, time.Time) {
	t.Helper()
	issuedAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	policy, err := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	device, err := mfa.NewTrustedDevice("AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", issuedAt.Add(30*24*time.Hour), 1)
	if err != nil {
		t.Fatal(err)
	}
	return policy, device, issuedAt
}

func TestTrustedDevicePolicyOriginalWindowBoundaries(t *testing.T) {
	policy, device, issuedAt := trustedDevicePolicyFixture(t)
	for _, test := range []struct {
		name        string
		now         time.Time
		rotationDue bool
		denied      bool
	}{
		{name: "original issuance", now: issuedAt},
		{name: "before rotation", now: issuedAt.Add(24*time.Hour - time.Nanosecond)},
		{name: "exact rotation", now: issuedAt.Add(24 * time.Hour), rotationDue: true},
		{name: "after rotation", now: issuedAt.Add(24*time.Hour + time.Nanosecond), rotationDue: true},
		{name: "before expiry", now: device.ExpiresAt.Add(-time.Nanosecond), rotationDue: true},
		{name: "exact expiry", now: device.ExpiresAt, denied: true},
		{name: "after expiry", now: device.ExpiresAt.Add(time.Nanosecond), denied: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := device
			result, err := policy.Evaluate(test.now, issuedAt, device)
			if device != before {
				t.Fatal("timing evaluation mutated original device metadata")
			}
			if test.denied {
				if !errors.Is(err, identity.ForbiddenError{}) || result != (mfa.TrustedDeviceTiming{}) {
					t.Fatal("expired original window did not deny without a result")
				}
				return
			}
			if err != nil || result.ExpiresAt != device.ExpiresAt || result.RotationDue != test.rotationDue {
				t.Fatal("original expiry or exact rotation threshold was not preserved")
			}
		})
	}
}

func TestTrustedDevicePolicyPreservesImportedSubject(t *testing.T) {
	policy, device, issuedAt := trustedDevicePolicyFixture(t)
	const imported identity.SubjectID = "Imported.User-42"
	projection, err := mfa.NewTrustedDevice(device.ID, imported, device.ExpiresAt, device.Version)
	if err != nil || projection.SubjectID != imported {
		t.Fatal("device metadata must preserve the existing directory subject exactly", err)
	}
	result, err := policy.Evaluate(issuedAt, issuedAt, projection)
	if err != nil || result.ExpiresAt != device.ExpiresAt || result.RotationDue {
		t.Fatal("existing imported subject did not retain the original timing policy", err)
	}
}

func TestTrustedDevicePolicyRejectsInvalidConfiguration(t *testing.T) {
	for _, test := range []struct {
		name             string
		ttl, rotateAfter time.Duration
	}{
		{name: "zero", ttl: 0, rotateAfter: 0},
		{name: "below ttl", ttl: 24*time.Hour - time.Nanosecond, rotateAfter: time.Hour},
		{name: "above ttl", ttl: 90*24*time.Hour + time.Nanosecond, rotateAfter: time.Hour},
		{name: "negative ttl", ttl: -time.Hour, rotateAfter: time.Hour},
		{name: "below rotation", ttl: 30 * 24 * time.Hour, rotateAfter: time.Hour - time.Nanosecond},
		{name: "above rotation", ttl: 30 * 24 * time.Hour, rotateAfter: 7*24*time.Hour + time.Nanosecond},
		{name: "negative rotation", ttl: 30 * 24 * time.Hour, rotateAfter: -time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy, err := mfa.NewTrustedDevicePolicy(test.ttl, test.rotateAfter)
			if !errors.Is(err, identity.InvalidInputError{Field: "trusted_device_policy"}) || policy != (mfa.TrustedDevicePolicy{}) {
				t.Fatal("invalid selected policy did not fail without a policy")
			}
		})
	}
}

func TestTrustedDevicePolicyAcceptsIndependentConfigurationBounds(t *testing.T) {
	_, device, issuedAt := trustedDevicePolicyFixture(t)
	for _, test := range []struct {
		name             string
		ttl, rotateAfter time.Duration
	}{
		{name: "minimums", ttl: 24 * time.Hour, rotateAfter: time.Hour},
		{name: "maximums", ttl: 90 * 24 * time.Hour, rotateAfter: 7 * 24 * time.Hour},
		{name: "expiry before rotation", ttl: 24 * time.Hour, rotateAfter: 7 * 24 * time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy, err := mfa.NewTrustedDevicePolicy(test.ttl, test.rotateAfter)
			if err != nil {
				t.Fatal("documented independent bounds rejected", err)
			}
			device.ExpiresAt = issuedAt.Add(test.ttl)
			result, err := policy.Evaluate(device.ExpiresAt.Add(-time.Nanosecond), issuedAt, device)
			if err != nil || result.ExpiresAt != device.ExpiresAt || result.RotationDue != (test.ttl > test.rotateAfter) {
				t.Fatal("configured current-original lifetime was not classified")
			}
		})
	}
}

func TestTrustedDevicePolicyRejectsMalformedOriginal(t *testing.T) {
	policy, device, issuedAt := trustedDevicePolicyFixture(t)
	now := issuedAt.Add(time.Hour)
	for _, test := range []struct {
		name   string
		change func(*mfa.TrustedDevicePolicy, *mfa.TrustedDevice, *time.Time, *time.Time)
	}{
		{name: "zero policy", change: func(p *mfa.TrustedDevicePolicy, _ *mfa.TrustedDevice, _, _ *time.Time) {
			*p = mfa.TrustedDevicePolicy{}
		}},
		{name: "zero device", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) { *d = mfa.TrustedDevice{} }},
		{name: "invalid device id", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) { d.ID = "not-an-id" }},
		{name: "empty owner", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) { d.SubjectID = "" }},
		{name: "invalid owner", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) { d.SubjectID = "invalid owner" }},
		{name: "zero version", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) { d.Version = 0 }},
		{name: "zero now", change: func(_ *mfa.TrustedDevicePolicy, _ *mfa.TrustedDevice, n, _ *time.Time) { *n = time.Time{} }},
		{name: "invalid now", change: func(_ *mfa.TrustedDevicePolicy, _ *mfa.TrustedDevice, n, _ *time.Time) {
			*n = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{name: "zero issuance", change: func(_ *mfa.TrustedDevicePolicy, _ *mfa.TrustedDevice, _, i *time.Time) { *i = time.Time{} }},
		{name: "invalid issuance", change: func(_ *mfa.TrustedDevicePolicy, _ *mfa.TrustedDevice, _, i *time.Time) {
			*i = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{name: "future issuance", change: func(_ *mfa.TrustedDevicePolicy, _ *mfa.TrustedDevice, n, i *time.Time) { *i = n.Add(time.Nanosecond) }},
		{name: "zero expiry", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) { d.ExpiresAt = time.Time{} }},
		{name: "invalid expiry", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, _ *time.Time) {
			d.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{name: "empty window", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, i *time.Time) { d.ExpiresAt = *i }},
		{name: "reversed window", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, i *time.Time) {
			d.ExpiresAt = i.Add(-time.Nanosecond)
		}},
		{name: "oversized original window", change: func(_ *mfa.TrustedDevicePolicy, d *mfa.TrustedDevice, _, i *time.Time) {
			d.ExpiresAt = i.Add(30*24*time.Hour + time.Nanosecond)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			badPolicy, badDevice, badNow, badIssuedAt := policy, device, now, issuedAt
			test.change(&badPolicy, &badDevice, &badNow, &badIssuedAt)
			result, err := badPolicy.Evaluate(badNow, badIssuedAt, badDevice)
			if err == nil || result != (mfa.TrustedDeviceTiming{}) {
				t.Fatal("invalid original timing or metadata granted a classification")
			}
		})
	}
}

func TestTrustedDevicePolicyDoesNotRestampShorterOriginalExpiry(t *testing.T) {
	policy, device, issuedAt := trustedDevicePolicyFixture(t)
	device.ExpiresAt = issuedAt.Add(48 * time.Hour)
	for _, age := range []time.Duration{time.Hour, 24 * time.Hour, 47 * time.Hour} {
		result, err := policy.Evaluate(issuedAt.Add(age), issuedAt, device)
		if err != nil || result.ExpiresAt != device.ExpiresAt || result.RotationDue != (age >= 24*time.Hour) {
			t.Fatal("lookup extended original expiry or reset rotation age")
		}
	}
	result, err := policy.Evaluate(device.ExpiresAt, issuedAt, device)
	if !errors.Is(err, identity.ForbiddenError{}) || result != (mfa.TrustedDeviceTiming{}) {
		t.Fatal("shorter authoritative original expiry was renewed")
	}
}

func TestTrustedDeviceProjectionRejectsInvalidConstruction(t *testing.T) {
	_, device, _ := trustedDevicePolicyFixture(t)
	for _, change := range []func(*mfa.TrustedDevice){
		func(d *mfa.TrustedDevice) { d.ID = "" },
		func(d *mfa.TrustedDevice) { d.ID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(d *mfa.TrustedDevice) { d.ID += "=" },
		func(d *mfa.TrustedDevice) { d.SubjectID = "" },
		func(d *mfa.TrustedDevice) { d.SubjectID = "invalid\x7fowner" },
		func(d *mfa.TrustedDevice) { d.Version = 0 },
		func(d *mfa.TrustedDevice) { d.ExpiresAt = time.Time{} },
		func(d *mfa.TrustedDevice) { d.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		bad := device
		change(&bad)
		result, err := mfa.NewTrustedDevice(bad.ID, bad.SubjectID, bad.ExpiresAt, bad.Version)
		if !errors.Is(err, identity.InvalidInputError{Field: "trusted_device"}) || result != (mfa.TrustedDevice{}) {
			t.Fatal("invalid projection construction retained partial metadata")
		}
	}
}

func TestTrustedDeviceProjectionRedactsDiagnosticsButPermitsExplicitDTO(t *testing.T) {
	_, device, _ := trustedDevicePolicyFixture(t)
	for _, value := range []any{device, &device} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			formatted := fmt.Sprintf(format, value)
			if !strings.Contains(formatted, "redacted") || strings.Contains(formatted, string(device.ID)) || strings.Contains(formatted, string(device.SubjectID)) {
				t.Fatal("direct diagnostics disclosed stable device or subject identifiers")
			}
		}
		logged := slog.AnyValue(value).Resolve().String()
		if !strings.Contains(logged, "redacted") || strings.Contains(logged, string(device.ID)) || strings.Contains(logged, string(device.SubjectID)) {
			t.Fatal("structured diagnostics disclosed stable device or subject identifiers")
		}
	}
	wire, err := json.Marshal(device)
	if err != nil {
		t.Fatal("authorized secret-free DTO encoding rejected", err)
	}
	var decoded mfa.TrustedDevice
	if err := json.Unmarshal(wire, &decoded); err != nil || decoded != device {
		t.Fatal("explicit DTO encoding changed safe metadata")
	}
}
