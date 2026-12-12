package postgres

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/session"
)

func trustedDeviceRecordFixture(t testing.TB, withCSRF bool) session.Session {
	t.Helper()
	original := magicLinkRecordFixture(t, withCSRF)
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	primary, err := original.MagicLinkAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication = session.AuthenticationMetadata{
		Kind: session.AuthenticationTrustedDevice, ProofVersion: 1,
		CredentialID: "password-a", CredentialVersion: 3,
		Proof: auth.Proof{
			ID: auth.ProofID(primary.CommandID), Tenant: string(spec.TenantID), Subject: string(spec.UserID),
			Method: "password", Assurance: auth.AssuranceSingleFactor,
			Purpose: session.PasswordMFAPrimaryPurpose, Audience: spec.Audience,
			IssuedAt: primary.AuthenticatedAt, ExpiresAt: primary.ValidUntil,
		},
	}
	authority, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority.Factor = session.OptionalAuthorityBinding{
		Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7},
	}
	spec.Authority, err = session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	device, err := session.NewTrustedDeviceAuthentication(session.TrustedDeviceAuthenticationSpec{
		TenantID: spec.TenantID, UserID: spec.UserID,
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: primary.CommandID,
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1, 2, 3}, ContinuationVersion: 17,
		DeviceID: "BwcHBwcHBwcHBwcHBwcHBw", DeviceOriginCommandID: "CAgICAgICAgICAgICAgICA", DeviceVersion: 11,
		FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 13, FactorAuthorityVersion: 7,
		Remember: remember, CheckedAt: spec.IssuedAt, ValidUntil: primary.ValidUntil,
	})
	if err != nil {
		t.Fatal(err)
	}
	var result session.Session
	if withCSRF {
		result, err = session.NewSessionWithTrustedDeviceAndCSRF(spec, device, original.CSRFState())
	} else {
		result, err = session.NewSessionWithTrustedDevice(spec, device)
	}
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestTrustedDeviceStoredRecordRetainsPasswordDeviceAndLifetime(t *testing.T) {
	for _, mode := range []struct {
		name     string
		withCSRF bool
	}{{name: "without CSRF"}, {name: "with CSRF", withCSRF: true}} {
		t.Run(mode.name, func(t *testing.T) {
			original := trustedDeviceRecordFixture(t, mode.withCSRF)
			wire, expiry, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			var stored map[string]json.RawMessage
			if err := json.Unmarshal(wire, &stored); err != nil {
				t.Fatal(err)
			}
			if len(stored["TrustedDevice"]) == 0 {
				t.Fatal("durable record dropped trusted-device provenance")
			}
			wantSchema := "21"
			if mode.withCSRF {
				wantSchema = "22"
			}
			if string(stored["Schema"]) != wantSchema {
				t.Fatal("trusted-device record reused a historical authentication profile")
			}
			if _, present := stored["MFA"]; present {
				t.Fatal("historical device check was stored as fresh MFA")
			}

			// PostgreSQL jsonb reorders keys; reconstruction must retain the
			// complete projections rather than depend on the original JSON order.
			reordered, err := json.Marshal(stored)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := decodeRecord(reordered)
			if err != nil {
				t.Fatal("complete trusted-device record could not be restored", err)
			}
			wantDevice, _ := original.TrustedDeviceAuthentication().Bindings()
			gotDevice, err := restored.TrustedDeviceAuthentication().Bindings()
			if err != nil || gotDevice != wantDevice {
				t.Fatal("durable restore changed device, factor or continuation provenance", err)
			}
			wantSpec, _ := original.Bindings()
			gotSpec, err := restored.Bindings()
			if err != nil || gotSpec.Authentication != wantSpec.Authentication || gotSpec.Authentication.Kind != session.AuthenticationTrustedDevice {
				t.Fatal("durable restore changed the original password primary or authentication kind", err)
			}
			if restored.MFAAuthentication() != (session.MFAAuthentication{}) {
				t.Fatal("durable restore fabricated fresh MFA provenance")
			}
			wantCSRF, _ := original.CSRFState().Bindings()
			gotCSRF, _ := restored.CSRFState().Bindings()
			if gotCSRF != wantCSRF {
				t.Fatal("durable restore changed synchronizer state")
			}
			for _, now := range []time.Time{wantSpec.IssuedAt.Add(time.Second), wantDevice.ValidUntil.Add(time.Second)} {
				wantLifetime, err := wantSpec.Remember.Evaluate(now, wantSpec.IssuedAt, wantSpec.LastActivityAt, wantSpec.Authentication.Proof.IssuedAt)
				if err != nil {
					t.Fatal(err)
				}
				wantLifetime.Fresh = false
				gotLifetime, err := restored.Lifetime(now)
				if err != nil || gotLifetime != wantLifetime {
					t.Fatal("device history changed ordinary lifetime or conferred freshness", err)
				}
			}
			_, restoredExpiry, err := encodeRecord(restored)
			if err != nil || restoredExpiry != expiry {
				t.Fatal("durable restore changed stored expiry", err)
			}

			delete(stored, "TrustedDevice")
			incomplete, err := json.Marshal(stored)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := decodeRecord(incomplete)
			if !errors.Is(err, ErrInvalidRecord) || loaded != (session.Session{}) {
				t.Fatal("missing device projection silently degraded to an ordinary session", err)
			}
		})
	}
}

func TestTrustedDeviceStoredRecordRequiresCompleteProjection(t *testing.T) {
	wire, _, err := encodeRecord(trustedDeviceRecordFixture(t, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"TenantID", "UserID", "CommandID", "PrimaryCommandID", "ContinuationID", "ContinuationScopeDigest", "ContinuationVersion", "DeviceID", "DeviceOriginCommandID", "DeviceVersion", "FactorID", "EnrollmentVersion", "FactorAuthorityVersion", "Remember", "CheckedAt", "ValidUntil"} {
		t.Run(field, func(t *testing.T) {
			var stored, device map[string]json.RawMessage
			if err := json.Unmarshal(wire, &stored); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(stored["TrustedDevice"], &device); err != nil {
				t.Fatal(err)
			}
			delete(device, field)
			stored["TrustedDevice"], err = json.Marshal(device)
			if err != nil {
				t.Fatal(err)
			}
			incomplete, err := json.Marshal(stored)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := decodeRecord(incomplete)
			if !errors.Is(err, ErrInvalidRecord) || loaded != (session.Session{}) {
				t.Fatal("incomplete device projection accepted", err)
			}
		})
	}
}
