package session

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

func trustedDeviceSessionFixture(t *testing.T) (SessionSpec, TrustedDeviceAuthenticationSpec) {
	t.Helper()
	s, factor := passwordMFARecordFixture(t)
	f, _ := factor.Bindings()
	s.Authentication.Kind = AuthenticationTrustedDevice
	return s, TrustedDeviceAuthenticationSpec{
		TenantID: s.TenantID, UserID: s.UserID,
		CommandID: f.CommandID, PrimaryCommandID: f.PrimaryCommandID, ContinuationID: f.ContinuationID,
		ContinuationScopeDigest: f.ContinuationScopeDigest, ContinuationVersion: f.ContinuationVersion,
		DeviceID: "BwcHBwcHBwcHBwcHBwcHBw", DeviceOriginCommandID: "CAgICAgICAgICAgICAgICA", DeviceVersion: 2,
		FactorID: f.FactorID, EnrollmentVersion: f.EnrollmentVersion, FactorAuthorityVersion: f.FactorAuthorityVersion,
		Remember: f.Remember, CheckedAt: s.IssuedAt, ValidUntil: f.ValidUntil,
	}
}

func TestTrustedDeviceSessionRetainsOriginalWithoutFreshFactor(t *testing.T) {
	spec, original := trustedDeviceSessionFixture(t)
	device, err := NewTrustedDeviceAuthentication(original)
	if err != nil {
		t.Fatal("original device projection unavailable", err)
	}
	csrf, err := NewCSRFState(CSRFStateSpec{Binding: CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewSessionWithTrustedDeviceAndCSRF(spec, device, csrf)
	if err != nil {
		t.Fatal("record did not accept distinct valid device provenance", err)
	}
	got, err := record.TrustedDeviceAuthentication().Bindings()
	if err != nil || got != original || record.CSRFState() != csrf || record.MFAAuthentication() != (MFAAuthentication{}) {
		t.Fatal("device provenance was lost or confused with real factor verification", err)
	}
	lifetime, err := record.Lifetime(spec.IssuedAt.Add(time.Second))
	if err != nil || lifetime.Fresh || !lifetime.ExpiresAt.Equal(spec.IssuedAt.Add(time.Hour)) {
		t.Fatal("device use produced generic freshness or changed ordinary expiry", err)
	}
	updated, err := rebuildSession(spec, record, csrf)
	if err != nil || !sameIssuedSession(record, updated) {
		t.Fatal("record reconstruction lost trust provenance or CSRF", err)
	}
	other := original
	other.DeviceVersion++
	different, _ := NewTrustedDeviceAuthentication(other)
	second, err := NewSessionWithTrustedDeviceAndCSRF(spec, different, csrf)
	if err != nil || sameIssuedSession(record, second) {
		t.Fatal("record equality ignored a different device generation", err)
	}
	if _, err = NewSession(spec); !errors.Is(err, ErrInvalidSession) {
		t.Fatal("dropping device provenance silently built an ordinary session", err)
	}
	if _, err = json.Marshal(device); !errors.Is(err, ErrSecretSerialization) {
		t.Fatal("historical account/device identifiers serialized implicitly", err)
	}
}

func TestTrustedDeviceSessionRejectsMismatchedProvenance(t *testing.T) {
	for name, change := range map[string]func(*SessionSpec, *TrustedDeviceAuthenticationSpec){
		"foreign account": func(_ *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.UserID = "other" },
		"foreign tenant":  func(_ *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.TenantID = "other" },
		"foreign primary": func(_ *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.PrimaryCommandID = p.DeviceID },
		"final primary": func(s *SessionSpec, _ *TrustedDeviceAuthenticationSpec) {
			s.Authentication.Proof.Purpose = "session-issue"
		},
		"relabeled password": func(s *SessionSpec, _ *TrustedDeviceAuthenticationSpec) {
			s.Authentication.Kind = AuthenticationVerified
		},
		"elevated primary": func(s *SessionSpec, _ *TrustedDeviceAuthenticationSpec) {
			s.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
		},
		"stale factor":        func(_ *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.FactorAuthorityVersion++ },
		"checked after issue": func(s *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.CheckedAt = s.IssuedAt.Add(time.Second) },
		"issued at expiry": func(s *SessionSpec, p *TrustedDeviceAuthenticationSpec) {
			s.IssuedAt, s.LastActivityAt = p.ValidUntil, p.ValidUntil
		},
		"extended deadline":     func(_ *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.ValidUntil = p.ValidUntil.Add(time.Second) },
		"changed remember mode": func(_ *SessionSpec, p *TrustedDeviceAuthenticationSpec) { p.Remember.Choice = PersistentSession },
	} {
		t.Run(name, func(t *testing.T) {
			spec, original := trustedDeviceSessionFixture(t)
			change(&spec, &original)
			device, err := NewTrustedDeviceAuthentication(original)
			if err != nil {
				return
			}
			if _, err := NewSessionWithTrustedDevice(spec, device); !errors.Is(err, ErrInvalidSession) {
				t.Fatal("invalid session/device combination accepted", err)
			}
		})
	}
}
