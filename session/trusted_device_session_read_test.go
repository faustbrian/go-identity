package session

import (
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

type trustedDeviceReadObservation struct{ value SessionObservation }

func (r *trustedDeviceReadObservation) ObserveSession(context.Context, SessionLookup) (SessionObservation, error) {
	return r.value, nil
}

func TestTrustedDeviceSessionGetRequiresExplicitSelectionAndCurrentAuthority(t *testing.T) {
	spec, history := trustedDeviceSessionFixture(t)
	key, err := NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewTrustedDeviceAuthentication(history)
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewSessionWithTrustedDevice(spec, device)
	if err != nil {
		t.Fatal(err)
	}
	clock := &deviceIssueClock{now: history.ValidUntil.Add(time.Second)}
	reader := &trustedDeviceReadObservation{SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}}
	config := ServiceConfig{Profile: StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []DigestKey{key}}
	credential, err := NewCredential(CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	request := GetRequest{TenantID: spec.TenantID, Credential: credential}
	selected, err := NewSelectedProfileSessionService(reader, config, []AuthenticationKind{AuthenticationTrustedDevice}, "trusted-device-password")
	if err != nil {
		t.Fatal("explicit trusted-device selection denied", err)
	}
	got, err := selected.Get(t.Context(), request)
	if err != nil || !got.Authenticated {
		t.Fatal("current trusted-device session was not readable after historical check expiry", err)
	}
	retained, _ := got.Session.Bindings()
	retainedHistory, _ := got.Session.TrustedDeviceAuthentication().Bindings()
	lifetime, err := got.Session.Lifetime(clock.now)
	if err != nil || retained.Authentication != spec.Authentication || retainedHistory != history || retained.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || got.Session.MFAAuthentication() != (MFAAuthentication{}) || lifetime.Fresh {
		t.Fatal("ordinary read changed provenance or conferred fresh MFA")
	}
	for _, methods := range [][]AuthenticationKind{{AuthenticationVerified}, {AuthenticationVerified, AuthenticationOTP, AuthenticationMagicLink}} {
		unselected, e := NewSelectedProfileSessionService(reader, config, methods, "other-profile")
		if e != nil {
			t.Fatal(e)
		}
		if got, e := unselected.Get(t.Context(), request); e != nil || got.Authenticated {
			t.Fatal("unselected trusted-device record admitted", e)
		}
	}
	legacy, err := NewSessionService(reader, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := legacy.Get(t.Context(), request); err != nil || got.Authenticated {
		t.Fatal("legacy reader implicitly selected trusted devices", err)
	}
	vector, _ := spec.Authority.Bindings()
	for name, binding := range map[string]*AuthorityBinding{"global": &vector.Global, "tenant": &vector.Tenant, "user": &vector.User, "identifier": &vector.Identifier, "credential": &vector.Credential, "family": &vector.SessionFamily, "session": &vector.Session, "authorization": &vector.Authorization, "factor": &vector.Factor.Binding} {
		t.Run(name, func(t *testing.T) {
			binding.Version++
			reader.value.Current, err = NewAuthoritySnapshot(vector)
			if err != nil {
				t.Fatal(err)
			}
			if got, e := selected.Get(t.Context(), request); e != nil || got.Authenticated {
				t.Fatal("changed current authority admitted", e)
			}
			binding.Version--
		})
	}
}
