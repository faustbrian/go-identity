package session_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

var roleSetIntent = [32]byte{9}

func TestAdminRoleSetAdmissionChecksTheStoredSynchronizer(t *testing.T) {
	f := apiKeyExpiryAdministratorFixture(t)
	caller := f.get(t)
	admission, err := f.service.PrepareAdminRoleSet(caller, f.spec.TenantID, roleSetIntent, f.token, f.key)
	if err != nil {
		t.Fatal("original password/TOTP administrator denied", err)
	}
	if admission.Intent() != roleSetIntent {
		t.Fatal("admission lost its request intent")
	}
	if _, err := f.service.PrepareAdminRoleSet(caller, f.spec.TenantID, [32]byte{}, f.token, f.key); err == nil {
		t.Fatal("admission prepared without a request intent")
	}
	tenant, actor, ok := admission.Actor()
	if !ok || tenant != f.spec.TenantID || actor != f.spec.UserID || !admission.ValidUntil().Equal(caller.ValidUntil()) || admission.Validate(f.service, f.clock.now) != nil {
		t.Fatal("admission lost the caller's actor, tenant or deadline", tenant, actor)
	}
	spec, _ := caller.Session.Bindings()
	binding := session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}
	if admission.Caller() != caller.Session || caller.Session.CSRFState().Check(binding, admission.CSRFToken(), f.key) != nil {
		t.Fatal("native owner lost the original caller or synchronizer")
	}
	other, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.PrepareAdminRoleSet(caller, f.spec.TenantID, roleSetIntent, other, f.key); !errors.Is(err, session.ErrCSRFDenied) || got != (session.AdminRoleSetAdmission{}) {
		t.Fatal("a token other than the stored synchronizer admitted", err)
	}
	otherKey, err := session.NewCSRFKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.PrepareAdminRoleSet(caller, f.spec.TenantID, roleSetIntent, f.token, otherKey); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("synchronizer checked under another key", err)
	}
	if _, err := f.service.PrepareAdminRoleSet(caller, "other-tenant", roleSetIntent, f.token, f.key); err == nil {
		t.Fatal("admission prepared for another tenant")
	}
	foreign, err := session.NewSessionService(f.reader, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if admission.Validate(foreign, f.clock.now) == nil {
		t.Fatal("foreign service adopted administrator custody")
	}
	if _, err := foreign.PrepareAdminRoleSet(caller, f.spec.TenantID, roleSetIntent, f.token, f.key); err == nil {
		t.Fatal("foreign service prepared another service's caller")
	}
	f.clock.now = caller.ValidUntil()
	if admission.Validate(f.service, f.clock.now) == nil {
		t.Fatal("exclusive original deadline was renewed")
	}
	for _, value := range []session.AdminRoleSetAdmission{admission, {}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, value); got != "session.AdminRoleSetAdmission(redacted)" {
				t.Fatal("format exposed administrator custody")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("custody serialized as JSON", err)
		}
		if _, err := value.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("custody serialized as text", err)
		}
	}
	var zero session.AdminRoleSetAdmission
	if _, _, ok := zero.Actor(); ok || zero.Caller() != (session.Session{}) || zero.Intent() != ([32]byte{}) || !zero.ValidUntil().IsZero() || zero.Validate(f.service, f.clock.now) == nil {
		t.Fatal("zero admission admitted or disclosed state")
	}
	if _, err := f.service.PrepareAdminRoleSet(session.GetResult{}, f.spec.TenantID, roleSetIntent, f.token, f.key); err == nil {
		t.Fatal("zero caller admitted")
	}
}

func TestAdminRoleSetAdmissionRequiresTheAdministratorWriteProfile(t *testing.T) {
	for _, mode := range []string{"password only", "stale factor"} {
		t.Run(mode, func(t *testing.T) {
			f := apiKeyExpiryAdministratorFixture(t)
			switch mode {
			case "password only":
				base := sessionSpec(t)
				base.Lookup = f.spec.Lookup
				var err error
				f.observed.Session, err = session.NewSession(base)
				if err != nil {
					t.Fatal(err)
				}
				f.observed.Current = base.Authority
			case "stale factor":
				f.clock.now = f.factor.VerifiedAt.Add(15 * time.Minute)
				f.observed.ReadStartedAt, f.observed.ValidUntil = f.clock.now, f.clock.now.Add(20*time.Second)
			}
			caller, err := f.service.Get(t.Context(), f.request)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := f.service.PrepareAdminRoleSet(caller, identity.TenantID(f.spec.TenantID), roleSetIntent, f.token, f.key); err == nil || got != (session.AdminRoleSetAdmission{}) {
				t.Fatal("administrator write profile not enforced", mode)
			}
		})
	}
}
