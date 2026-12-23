package session_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

var platformIntent = [32]byte{7}

func TestPlatformAdminAdmissionChecksProfileBoundAndSynchronizer(t *testing.T) {
	f := apiKeyExpiryAdministratorFixture(t)
	caller := f.get(t)
	admission, err := f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, f.token, f.key, session.PlatformAdminMaximumAge)
	if err != nil {
		t.Fatal("original password/TOTP administrator denied", err)
	}
	tenant, actor, ok := admission.Actor()
	if !ok || tenant != f.spec.TenantID || actor != f.spec.UserID || admission.Intent() != platformIntent || !admission.ValidUntil().Equal(caller.ValidUntil()) || admission.Validate(f.service, f.clock.now) != nil {
		t.Fatal("admission lost the caller's actor, intent or deadline", tenant, actor)
	}
	spec, _ := caller.Session.Bindings()
	binding := session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}
	if admission.Caller() != caller.Session || caller.Session.CSRFState().Check(binding, admission.CSRFToken(), f.key) != nil {
		t.Fatal("native owner lost the original caller or synchronizer")
	}
	for name, prepare := range map[string]func() (session.PlatformAdminAdmission, error){
		"no intent": func() (session.PlatformAdminAdmission, error) {
			return f.service.PreparePlatformAdmin(caller, f.spec.TenantID, [32]byte{}, f.token, f.key, time.Minute)
		},
		"zero bound": func() (session.PlatformAdminAdmission, error) {
			return f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, f.token, f.key, 0)
		},
		"bound too long": func() (session.PlatformAdminAdmission, error) {
			return f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, f.token, f.key, 16*time.Minute)
		},
		"other tenant": func() (session.PlatformAdminAdmission, error) {
			return f.service.PreparePlatformAdmin(caller, "other-tenant", platformIntent, f.token, f.key, time.Minute)
		},
		"zero caller": func() (session.PlatformAdminAdmission, error) {
			return f.service.PreparePlatformAdmin(session.GetResult{}, f.spec.TenantID, platformIntent, f.token, f.key, time.Minute)
		},
	} {
		if got, err := prepare(); err == nil || got != (session.PlatformAdminAdmission{}) {
			t.Fatal("admission prepared:", name)
		}
	}
	other, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, other, f.key, time.Minute); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("a token other than the stored synchronizer admitted", err)
	}
	// A tighter deployment bound refuses a confirmation the profile accepts.
	age := f.clock.now.Sub(f.factor.VerifiedAt)
	if age <= 0 || age >= session.PlatformAdminMaximumAge {
		t.Fatal("fixture factor age", age)
	}
	if _, err := f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, f.token, f.key, age); err == nil {
		t.Fatal("confirmation at the bound admitted")
	}
	tight, err := f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, f.token, f.key, age+time.Second)
	if err != nil {
		t.Fatal("confirmation inside the bound denied", err)
	}
	// Validate keeps the bound the admission was prepared with.
	if tight.Validate(f.service, f.clock.now.Add(time.Second)) == nil {
		t.Fatal("admission validated past its bound")
	}
	f.clock.now = caller.ValidUntil()
	if admission.Validate(f.service, f.clock.now) == nil {
		t.Fatal("exclusive original deadline was renewed")
	}
	for _, value := range []session.PlatformAdminAdmission{admission, {}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, value); got != "session.PlatformAdminAdmission(redacted)" {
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
	var zero session.PlatformAdminAdmission
	if _, _, ok := zero.Actor(); ok || zero.Caller() != (session.Session{}) || zero.Intent() != ([32]byte{}) || !zero.ValidUntil().IsZero() || zero.Validate(f.service, f.clock.now) == nil {
		t.Fatal("zero admission admitted or disclosed state")
	}
}

func TestPlatformAdminAdmissionRequiresTheAdministratorWriteProfile(t *testing.T) {
	f := apiKeyExpiryAdministratorFixture(t)
	base := sessionSpec(t)
	base.Lookup = f.spec.Lookup
	var err error
	f.observed.Session, err = session.NewSession(base)
	if err != nil {
		t.Fatal(err)
	}
	f.observed.Current = base.Authority
	caller, err := f.service.Get(t.Context(), f.request)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.PreparePlatformAdmin(caller, f.spec.TenantID, platformIntent, f.token, f.key, session.PlatformAdminMaximumAge); err == nil || got != (session.PlatformAdminAdmission{}) {
		t.Fatal("password-only session admitted as a platform administrator")
	}
}
