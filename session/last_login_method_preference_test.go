package session_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestLastLoginMethodPreferencePreservesOriginalCookieCustody(t *testing.T) {
	for _, kind := range []session.LastLoginMethodPreferenceKind{
		session.LastLoginMethodOptIn,
		session.LastLoginMethodWithdraw,
		session.LastLoginMethodClear,
	} {
		service, get, clock, _, token, key := cookieSignOutFixture(t)
		caller, err := service.Get(t.Context(), get)
		if err != nil {
			t.Fatal(err)
		}
		source, err := caller.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		policy, err := session.NewLastLoginMethodPolicy(durableLastLoginConfig())
		if err != nil {
			t.Fatal(err)
		}
		binding := preferenceBinding(t, source, kind)
		request, err := service.PrepareLastLoginMethodPreference(caller, binding, kind, policy, token, key)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := request.Bindings()
		if err != nil || spec.Binding.OperationID != binding.OperationID || spec.Binding.UserID != source.UserID || spec.Kind != kind || spec.Source != caller.Session || spec.Namespace != durableLastLoginConfig().Namespace || spec.NoticeVersion != durableLastLoginConfig().NoticeVersion {
			t.Fatal("preference lost exact source or privacy policy", err)
		}
		if request.ValidUntil() != caller.ValidUntil() || request.Validate(service, clock.now) != nil {
			t.Fatal("prepared preference did not preserve original validity")
		}
		if err := request.Validate(service, caller.ValidUntil()); !errors.Is(err, session.ErrUnauthenticated) {
			t.Fatal("admission accepted at its original exclusive deadline", err)
		}
		if _, err := json.Marshal(request); err == nil {
			t.Fatal("proof custody was implicitly serialized")
		}
	}
}

func TestLastLoginMethodPreferenceRejectsWrongScopeOrAdmission(t *testing.T) {
	for _, mode := range []string{"foreign-service", "expired", "copied-session", "wrong-user", "wrong-action", "record-target", "empty-policy", "missing-proof"} {
		t.Run(mode, func(t *testing.T) {
			service, get, clock, _, token, key := cookieSignOutFixture(t)
			caller, err := service.Get(t.Context(), get)
			if err != nil {
				t.Fatal(err)
			}
			source, err := caller.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := session.NewLastLoginMethodPolicy(durableLastLoginConfig())
			if err != nil {
				t.Fatal(err)
			}
			binding := preferenceBinding(t, source, session.LastLoginMethodWithdraw)
			switch mode {
			case "foreign-service":
				service, _, _, _, _, _ = cookieSignOutFixture(t)
			case "expired":
				clock.now = caller.ValidUntil().Add(time.Nanosecond)
			case "copied-session":
				caller.Session, err = session.NewSession(source)
				if err != nil {
					t.Fatal(err)
				}
			case "wrong-user":
				binding.UserID = "other"
				binding.ActorID = "other"
			case "wrong-action":
				binding.OperationID = preferenceBinding(t, source, session.LastLoginMethodClear).OperationID
			case "record-target":
				binding.RecordID = source.SessionID
			case "empty-policy":
				policy = session.LastLoginMethodPolicy{}
			case "missing-proof":
				token = session.CSRFToken{}
			}
			request, err := service.PrepareLastLoginMethodPreference(caller, binding, session.LastLoginMethodWithdraw, policy, token, key)
			if err == nil || !request.ValidUntil().IsZero() {
				t.Fatal("invalid caller or binding acquired preference custody", err)
			}
		})
	}
}

func preferenceBinding(t *testing.T, source session.SessionSpec, kind session.LastLoginMethodPreferenceKind) identity.CommandBinding {
	t.Helper()
	operation, ok := kind.Operation()
	if !ok || operation.Validate() != nil {
		t.Fatal("invalid operation descriptor")
	}
	binding := issueBinding(source)
	binding.OperationID = operation.OperationID
	binding.SchemaID = operation.SchemaID
	binding.SchemaVersion = operation.SchemaVersion
	binding.RecordID = ""
	return binding
}
