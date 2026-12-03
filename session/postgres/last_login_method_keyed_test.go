package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestLastLoginMethodPreferenceRequestIntentBindsExactSelfAndPrivacy(t *testing.T) {
	source := session.SessionSpec{TenantID: "tenant-a", UserID: "user-a", SessionID: "session-a", FamilyID: "family-a", Audience: "browser", Version: 1, FamilyVersion: 1,
		Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{0x35}}}
	privacy := session.LastLoginMethodPolicyBinding{Namespace: "display", NoticeVersion: "notice-v1", Retention: time.Hour}
	binding := identity.CommandBinding{PolicyID: "self", PolicyVersion: 1}
	project := func(kind session.LastLoginMethodPreferenceKind, spec session.SessionSpec, policy session.LastLoginMethodPolicyBinding, command identity.CommandBinding) []identity.FeatureField {
		t.Helper()
		intent, err := lastLoginPreferenceRequestIntent(kind, spec, policy, command)
		if err != nil {
			t.Fatal(err)
		}
		fields, valid := intent.Fields()
		if !valid {
			t.Fatal("invalid canonical intent")
		}
		return fields
	}
	want := project(session.LastLoginMethodOptIn, source, privacy, binding)
	binding.CommandID, binding.CorrelationID = "generated-command", "ephemeral-correlation"
	if got := project(session.LastLoginMethodOptIn, source, privacy, binding); !reflect.DeepEqual(got, want) {
		t.Fatal("generated command identity changed the original request intent")
	}
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodWithdraw, session.LastLoginMethodClear} {
		if reflect.DeepEqual(project(kind, source, privacy, binding), want) {
			t.Fatal("different preference action matched original intent")
		}
	}
	for _, mutate := range []func(*session.SessionSpec){
		func(s *session.SessionSpec) { s.TenantID = "tenant-b" },
		func(s *session.SessionSpec) { s.UserID = "user-b" },
		func(s *session.SessionSpec) { s.SessionID = "session-b" },
		func(s *session.SessionSpec) { s.FamilyID = "family-b" },
		func(s *session.SessionSpec) { s.Audience = "other-browser" },
		func(s *session.SessionSpec) { s.Version++ },
		func(s *session.SessionSpec) { s.FamilyVersion++ },
		func(s *session.SessionSpec) { s.Lookup.KeyVersion++ },
		func(s *session.SessionSpec) { s.Lookup.Sum[0]++ },
	} {
		changed := source
		mutate(&changed)
		if reflect.DeepEqual(project(session.LastLoginMethodOptIn, changed, privacy, binding), want) {
			t.Fatal("changed authenticated source matched original intent")
		}
	}
	for _, mutate := range []func(*session.LastLoginMethodPolicyBinding){
		func(p *session.LastLoginMethodPolicyBinding) { p.Namespace = "other-display" },
		func(p *session.LastLoginMethodPolicyBinding) { p.NoticeVersion = "notice-v2" },
		func(p *session.LastLoginMethodPolicyBinding) { p.Retention += time.Second },
	} {
		changed := privacy
		mutate(&changed)
		if reflect.DeepEqual(project(session.LastLoginMethodOptIn, source, changed, binding), want) {
			t.Fatal("changed selected privacy policy matched original intent")
		}
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.PolicyID = "other-policy" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
	} {
		changed := binding
		mutate(&changed)
		if reflect.DeepEqual(project(session.LastLoginMethodOptIn, source, privacy, changed), want) {
			t.Fatal("changed authorization policy matched original intent")
		}
	}
	if _, err := lastLoginPreferenceRequestIntent(0, source, privacy, binding); err == nil {
		t.Fatal("unknown action produced a request intent")
	}
}

func TestLastLoginMethodPreferenceCommandRejectsUnconfiguredCustody(t *testing.T) {
	if command, err := NewLastLoginMethodPreferenceCommand(nil, LastLoginMethodPreferenceCommandConfig{}); err == nil || command != nil {
		t.Fatal("unconfigured native command accepted")
	}
	for _, command := range []*LastLoginMethodPreferenceCommand{nil, {}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			result, err := command.Preference(ctx, LastLoginMethodPreferenceCommandRequest{})
			if !errors.Is(err, session.ErrInvalidInput) || result.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("unconfigured request acquired an outcome", result.Outcome, err)
			}
		}
	}
}

func TestLastLoginMethodPreferenceCommandRedactsCustody(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("preference-secret-request-key"))
	if err != nil {
		t.Fatal(err)
	}
	request := LastLoginMethodPreferenceCommandRequest{Source: session.GetRequest{TenantID: "private-tenant"}, RequestKey: key, Kind: session.LastLoginMethodOptIn}
	for _, value := range []any{request, LastLoginMethodPreferenceCommandConfig{}, LastLoginMethodPreferenceCommand{}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(format, value)
			if !strings.Contains(got, "redacted") || strings.Contains(got, "private-tenant") || strings.Contains(got, "preference-secret-request-key") {
				t.Fatal("native request diagnostics exposed custody")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("native request allowed implicit persistence", err)
		}
	}
}
