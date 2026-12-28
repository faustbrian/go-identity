package i18n

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type registryMulti []error

func (registryMulti) Error() string     { panic("never inspect") }
func (e registryMulti) Unwrap() []error { return e }

// Resolution skips nil branches of a multi-error, refuses a typed error with
// an unstable identity, and refuses a parameter whose kind is not a closed
// scalar.
func TestRegistryResolveNilBranchesUnstableIdentityAndKinds(t *testing.T) {
	r := NewErrorRegistry()
	schema := ParameterSchema{Parameters: []ParameterSpec{{Name: "who", Kind: identity.AttributeString, Context: ParameterPlainText}}}
	if err := r.Register("identity.test.denied", "denied", schema); err != nil {
		t.Fatal(err)
	}
	if err := SealErrorRegistry(r); err != nil {
		t.Fatal(err)
	}
	valid := &registryError{identity: "identity.test.denied", params: []SafeParameter{{Name: "who", Value: identity.AttributeScalar{Kind: identity.AttributeString, String: "a"}, Context: ParameterPlainText}}}
	if id, params, ok := r.Resolve(registryMulti{nil, valid}); !ok || id != "denied" || len(params) != 1 {
		t.Fatal("typed branch behind a nil branch not resolved", id, ok)
	}
	if _, _, ok := r.Resolve(&registryError{identity: "bad identity"}); ok {
		t.Fatal("unstable identity resolved")
	}
	list := &registryError{identity: "identity.test.denied", params: []SafeParameter{{Name: "who", Value: identity.AttributeScalar{Kind: identity.AttributeStringList}, Context: ParameterPlainText}}}
	if _, _, ok := r.Resolve(list); ok {
		t.Fatal("non-scalar parameter kind resolved")
	}
}

// GetPreference returns the exact projection, refuses malformed input and a
// cancelled caller, reports the callback deadline, redacts provider failure
// and panics as unavailable.
func TestPreferencePolicyGetOutcomes(t *testing.T) {
	key := PreferenceKey{TenantID: "tenant", SubjectID: "subject"}
	stored := Preference{TenantID: "tenant", SubjectID: "subject", Locale: "fi", Version: 2, ConsentNoticeVersion: 1}
	var get func(context.Context, PreferenceKey) (Preference, error)
	store := preferenceStoreFixture{get: func(ctx context.Context, k PreferenceKey) (Preference, error) { return get(ctx, k) }}
	policy, err := NewPreferencePolicy(PreferencePolicyConfig{Store: store, Supported: []Locale{"en", "fi"}, Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	get = func(context.Context, PreferenceKey) (Preference, error) { return stored, nil }
	if got, err := policy.GetPreference(context.Background(), key); err != nil || got != stored {
		t.Fatal("exact preference not returned", got, err)
	}
	if got, err := policy.GetPreference(context.Background(), PreferenceKey{}); !errors.As(err, new(PreferenceInputError)) || got != (Preference{}) {
		t.Fatal("malformed key read", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := policy.GetPreference(cancelled, key); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled caller read", err)
	}
	get = func(ctx context.Context, _ PreferenceKey) (Preference, error) {
		<-ctx.Done()
		return stored, nil
	}
	if got, err := policy.GetPreference(context.Background(), key); !errors.Is(err, context.DeadlineExceeded) || got != (Preference{}) {
		t.Fatal("late provider result returned after the callback deadline", err)
	}
	get = func(context.Context, PreferenceKey) (Preference, error) {
		return Preference{}, errors.New("provider diagnostic")
	}
	if _, err := policy.GetPreference(context.Background(), key); !errors.As(err, new(PreferenceUnavailableError)) {
		t.Fatal("provider failure not redacted", err)
	}
	get = func(context.Context, PreferenceKey) (Preference, error) { panic("provider panic") }
	if got, err := policy.GetPreference(context.Background(), key); !errors.As(err, new(PreferenceUnavailableError)) || got != (Preference{}) {
		t.Fatal("provider panic not redacted", err)
	}
}

// panicContext panics when asked for its error, as a hostile caller context.
type panicContext struct{ context.Context }

func (panicContext) Err() error { panic("caller context diagnostic") }

// A caller context that panics before the store is invoked is recovered as
// input failure with a zero result, and the store is never called.
func TestPreferencePolicySetRecoversPreInvocationPanic(t *testing.T) {
	called := false
	store := preferenceStoreFixture{set: func(context.Context, PreferenceCommand) (Preference, error) {
		called = true
		return Preference{}, nil
	}}
	policy, err := NewPreferencePolicy(PreferencePolicyConfig{Store: store, Supported: []Locale{"en", "fi"}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := policy.SetPreference(panicContext{context.Background()}, preferenceCommandFixture(t))
	if !errors.As(err, new(PreferenceInputError)) || got != (Preference{}) || called {
		t.Fatal("pre-invocation panic not recovered as input failure", got, err, called)
	}
}
