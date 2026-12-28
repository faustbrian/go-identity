package i18n

import (
	"context"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Every value that can carry a locale, preference, header, parameter or
// caller error formats as a fixed redacted marker under every verb, so no
// diagnostic path prints its fields.
func TestDiagnosticFormattingIsRedacted(t *testing.T) {
	secret := "secret-de-AT-value"
	value := identity.AttributeScalar{Kind: identity.AttributeString, String: secret}
	cases := []struct {
		value any
		want  string
	}{
		{Parameter{Name: secret, Value: value}, "i18n.SafeParameter(redacted)"},
		{SafeParameter{Name: secret, Value: value}, "i18n.SafeParameter(redacted)"},
		{RenderPart{Literal: secret}, "i18n.RenderPart(redacted)"},
		{RenderedMessage{Message: secret}, "i18n.RenderedMessage(redacted)"},
		{PreferenceKey{}, "i18n.PreferenceKey(redacted)"},
		{Preference{Locale: secret}, "i18n.Preference(redacted)"},
		{PreferenceCommand{Locale: secret}, "i18n.PreferenceCommand(redacted)"},
		{PreferenceOutcomeUnknownError{CommandID: identity.CommandID(secret)}, "i18n.PreferenceOutcomeUnknownError(redacted)"},
		{ResolveInput{Cookie: secret, AcceptLanguage: secret}, "i18n.ResolveInput(redacted)"},
		{ResolutionError{Cause: errors.New(secret)}, "i18n.ResolutionError(redacted)"},
		{MatchInput{Requested: []string{secret}}, "i18n.MatchInput(redacted)"},
		{PreferenceLifecycleCommand{}, "i18n.PreferenceLifecycleCommand(redacted)"},
		{PreferenceLifecycleResult{}, "i18n.PreferenceLifecycleResult(redacted)"},
	}
	for _, c := range cases {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if got := fmt.Sprintf(verb, c.value); got != c.want {
				t.Fatalf("%T %s = %q, want %q", c.value, verb, got, c.want)
			}
		}
	}
}

// Error classifications have fixed messages that never echo input.
func TestErrorClassificationMessages(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{CatalogConflictError{}, "identity.i18n: catalog conflict"},
		{MissingMessageError{}, "identity.i18n: missing message"},
		{MissingParameterError{}, "identity.i18n: invalid message parameters"},
		{RenderLimitError{}, "identity.i18n: invalid rendered size"},
		{PreferenceInputError{}, "identity.i18n: invalid preference input"},
		{PreferenceNotFoundError{}, "identity.i18n: preference absent"},
		{PreferenceConflictError{}, "identity.i18n: preference conflict"},
		{PreferenceDeniedError{}, "identity.i18n: preference denied"},
		{PreferenceUnavailableError{}, "identity.i18n: preference unavailable"},
		{PreferenceOutcomeUnknownError{Cause: context.Canceled}, "identity.i18n: preference outcome unknown"},
		{ResolutionError{Reason: MatcherFailureError{}}, "identity.i18n: resolution failed"},
		{UnknownErrorIdentityError{}, "identity.i18n: unknown typed error"},
		{MatcherFailureError{}, "identity.i18n: matcher failure"},
		{RegistryConflictError{}, "identity.i18n: registry conflict"},
	}
	for _, c := range cases {
		if got := c.err.Error(); got != c.want {
			t.Fatalf("%T.Error() = %q, want %q", c.err, got, c.want)
		}
	}
	unknown := PreferenceOutcomeUnknownError{Cause: context.DeadlineExceeded}
	if !errors.Is(unknown, context.DeadlineExceeded) {
		t.Fatal("outcome-unknown lost its cancellation cause")
	}
}
