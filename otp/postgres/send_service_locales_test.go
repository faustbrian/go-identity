package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/otp"
)

// Transport owns negotiation; this native seam receives a bounded ordered
// selection and never discovers an unauthenticated subject's saved preference.
type publicLocaleSender interface {
	SendWithLocales(context.Context, otp.SendRequest, []string) (otp.SendResult, error)
}

func TestPublicSendLocaleSelectionIsBoundedCanonicalAndInvocationOwned(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		configured, requested, want []string
		wantError                   error
	}{
		{name: "configured default", configured: []string{"en", "fi"}, want: []string{"en", "fi"}},
		{name: "negotiated order", configured: []string{"en", "fi"}, requested: []string{"fi", "en"}, want: []string{"fi", "en"}},
		{name: "selected language only", configured: []string{"en", "fi"}, requested: []string{"fi"}, want: []string{"fi"}},
		{name: "eight languages", configured: []string{"en", "fi", "de", "sv", "fr", "nb", "da", "es"}, requested: []string{"es", "da", "nb", "fr", "sv", "de", "fi", "en"}, want: []string{"es", "da", "nb", "fr", "sv", "de", "fi", "en"}},
		{name: "too many", configured: []string{"en", "fi"}, requested: []string{"en", "fi", "en", "fi", "en", "fi", "en", "fi", "en"}, wantError: ErrInvalidCommand},
		{name: "too long", configured: []string{"en"}, requested: []string{strings.Repeat("a", 36)}, wantError: ErrInvalidCommand},
		{name: "duplicate", configured: []string{"en", "fi"}, requested: []string{"fi", "fi"}, wantError: ErrInvalidCommand},
		{name: "unconfigured", configured: []string{"en", "fi"}, requested: []string{"de"}, wantError: ErrInvalidCommand},
		{name: "noncanonical request", configured: []string{"en", "fi"}, requested: []string{"FI"}, wantError: ErrInvalidCommand},
		{name: "empty entry", configured: []string{"en", "fi"}, requested: []string{""}, wantError: ErrInvalidCommand},
		{name: "noncanonical configuration", configured: []string{"FI"}, wantError: ErrInvalidConfiguration},
		{name: "duplicate configuration", configured: []string{"en", "en"}, wantError: ErrInvalidConfiguration},
		{name: "absent configuration", wantError: ErrInvalidConfiguration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configured, requested := slices.Clone(tc.configured), slices.Clone(tc.requested)
			selected, err := publicSendLocaleSelection(configured, requested)
			if tc.wantError != nil {
				if !errors.Is(err, tc.wantError) || selected != nil {
					t.Fatal("invalid selection returned owned display policy")
				}
				return
			}
			if err != nil || !slices.Equal(selected, tc.want) {
				t.Fatal("selection changed configured fallback or negotiated order", err)
			}
			configured[0] = "changed"
			if len(requested) != 0 {
				requested[0] = "changed"
			}
			if !slices.Equal(selected, tc.want) {
				t.Fatal("later caller mutation rewrote invocation language")
			}
		})
	}
}

func TestPublicSendWithLocalesRequiresNativeEntryAndRejectsAbsentOwner(t *testing.T) {
	var service *SendService
	sender, ok := any(service).(publicLocaleSender)
	if !ok {
		t.Fatal("native public Send has no per-request negotiated-locale entry")
	}
	result, err := sender.SendWithLocales(context.Background(), otp.SendRequest{}, []string{"fi"})
	if !errors.Is(err, ErrInvalidCommand) || result != (otp.SendResult{}) {
		t.Fatal("absent native owner returned authority or identifying state")
	}
}
