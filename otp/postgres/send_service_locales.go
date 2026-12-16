package postgres

import (
	"context"
	"slices"

	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// SendWithLocales selects an already-negotiated delivery language for native
// pre-auth email signin. It does not parse headers, read saved preferences or
// change authentication, request intent, expiry or enumeration-safe results.
// Send retains its existing configured-language behavior for new requests.
//
// Empty locales delegates to Send, preserving its configured fallback behavior.
// Nonempty locales must contain at most eight distinct, canonical BCP 47 tags,
// each at most 35 bytes and an
// exact entry in the configured chain. Order is preserved. Invalid request or
// selection returns a zero result and redacted ErrInvalidCommand before IO;
// noncanonical configured tags return ErrInvalidConfiguration. Callers must
// not mutate inputs during the call; this invocation copies its selection.
//
// Only the existing admitted generation uses this display policy. Retained
// prepared output and same-key retries, including a changed language or Send,
// preserve the original command and encrypted delivery without rerendering.
// Cancellation, unknown outcomes and recovery follow Send. No new journal,
// transaction, goroutine or resource is owned; concurrent calls are independent.
func (s *SendService) SendWithLocales(ctx context.Context, r otp.SendRequest, locales []string) (otp.SendResult, error) {
	if ctx == nil || s == nil || s.owner == nil || s.owner.store == nil || s.owner.store.send == nil || s.coordinator == nil || r.Validate() != nil {
		return otp.SendResult{}, ErrInvalidCommand
	}
	kind, _, _, err := r.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction || r.Channel != otp.ChannelEmail || r.Purpose != otp.PurposeSignin {
		return otp.SendResult{}, ErrInvalidCommand
	}
	store := s.owner.store
	if store.emailVerification != nil || store.emailChangeDomain != nil || store.phoneSignin != nil || store.phoneSignup != nil || store.firstPassword != nil {
		return otp.SendResult{}, ErrInvalidCommand
	}
	if len(locales) == 0 {
		return s.Send(ctx, r)
	}
	selected, err := publicSendLocaleSelection(store.send.locales, locales)
	if err != nil {
		return otp.SendResult{}, err
	}
	owner := *s.owner
	owner.requestLocales = selected
	invocation, err := s.withPublicSendLocaleOwner(&owner)
	if err != nil {
		return otp.SendResult{}, err
	}
	return invocation.Send(ctx, r)
}

func publicSendLocaleSelection(configured, requested []string) ([]string, error) {
	if len(configured) == 0 || len(configured) > 8 {
		return nil, ErrInvalidConfiguration
	}
	for i, locale := range configured {
		if !canonicalPublicSendLocale(locale) || slices.Contains(configured[:i], locale) {
			return nil, ErrInvalidConfiguration
		}
	}
	if len(requested) == 0 {
		return slices.Clone(configured), nil
	}
	if len(requested) > 8 {
		return nil, ErrInvalidCommand
	}
	for i, locale := range requested {
		if !canonicalPublicSendLocale(locale) || !slices.Contains(configured, locale) || slices.Contains(requested[:i], locale) {
			return nil, ErrInvalidCommand
		}
	}
	return slices.Clone(requested), nil
}

func canonicalPublicSendLocale(locale string) bool {
	if len(locale) == 0 || len(locale) > 35 {
		return false
	}
	canonical, err := i18n.CanonicalLocale(locale)
	return err == nil && string(canonical) == locale
}

// Invocation ownership must match the registry's exact participant pointer.
// Only the in-memory admission preparer changes; original retained configuration,
// request keys and all other native participants remain identical.
func (s *SendService) withPublicSendLocaleOwner(owner *authenticationSendContributor) (*SendService, error) {
	clone := *s
	clone.owner = owner
	clone.participants = slices.Clone(s.participants)
	for i, participant := range clone.participants {
		if participant == s.owner {
			clone.participants[i] = owner
		}
	}
	var err error
	clone.registry, err = kernel.NewContributorRegistry(clone.participants)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	clone.coordinator, err = kernel.NewCoordinatorWithRequestKeys(clone.pool, clone.registry, clone.coordinatorConfig, clone.requestKeys)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &clone, nil
}
