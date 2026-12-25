package postgres

import (
	"context"
	"slices"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
)

// NewMFAEnrollmentIssuerWithPreferredLocale explicitly selects saved-language
// policy for authenticated pending enrollment. Preferred receives only the
// original authenticated tenant, user and bearer, after native MFA admission
// and risk and before generation starts. It must honor ctx and support concurrent
// calls. Exact configured locales are eligible; blank or unsupported preferences
// retain the configured order. Errors and panics become redacted ErrUnavailable;
// caller cancellation wins. Nil preferred or noncanonical configured locales
// return ErrInvalidConfiguration. Construction performs no IO or generation.
//
// Call PrepareEnrollmentGeneration instead of Generate or GenerateEnrollmentSend,
// which fail closed on this issuer. Original configuration, intent and checkpoint
// bytes are unchanged: Restore never reads preferences. This constructor does
// not select active-action, factor-replacement or login issuance.
func NewMFAEnrollmentIssuerWithPreferredLocale(c MFAEnrollmentIssuerConfig, preferred func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error)) (*MFAEnrollmentIssuer, error) {
	if preferred == nil || validateMFAPreferredLocales(c.LocaleChain) != nil {
		return nil, ErrInvalidConfiguration
	}
	issuer, err := NewMFAEnrollmentIssuer(c)
	if err != nil {
		return nil, err
	}
	issuer.preferredLocale = preferred
	return issuer, nil
}

func validateMFAPreferredLocales(locales []string) error {
	if len(locales) == 0 || len(locales) > 8 {
		return ErrInvalidConfiguration
	}
	for _, locale := range locales {
		canonical, err := i18n.CanonicalLocale(locale)
		if err != nil || string(canonical) != locale {
			return ErrInvalidConfiguration
		}
	}
	return nil
}

// PrepareEnrollmentGeneration freezes code-free generation for this exact
// original pending-enrollment command and input. The native MFA owner must call
// it only after admission and risk, before starting coordinator generation. It
// authenticates original binding, recipient, authority and bearer and validates
// every configured locale's code template on the original email/SMS channel
// before any entropy. It grants no live authority or Work admission.
//
// The returned concurrent-safe closure owns immutable decoded input and locale
// selection, never rereads preferences, and must be called only after the sole
// coordinator acknowledges generation. Retained or uncertain output must use
// RestoreEnrollmentSend, never regeneration. Dependencies remain borrowed and
// immutable. Nil context, invalid original or non-enrollment profile denies;
// failed preparation returns no closure. Ordinary issuers retain default order.
func (s *MFAEnrollmentIssuer) PrepareEnrollmentGeneration(ctx context.Context, root identity.Command, inputWire []byte) (generate func(context.Context, uint64) ([]byte, error), err error) {
	input, err := s.restoreEnrollmentInput(root, inputWire)
	if err != nil {
		return nil, err
	}
	record, _, err := s.original(ctx, root, input, 1)
	if err != nil {
		return nil, err
	}
	if s.active || s.store.session != nil && s.store.session.otpReplacement {
		return nil, ErrInvalidCommand
	}
	return s.prepareMFAGeneration(ctx, root, input, record)
}

// Both public entries authenticate their own original profile before sharing
// template validation and invocation-local language selection. No profile or
// retained configuration is substituted by this display policy.
func (s *MFAEnrollmentIssuer) prepareMFAGeneration(ctx context.Context, root identity.Command, input MFAEnrollmentSendInput, record sendRequestRecord) (generate func(context.Context, uint64) ([]byte, error), err error) {
	for _, locale := range s.store.send.locales {
		if _, err := s.store.sendConfigurationForLocales(ctx, record, []string{locale}); err != nil {
			return nil, err
		}
	}
	preparer := s.store.send.preparer
	defer func() {
		if recover() != nil {
			generate, err = nil, ErrUnavailable
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			generate, err = nil, cause
		}
	}()
	if s.preferredLocale != nil {
		spec, _ := root.Feature()
		bearer, ok := root.SessionToken()
		if !ok {
			return nil, ErrInvalidCommand
		}
		preferred, err := s.preferredLocale(ctx, spec.Binding.TenantID, spec.Binding.UserID, bearer)
		if err != nil {
			return nil, ErrUnavailable
		}
		selected := slices.Index(s.store.send.locales, preferred)
		if selected > 0 {
			locales := slices.Clone(s.store.send.locales)
			copy(locales[1:selected+1], s.store.send.locales[:selected])
			locales[0] = s.store.send.locales[selected]
			preparer, err = otp.NewSendPreparer(otp.SendPreparationConfig{Policy: s.store.send.policy, Verifier: s.store.codec.verifier, Renderer: s.store.send.renderer, TemplateID: s.store.send.template, TemplateVersion: s.store.send.templateVersion, LocaleChain: locales})
			if err != nil {
				return nil, ErrInvalidConfiguration
			}
		}
	}
	return func(ctx context.Context, generation uint64) ([]byte, error) {
		record, aad, err := s.original(ctx, root, input, generation)
		if err != nil {
			return nil, err
		}
		return s.store.generatePreparedSendWithPreparer(ctx, root, record, generation, aad, preparer)
	}, nil
}
