package postgres

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
)

func completePhoneEnrollmentLocaleTemplates(c PhoneEnrollmentIssuerConfig) bool {
	if len(c.LocaleChain) == 0 || len(c.LocaleChain) > 8 || len(c.Templates) == 0 || len(c.Templates) > 16 {
		return false
	}
	for _, locale := range c.LocaleChain {
		canonical, err := i18n.CanonicalLocale(locale)
		if err != nil || string(canonical) != locale {
			return false
		}
		if !slices.ContainsFunc(c.Templates, func(template delivery.Template) bool {
			return template.ID == c.TemplateID && template.Version == uint64(c.TemplateVersion) && template.Channel == delivery.ChannelSMS && template.Locale == locale
		}) {
			return false
		}
	}
	return true
}

// PhoneEnrollmentGeneration freezes one original invocation's code-free SMS
// preparation. It cannot change the original command, input or locale, grant
// admission or persist anything. Call Generate only after the native coordinator
// acknowledges generation. Copies share immutable values; zero denies.
type PhoneEnrollmentGeneration struct {
	read func() *phoneEnrollmentGeneration
}

type phoneEnrollmentGeneration struct {
	issuer   *PhoneEnrollmentIssuer
	root     identity.Command
	input    PhoneEnrollmentSendInput
	preparer *otp.SendPreparer
}

func (g PhoneEnrollmentGeneration) state() *phoneEnrollmentGeneration {
	if g.read == nil {
		return nil
	}
	return g.read()
}

// PrepareGeneration resolves optional locale policy after the caller's native
// admission and risk, before the coordinator starts generation. It authenticates
// original session custody without granting current authority, using no entropy
// or persistence. Preference errors/panics fail closed and remain redacted;
// caller cancellation wins. The returned invocation never rereads a preference.
func (s *PhoneEnrollmentIssuer) PrepareGeneration(ctx context.Context, root identity.Command, input PhoneEnrollmentSendInput) (generation PhoneEnrollmentGeneration, err error) {
	record, _, err := s.original(ctx, root, input, 1)
	if err != nil {
		return PhoneEnrollmentGeneration{}, err
	}
	p := s.state()
	preparer := p.store.send.preparer
	defer func() {
		if recover() != nil {
			generation, err = PhoneEnrollmentGeneration{}, ErrUnavailable
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			generation, err = PhoneEnrollmentGeneration{}, cause
		}
	}()
	if p.preferredLocale != nil {
		spec, _ := root.Feature()
		bearer, ok := root.SessionToken()
		if !ok {
			return PhoneEnrollmentGeneration{}, ErrInvalidCommand
		}
		preferred, err := p.preferredLocale(ctx, spec.Binding.TenantID, spec.Binding.UserID, bearer)
		if err != nil {
			return PhoneEnrollmentGeneration{}, ErrUnavailable
		}
		selected := slices.Index(p.store.send.locales, preferred)
		if selected > 0 {
			locales := slices.Clone(p.store.send.locales)
			copy(locales[1:selected+1], p.store.send.locales[:selected])
			locales[0] = p.store.send.locales[selected]
			if _, err := p.store.sendConfigurationForLocales(ctx, record, locales); err != nil {
				return PhoneEnrollmentGeneration{}, err
			}
			preparer, err = otp.NewSendPreparer(otp.SendPreparationConfig{Policy: p.store.send.policy, Verifier: p.store.codec.verifier, Renderer: p.store.send.renderer, TemplateID: p.store.send.template, TemplateVersion: p.store.send.templateVersion, LocaleChain: locales})
			if err != nil {
				return PhoneEnrollmentGeneration{}, ErrInvalidConfiguration
			}
		}
	}
	state := &phoneEnrollmentGeneration{issuer: s, root: root, input: input, preparer: preparer}
	return PhoneEnrollmentGeneration{read: func() *phoneEnrollmentGeneration { return state }}, nil
}

// Generate delegates to the existing sole OTP generator for the frozen original
// invocation and acknowledged generation, without reading current preferences.
// Retained or uncertain output must be restored, never regenerated.
func (g PhoneEnrollmentGeneration) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	p := g.state()
	if p == nil || p.preparer == nil {
		return nil, ErrInvalidCommand
	}
	record, aad, err := p.issuer.original(ctx, p.root, p.input, generation)
	if err != nil {
		return nil, err
	}
	return p.issuer.state().store.generatePreparedSendWithPreparer(ctx, p.root, record, generation, aad, p.preparer)
}

// Format prevents original session and preparation custody entering diagnostics.
func (PhoneEnrollmentGeneration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PhoneEnrollmentGeneration(redacted)"))
}

// MarshalJSON denies implicit generation custody export.
func (PhoneEnrollmentGeneration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText denies implicit generation custody export.
func (PhoneEnrollmentGeneration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
