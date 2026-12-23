package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// MagicLinkConfiguration selects native request and optional consumption, not
// HTTP. Request supplies versioned issuer, intent, normalization and cookie
// custody. Risk.Evaluation and Delivery.Owner/Renderer must be zero: the graph
// injects its counted risk and encrypted delivery owners. Policies use the same
// selected authorization service/revision. This current profile shares OTP's
// pre-auth and consuming session namespace; it does not use OTP authentication.
// PreAuth optionally selects original flow issuance with Request's exact key.
// Borrowed inputs/callbacks must remain immutable/concurrency-safe during use.
type MagicLinkConfiguration struct {
	Request magicpg.RequestConfig
	Consume *magicpg.ConsumeConfig
	PreAuth *MagicLinkPreAuthConfiguration
	// TOTP explicitly selects login completion for the native MFA challenge arm.
	// It never selects an HTTP route or enrollment/trusted-device policy.
	TOTP *MagicLinkTOTPConfiguration
	// OriginalRequests retains at most sixteen explicitly selected original
	// request configurations for the native consumer's refusal-only history.
	// Consume must be selected. Profiles use the same graph authorization,
	// session, issuer, delivery and current counted-risk owners; they never
	// restore old signup/risk permission or mount another route. Keep original
	// keys and immutable borrowed inputs available while callbacks are retained.
	OriginalRequests []magicpg.RequestConfig
}

func composeMagicLink(c StoreConfiguration, d ReferenceDependencies, evaluation risk.Evaluator, captcha *magicpg.RequestCaptchaConfig) (*magicpg.RequestService, *magicpg.ConsumeService, error) {
	if c.MagicLink == nil {
		return nil, nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_magic_link"}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || d.PostgreSQL == nil || c.OTP == nil || c.Delivery == nil {
		return nil, nil, invalid
	}
	n, o := c.MagicLink.Request, c.OTP
	if len(c.MagicLink.OriginalRequests) > 16 || len(c.MagicLink.OriginalRequests) != 0 && c.MagicLink.Consume == nil {
		return nil, nil, invalid
	}
	if err := validateMagicLinkRequestProfile(n, o); err != nil {
		return nil, nil, err
	}
	for _, original := range c.MagicLink.OriginalRequests {
		if err := validateMagicLinkRequestProfile(original, o); err != nil {
			return nil, nil, err
		}
	}
	if c.MagicLink.Consume != nil && (o.Signin == nil || n.Session.Schema != o.Signin.Session.Schema || c.MagicLink.Consume.PolicyNamespace != o.Store.UserPolicyNamespace) {
		return nil, nil, invalid
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, nil, invalid
	}
	owner, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, nil, invalid
	}
	renderer, err := delivery.NewTemplateRenderer(c.Delivery.Templates)
	if err != nil {
		return nil, nil, invalid
	}
	construct := func(profile magicpg.RequestConfig) (*magicpg.RequestService, error) {
		profile.Risk.Evaluation, profile.Delivery.Owner, profile.Delivery.Renderer = evaluation, owner, renderer
		if captcha == nil {
			return magicpg.NewRequestService(d.PostgreSQL, profile, keys)
		}
		return magicpg.NewRequestServiceWithCaptcha(d.PostgreSQL, profile, keys, *captcha)
	}
	request, err := construct(n)
	if err != nil {
		return nil, nil, err
	}
	if c.MagicLink.Consume == nil {
		return request, nil, nil
	}
	consumeConfig := *c.MagicLink.Consume
	if consumeConfig.LastLoginMethod != nil || consumeConfig.LastLoginMethodID != "" {
		return nil, nil, invalid
	}
	if magicLinkLastLoginSelected(c) {
		lastLogin := *c.Session.LastLoginMethod
		consumeConfig.LastLoginMethod, consumeConfig.LastLoginMethodID = &lastLogin, MagicLinkLoginMethod
	}
	consume, err := magicpg.NewConsumeService(request, consumeConfig)
	if err != nil {
		return nil, nil, err
	}
	if len(c.MagicLink.OriginalRequests) != 0 {
		originals := make([]*magicpg.RequestService, 0, len(c.MagicLink.OriginalRequests))
		for _, profile := range c.MagicLink.OriginalRequests {
			original, err := construct(profile)
			if err != nil {
				return nil, nil, err
			}
			originals = append(originals, original)
		}
		consume, err = consume.WithOriginalRequestProfiles(originals...)
		if err != nil {
			return nil, nil, err
		}
	}
	return request, consume, nil
}

func validateMagicLinkRequestProfile(n magicpg.RequestConfig, o *OTPSendConfiguration) error {
	invalid := identity.InvalidInputError{Field: "reference_magic_link"}
	if o == nil || n.Risk.Evaluation != (risk.Evaluator{}) || n.Delivery.Owner != nil || n.Delivery.Renderer != nil || n.Session.Schema == "" || n.Session.Schema != o.Store.PreAuth.Schema || n.GlobalAuthorityID != o.Store.GlobalAuthorityID || n.MaximumDuration > o.Timeout || n.Session.MaximumDuration > o.Timeout || n.Coordinator.MaximumDuration > o.Timeout || n.Delivery.ProviderVersion != o.ProviderVersion {
		return invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy, &n.RequestKeys.Policy} {
		if policy == nil || policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return invalid
		}
	}
	return nil
}

// Format redacts issuer, envelope and policy custody.
func (MagicLinkConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.MagicLinkConfiguration(redacted)")
}

// MarshalJSON rejects implicit secret-bearing configuration export.
func (MagicLinkConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit secret-bearing configuration export.
func (MagicLinkConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
