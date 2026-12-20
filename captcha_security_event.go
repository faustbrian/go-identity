package identity

import (
	"time"

	"github.com/faustbrian/go-audit"
)

// CAPTCHA denial actions describe classified verification facts, not a
// successful issuance or proof of a durable native replay decision. Those
// retain native owners.
const (
	SecurityCaptchaReject          SecurityAction = "identity.captcha.reject"
	SecurityCaptchaBindingMismatch SecurityAction = "identity.captcha.detect_binding_mismatch"
	SecurityCaptchaReplay          SecurityAction = "identity.captcha.detect_replay"
)

// CAPTCHA provider kinds contain no endpoint, site, token or account identity.
const (
	SecurityProviderTurnstile  SecurityProviderKind = "turnstile"
	SecurityProviderRecaptcha  SecurityProviderKind = "recaptcha"
	SecurityProviderHCaptcha   SecurityProviderKind = "hcaptcha"
	SecurityProviderCaptchaFox SecurityProviderKind = "captchafox"
)

// These profile IDs identify the four selected immutable verification contracts.
// SecurityProvider.Version is the positive audit-profile revision (currently 1),
// not the vendor's differently shaped API version or secret/configuration key.
const (
	SecurityCaptchaTurnstileFree        SecurityProviderProfile = "captcha.turnstile.siteverify.v0.free.v1"
	SecurityCaptchaRecaptchaStandard    SecurityProviderProfile = "captcha.recaptcha.classic_siteverify.v3.standard.v1"
	SecurityCaptchaHCaptchaPublisherPro SecurityProviderProfile = "captcha.hcaptcha.siteverify.publisher_pro.v1"
	SecurityCaptchaCaptchaFoxFree       SecurityProviderProfile = "captcha.captchafox.siteverify.free.v1"
)

func validCaptchaSecurityInput(i SecurityEventInput) bool {
	if i.OccurredAt.IsZero() || i.OccurredAt.Location() != time.UTC || !securityOpaqueID(string(i.TenantID)) || !securityCommandID(i.CommandID) || !securityCommandID(i.CorrelationID) ||
		i.CausationID != "" && !securityOpaqueID(string(i.CausationID)) || !securityOpaqueID(i.PolicyID) || i.PolicyVersion == 0 || !securityActor(i.Actor, 0) || i.Actor.DelegatedBy != nil {
		return false
	}
	switch i.Subject {
	case SecurityAuthenticationAttempt:
		if _, err := ParsePreAuthTransactionID(i.SubjectID); err != nil {
			return false
		}
	case SecurityUser:
		if !securityOpaqueID(i.SubjectID) {
			return false
		}
	default:
		return false
	}
	p := i.Provider
	if p.Version != 1 {
		return false
	}
	switch p.Kind {
	case SecurityProviderTurnstile:
		if p.Profile != SecurityCaptchaTurnstileFree {
			return false
		}
	case SecurityProviderRecaptcha:
		if p.Profile != SecurityCaptchaRecaptchaStandard {
			return false
		}
	case SecurityProviderHCaptcha:
		if p.Profile != SecurityCaptchaHCaptchaPublisherPro {
			return false
		}
	case SecurityProviderCaptchaFox:
		if p.Profile != SecurityCaptchaCaptchaFoxFree {
			return false
		}
	case SecurityProviderHIBP:
		return false
	default:
		return false
	}
	if p.Result == SecurityProviderBindingMismatch {
		return i.Action == SecurityCaptchaBindingMismatch && i.Outcome == audit.OutcomeDenied && i.Reason == SecurityProviderDenied
	}
	if p.Result == SecurityProviderReplayed {
		return i.Action == SecurityCaptchaReplay && i.Outcome == audit.OutcomeDenied && i.Reason == SecurityReplayed
	}
	if i.Action != SecurityCaptchaReject {
		return false
	}
	switch p.Result {
	case SecurityProviderAccepted:
		return i.Outcome == audit.OutcomeDenied && (i.Reason == SecurityRiskDenied || i.Reason == SecurityExpired)
	case SecurityProviderResultDenied:
		return i.Outcome == audit.OutcomeDenied && i.Reason == SecurityProviderDenied
	case SecurityProviderThrottled:
		return i.Outcome == audit.OutcomeDenied && i.Reason == SecurityRateLimited
	case SecurityProviderResultTimeout:
		return i.Outcome == audit.OutcomeFailed && i.Reason == SecurityTimeout
	case SecurityProviderResultUnavailable:
		return i.Outcome == audit.OutcomeFailed && (i.Reason == SecurityProviderUnavailable || i.Reason == SecurityCancelled)
	case SecurityProviderMalformed, SecurityProviderAmbiguous:
		return i.Outcome == audit.OutcomeFailed && i.Reason == SecurityProviderUnavailable
	case SecurityProviderBindingMismatch, SecurityProviderReplayed:
		return false
	default:
		return false
	}
}
