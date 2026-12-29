package mfapostgres

import (
	"slices"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// continuationOriginSteps declares, for every native continuation history
// step, the origin purpose that step adds to the sole origin CHECK. Steps
// that only validate an earlier expansion add nothing. This is the single
// declared list readiness derives expected origins from; it never reads the
// steps' SQL, so a format()-built CHECK is covered like a literal one.
var continuationOriginSteps = map[string]string{
	"identity_mfa_continuations":                    "identity.magic-link.consume",
	"identity_mfa_password_continuations":           "identity.password.signin",
	"identity_mfa_verification_continuations":       "identity.email.verification-signin",
	"identity_mfa_username_continuations":           "identity.username.signin",
	"identity_mfa_phone_continuations":              "identity.phone.password-signin",
	"identity_mfa_passkey_continuations":            "identity.passkey.signin-verify",
	"identity_mfa_phone_otp_continuations_expand":   "identity.phone.signin",
	"identity_mfa_phone_otp_continuations_validate": "",
	"identity_mfa_oauth_continuations_expand":       "identity.oauth.callback",
	"identity_mfa_oauth_continuations_validate":     "",
}

// ContinuationOriginPurposes returns, sorted and without duplicates, the
// origin purposes the selected continuation history steps declare. A step
// that changes the origin CHECK but is not a declared native continuation
// step fails closed with ok false, so readiness never guesses an origin set
// from SQL. Steps that do not touch the origin CHECK are ignored.
func ContinuationOriginPurposes(history []migrations.Migration) ([]string, bool) {
	var purposes []string
	for _, step := range history {
		purpose, declared := continuationOriginSteps[step.Name()]
		if !declared {
			if strings.Contains(step.UpSQL(), "continuations_origin_purpose") {
				return nil, false
			}
			continue
		}
		if purpose != "" && !slices.Contains(purposes, purpose) {
			purposes = append(purposes, purpose)
		}
	}
	slices.Sort(purposes)
	return purposes, true
}
