package reference

import (
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

func invalidPasswordSecurityKey() error {
	return identity.InvalidInputError{Field: "reference_password_security_key"}
}

// composePasswordSecurityKeyLanes builds one lane per password-first owner
// whose challenge offers "security-key": the password owner (email, or the
// verified phone when the graph's own password owner is the phone profile)
// and the separately selected username and verified-phone owners. It returns nil when no
// security-key assertion is selected and refuses a selection no lane offers.
func composePasswordSecurityKeyLanes(c StoreConfiguration, d ReferenceDependencies, password *passwordpg.SigninService, username *usernameState, phone *phoneSigninState) (*passwordpg.SecurityKeyContinuations, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.Assertion == nil {
		return nil, nil
	}
	invalid := invalidPasswordSecurityKey()
	if d.PostgreSQL == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.SecurityKeys.Completion == nil {
		return nil, invalid
	}
	p := c.PasswordSignin.Native
	if p.Coordinator.AdmissionPolicy == nil {
		return nil, invalid
	}
	keys, err := passwordSecurityKeyFlowKeys(p.FlowKeys)
	if err != nil {
		return nil, invalid
	}
	var lanes []passwordpg.SecurityKeyContinuationLane
	add := func(action string, primary *passwordpg.SigninService, native passwordpg.SigninConfig, m passwordpg.MFAChallengeConfig, phoneOrigin bool) error {
		if !slices.Contains(m.AllowedMethods, "security-key") {
			return nil
		}
		if primary == nil || requireBorrowedPasswordFlow(p, native) != nil {
			return invalid
		}
		effect := passwordpg.SecurityKeyPasswordEffect
		if phoneOrigin {
			effect = passwordpg.SecurityKeyPhonePasswordEffect
		}
		lane := passwordpg.SecurityKeyContinuationLane{Action: action, Primary: primary, IssuerURL: m.IssuerURL, Issuer: m.Issuer, Effect: effect}
		if c.Session != nil && c.Session.LastLoginMethod != nil && !phoneOrigin && action == "identity.password.signin" {
			// Durable history records each email/password security-key
			// completion; a graph whose other completions do not all record
			// is refused.
			if !passwordMFALastLoginRecords(c, "security-key") {
				return invalid
			}
			lane.LastLoginMethod = c.Session.LastLoginMethod
		}
		lanes = append(lanes, lane)
		return nil
	}
	if c.PasswordSignin.MFA != nil {
		action, phoneOrigin := "identity.password.signin", p.Phone != nil
		if phoneOrigin {
			action = "identity.phone.password-signin"
		}
		if err := add(action, password, p, *c.PasswordSignin.MFA, phoneOrigin); err != nil {
			return nil, err
		}
	}
	if c.Username != nil && c.Username.TOTP != nil {
		if username == nil {
			return nil, invalid
		}
		if err := add("identity.username.signin", username.signin, username.signinNative, c.Username.TOTP.Challenge, false); err != nil {
			return nil, err
		}
	}
	if c.PhoneSignin != nil && c.PhoneSignin.TOTP != nil {
		if phone == nil || slices.ContainsFunc(lanes, func(l passwordpg.SecurityKeyContinuationLane) bool {
			return l.Action == "identity.phone.password-signin"
		}) {
			return nil, invalid
		}
		if err := add("identity.phone.password-signin", phone.owner, phone.native, c.PhoneSignin.TOTP.Challenge, true); err != nil {
			return nil, err
		}
	}
	if len(lanes) == 0 {
		return nil, invalid
	}
	return passwordpg.NewSecurityKeyContinuations(d.PostgreSQL, passwordpg.SecurityKeyContinuationsConfig{Session: p.Session, Profile: p.Profile, CookieKeys: keys, Admission: p.Coordinator.AdmissionPolicy, MaximumDuration: c.SecurityKeys.Completion.MaximumDuration, Lanes: lanes})
}

// requireBorrowedPasswordFlow refuses a lane whose owner was not composed
// with the password owner's flow custody: every lane source borrows the
// password owner's flow keys, session storage, profile and admission policy.
func requireBorrowedPasswordFlow(password, lane passwordpg.SigninConfig) error {
	if !slices.Equal(password.FlowKeys, lane.FlowKeys) || password.Session != lane.Session || password.Profile != lane.Profile || password.Coordinator.AdmissionPolicy == nil || password.Coordinator.AdmissionPolicy != lane.Coordinator.AdmissionPolicy {
		return invalidPasswordSecurityKey()
	}
	return nil
}
