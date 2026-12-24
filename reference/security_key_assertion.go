package reference

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyAssertionConfiguration selects native security-key
// second-factor assertion options for password-MFA continuations that allow
// "security-key". Native.Store and Native.Continuation must be absent: the
// graph supplies the security-key WebAuthn store and its password-primary
// continuation source, which authenticates the continuation proof, flow
// cookie, primary and directory and policy authority. Options rounds are
// budgeted by continuation attempts; HTTPMFAConfiguration selects the route.
//
// Security-key completion (assert-verify) has not shipped yet. No graph may
// select "security-key" in PasswordSignin.MFA.AllowedMethods until it does:
// a continuation could then be started but never completed with a key.
type SecurityKeyAssertionConfiguration struct {
	Native mfapg.SecurityKeyAssertionConfig
}

// Format redacts native cryptographic and policy custody.
func (SecurityKeyAssertionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyAssertionConfiguration(redacted)"))
}

// MarshalJSON denies implicit sensitive configuration export.
func (SecurityKeyAssertionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyAssertionConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyAssertionConfiguration(redacted)")
}

func composeSecurityKeyAssertion(c StoreConfiguration, d ReferenceDependencies, primary *passwordpg.SigninService) (*mfapg.SecurityKeyAssertionService, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.Assertion == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_key_assertion"}
	if d.PostgreSQL == nil || primary == nil || c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.PreAuth == nil || !slices.Contains(c.PasswordSignin.MFA.AllowedMethods, "security-key") {
		return nil, invalid
	}
	n, p, m := c.SecurityKeys.Assertion.Native, c.PasswordSignin.Native, c.PasswordSignin.MFA
	if n.Store != nil || n.Continuation != nil || p.Coordinator.AdmissionPolicy == nil {
		return nil, invalid
	}
	keys, err := passwordSecurityKeyFlowKeys(p.FlowKeys)
	if err != nil {
		return nil, invalid
	}
	source, err := newPasswordSecurityKeyContinuationSource(d.PostgreSQL, passwordSecurityKeyContinuationConfig{IssuerURL: m.IssuerURL, Primary: primary, Issuer: m.Issuer, Session: p.Session, Profile: p.Profile, CookieKeys: keys, Admission: p.Coordinator.AdmissionPolicy, MaximumDuration: n.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	store, err := webauthnpg.New(d.PostgreSQL, webauthnpg.Config{Coordinator: n.Coordinator, PolicyID: c.SecurityKeys.PolicyID, PolicyVersion: c.SecurityKeys.PolicyVersion})
	if err != nil {
		return nil, invalid
	}
	n.Store, n.Continuation = store, source
	service, err := mfapg.NewSecurityKeyAssertionService(d.PostgreSQL, n)
	if err != nil {
		return nil, invalid
	}
	return service, nil
}

// passwordSecurityKeyFlowKeys indexes the password flow's retained cookie
// digest keys by their owned version.
func passwordSecurityKeyFlowKeys(keys []session.DigestKey) (map[uint32]session.DigestKey, error) {
	if len(keys) == 0 || len(keys) > 32 {
		return nil, invalidPasswordSecurityKey()
	}
	probe, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		return nil, invalidPasswordSecurityKey()
	}
	out := make(map[uint32]session.DigestKey, len(keys))
	for _, key := range keys {
		digest, err := probe.Digest(key, "reference-security-key-flow-keys")
		if err != nil || digest.KeyVersion == 0 {
			return nil, invalidPasswordSecurityKey()
		}
		if _, dup := out[digest.KeyVersion]; dup {
			return nil, invalidPasswordSecurityKey()
		}
		out[digest.KeyVersion] = key
	}
	return out, nil
}

// MFASecurityKeyAssertion returns the selected native security-key assertion
// options workflow. It exposes no route and grants no session by itself.
// Calls require initialized graph custody and an allowed tenant.
func (f FeatureSet) MFASecurityKeyAssertion() (mfa.SecurityKeyAssertionService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_assertion"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.securityKeyAssertion == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSecurityKeyAssertion{state: s}, nil
}

type composedSecurityKeyAssertion struct{ state *storeState }

func (f composedSecurityKeyAssertion) AssertOptions(ctx context.Context, r mfa.SecurityKeyAssertOptionsRequest) (mfa.SecurityKeyAssertOptionsResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.SecurityKeyAssertOptionsResult{}, err
	}
	defer done()
	return f.state.features.securityKeyAssertion.AssertOptions(w, r)
}

var _ mfa.SecurityKeyAssertionService = composedSecurityKeyAssertion{}
