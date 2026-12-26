package reference

import (
	"fmt"
	"io"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const oneTapReferenceField = "reference_onetap"

// OneTapConfiguration opts into native One Tap initiation and, when Completion
// is set, sign-in for existing linked accounts by default. DirectAssertion may
// separately select Signup; nil preserves existing-account behavior.
// Redirect explicitly selects
// the registered redirect-button profile instead of the default popup. Start uses the
// Reference graph's original PostgreSQL session repository, authoritative
// clock, risk evaluator and keys, capability preparation and audit retention.
// The configured provider is borrowed; keep its lifetime through StoreSet.
type OneTapConfiguration struct {
	Start      oauthpg.OneTapStartConfig
	Completion *oauthpg.OneTapCompletionConfig
	Redirect   bool
	// DirectAssertion selects the strict generic OIDC callback profile instead
	// of Google. It cannot combine with Redirect or signed hosted-domain policy.
	DirectAssertion bool
	// Signup explicitly selects first-account creation, only with direct
	// assertion completion. Nil retains existing-linked-account behavior.
	Signup *OneTapSignupConfiguration
	// Link explicitly selects the signed-in explicit link profile, only with
	// direct assertion completion: a password-signed-in user starts a flow
	// bound to their session and the callback links the provider identity to
	// them. It issues no session. Nil selects no linking. The deployment's
	// authorization policy must admit a signed-in user (SubjectUser) for
	// identity.oauth.onetap-start and identity.oauth.onetap-callback on the
	// identity.request-admission resource, their own identity.user resource
	// and the identity.anonymous-flow resource; otherwise every link start,
	// callback and recovery is Forbidden.
	Link *OneTapLinkConfiguration
	// RetainLinkHistory keeps the link grant column step (identity_onetap_oauth
	// v3) listed after Link is deselected, like the other Retain*History flags.
	RetainLinkHistory bool
}

// OneTapLinkConfiguration selects the signed-in link profile. ConfigurationID
// names this link completion's frozen configuration (1..128 ASCII). CSRFKeys
// are the graph's existing session synchronizer keys (1..4) that verify the
// signed-in browser's X-CSRF-Token; each must be one of the graph session's
// CSRFKeys, which the configuration checks at startup.
type OneTapLinkConfiguration struct {
	ConfigurationID string
	CSRFKeys        []session.CSRFKey
}

// HTTPOneTapConfiguration selects the native owner's exact Start and/or
// callback HTTP routes for the single profile selected by OneTapConfiguration.
// Neither enables generic OAuth, signup or linking. Callback needs the graph's
// existing synchronizer policy.
type HTTPOneTapConfiguration struct {
	EnableStart, EnableCallback bool
	CSRFCookie                  session.CSRFCookiePolicy
}

type oneTapState struct {
	start           *oauthpg.OneTapStartService
	complete        *oauthpg.OneTapCompletionService
	linkStart       *oauthpg.OneTapStartService
	retainLink      bool
	linkComplete    *oauthpg.OneTapLinkCompletionService
	profile         oauth.ProviderProfile
	issuance        session.PreAuthIssuerConfig
	finalCookie     session.CookiePolicy
	csrfCookie      session.CSRFCookiePolicy
	schema          string
	session         sessionpg.Config
	tenant          identity.TenantID
	audience        string
	duration        time.Duration
	redirect        bool
	directAssertion bool
	signup          bool
	http            HTTPOneTapConfiguration
}

const oneTapCallbackPath = "/v1/oauth/onetap-callback"

func validateOneTapSelection(c StoreConfiguration) error {
	invalid := identity.InvalidInputError{Field: oneTapReferenceField}
	if c.OneTap == nil {
		if c.HTTPOneTap != nil {
			return invalid
		}
		return nil
	}
	if c.OTP == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.Session == nil ||
		c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return invalid
	}
	if c.OneTap.Signup != nil && (!c.OneTap.DirectAssertion || c.OneTap.Redirect || c.OneTap.Completion == nil || c.OneTap.Signup.PolicyVersion == 0) {
		return invalid
	}
	if l := c.OneTap.Link; l != nil && (!c.OneTap.DirectAssertion || c.OneTap.Redirect || c.OneTap.Completion == nil || l.ConfigurationID == "" || len(l.CSRFKeys) == 0 || len(l.CSRFKeys) > 4 || !oneTapLinkKeysRetained(l.CSRFKeys, c.Session.CSRFKeys)) {
		return invalid
	}
	if c.HTTPOneTap != nil && c.OTP.PreAuth == nil {
		return invalid
	}
	return nil
}

func composeOneTap(c StoreConfiguration, d ReferenceDependencies, selectedSession *sessionState, evaluation risk.Evaluator) (*oneTapState, error) {
	invalid := identity.InvalidInputError{Field: oneTapReferenceField}
	if c.OneTap == nil {
		return nil, nil
	}
	if selectedSession == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	n := *c.OneTap
	if n.DirectAssertion && (n.Redirect || n.Completion != nil && n.Completion.HostedDomain != "") {
		return nil, invalid
	}
	start, execution := n.Start, c.Session.Native.Execution
	if !slices.Contains(c.PasswordSignin.Native.Origins, start.Issuance.Origin) || start.MaximumDuration > c.OTP.Timeout ||
		(c.SocialOAuth != nil && start.Schema == c.SocialOAuth.Schema) ||
		(start.Session != (sessionpg.Config{}) && start.Session != execution.Repository) ||
		(start.GlobalAuthorityID != "" && start.GlobalAuthorityID != execution.Profile.GlobalAuthorityID) ||
		(start.AuditRetentionPolicyVersion != 0 && start.AuditRetentionPolicyVersion != execution.AuditRetentionVersion) {
		return nil, invalid
	}
	policy := c.OTP.RequestKeys.Policy
	for _, selected := range []*kernel.CommandQueryPolicy{start.Coordinator.QueryPolicy, start.Coordinator.AdmissionPolicy} {
		if selected == nil || selected.PolicyVersion != policy.PolicyVersion || !sameServerAuthorization(selected.Authorization, policy.Authorization) {
			return nil, invalid
		}
	}
	start.Session, start.GlobalAuthorityID, start.AuditRetentionPolicyVersion = execution.Repository, execution.Profile.GlobalAuthorityID, execution.AuditRetentionVersion
	start.Issuance.Clock = execution.Clock
	start.CapabilityPreparation = c.PasswordSignup.Preparation
	start.Risk.Evaluation, start.Risk.Keys = evaluation, c.OTP.RiskKeys
	newStart, newCompletion := oauthpg.NewOneTapStartService, oauthpg.NewOneTapCompletionService
	if n.Redirect {
		newStart, newCompletion = oauthpg.NewOneTapRedirectStartService, oauthpg.NewOneTapRedirectCompletionService
	} else if n.DirectAssertion {
		newStart, newCompletion = oauthpg.NewAssertionOneTapStartService, oauthpg.NewAssertionOneTapCompletionService
	}
	var selectedCompletion *oauthpg.OneTapCompletionConfig
	if n.Completion != nil {
		if n.Completion.LastLoginMethod != nil {
			return nil, invalid
		}
		owned := *n.Completion
		if _, selected := oneTapLastLoginMethod(c); selected {
			lastLogin := *c.Session.LastLoginMethod
			owned.LastLoginMethod = &lastLogin
		}
		selectedCompletion = &owned
	}
	var service *oauthpg.OneTapStartService
	var complete *oauthpg.OneTapCompletionService
	var err error
	if n.Signup != nil {
		if !n.DirectAssertion || n.Redirect || selectedCompletion == nil {
			return nil, invalid
		}
		service, complete, err = composeOneTapSignup(c, d, start, *selectedCompletion)
	} else {
		service, err = newStart(d.PostgreSQL, start)
	}
	if err != nil {
		return nil, err
	}
	state := &oneTapState{start: service, complete: complete, retainLink: n.Link != nil || n.RetainLinkHistory, profile: start.Provider.Profile(), issuance: start.Issuance, signup: n.Signup != nil,
		schema: start.Schema, session: execution.Repository, tenant: start.TenantID, audience: execution.Profile.Audience, duration: start.MaximumDuration, redirect: n.Redirect, directAssertion: n.DirectAssertion}
	if selectedCompletion != nil {
		completion := *selectedCompletion
		if completion.PolicyNamespace != execution.Profile.PolicyNamespace || completion.Audience != execution.Profile.Audience ||
			!sessionIssuanceMatches(*c.Session, completion.Issuer, completion.CSRF) || !oneTapFlowKeyRetained(start.Issuance.LookupKey, completion.FlowKeys) {
			return nil, invalid
		}
		if n.Signup == nil {
			state.complete, err = newCompletion(service, completion)
			if err != nil {
				return nil, err
			}
		}
		state.finalCookie = completion.Issuer.Cookie
		if n.Link != nil {
			validation := c.Session.Native.Validation
			validation.Clock = execution.Clock
			sessions := sessionpg.SessionServiceConfig{Repository: execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation}
			state.linkStart, err = oauthpg.NewAssertionOneTapLinkStartService(d.PostgreSQL, oauthpg.OneTapLinkStartConfig{Start: start, Session: sessions, CSRFKeys: slices.Clone(n.Link.CSRFKeys)})
			if err != nil {
				return nil, err
			}
			state.linkComplete, err = oauthpg.NewAssertionOneTapLinkCompletionService(state.linkStart, oauthpg.OneTapLinkCompletionConfig{ConfigurationID: n.Link.ConfigurationID, FlowKeys: completion.FlowKeys})
			if err != nil {
				return nil, err
			}
		}
	}
	if c.HTTPOneTap != nil {
		h := *c.HTTPOneTap
		if (!h.EnableStart && !h.EnableCallback) || c.HTTPRate == nil || c.HTTPPreAuth == nil || c.HTTPPreAuth.Device == nil ||
			start.Issuance.Origin != c.OTP.PreAuth.Origin || (h.EnableCallback && state.complete == nil) {
			return nil, invalid
		}
		if n.Redirect {
			if start.Issuance.CallbackURL != start.Issuance.Origin+oneTapCallbackPath {
				return nil, invalid
			}
		} else {
			flow, e := start.Issuance.Cookie.DeletionAttributes()
			original, o := c.OTP.PreAuth.Cookie.DeletionAttributes()
			if e != nil || o != nil || flow.String() != original.String() {
				return nil, invalid
			}
		}
		if h.EnableCallback {
			if _, err := h.CSRFCookie.DeletionAttributes(); err != nil {
				return nil, invalid
			}
		}
		state.http, state.csrfCookie = h, h.CSRFCookie
	}
	return state, nil
}

// Compare the opaque keys using their owned digest operation, not pointer
// identity. This public test vector is neither issued nor durably recorded.
func oneTapFlowKeyRetained(current session.DigestKey, retained map[uint32]session.DigestKey) bool {
	const probe = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	parsed, err := session.ParseToken(probe)
	if err != nil {
		return false
	}
	expected, err := parsed.Digest(current, "reference-onetap-flow-profile")
	if err != nil {
		return false
	}
	actual, err := parsed.Digest(retained[expected.KeyVersion], "reference-onetap-flow-profile")
	return err == nil && expected == actual
}

func (OneTapConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.OneTapConfiguration(redacted)")
}
func (OneTapConfiguration) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (OneTapConfiguration) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// oneTapLinkKeysRetained reports whether every link CSRF key is one of the
// graph session's synchronizer keys, compared by an owned digest probe.
func oneTapLinkKeysRetained(link, retained []session.CSRFKey) bool {
	probe, err := session.ParseCSRFToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	if err != nil {
		return false
	}
	binding := session.CSRFBinding{TenantID: "reference-link-key-probe", SessionID: "AQEBAQEBAQEBAQEBAQEBAQ", SessionVersion: 1}
	for _, key := range link {
		want, err := oneTapLinkKeyDigest(probe, key, binding)
		if err != nil {
			return false
		}
		found := false
		for _, candidate := range retained {
			if got, err := oneTapLinkKeyDigest(probe, candidate, binding); err == nil && got == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func oneTapLinkKeyDigest(probe session.CSRFToken, key session.CSRFKey, binding session.CSRFBinding) (session.CSRFStateSpec, error) {
	state, err := probe.Digest(key, binding)
	if err != nil {
		return session.CSRFStateSpec{}, err
	}
	return state.Bindings()
}
