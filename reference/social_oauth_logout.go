package reference

import (
	"context"
	"fmt"
	"io"
	"slices"

	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SocialOAuthLogoutConfiguration selects OAuth RP-Initiated Logout for the
// sessions the selected social Signin issues. CallbackURI is the exact
// completion route on the social origin; every provider with an end-session
// endpoint must list it in its post-logout redirect allowlist.
// FinalRedirectAllowlist bounds the page a completed logout redirects to; the
// HTTP feature uses the same list. Completion acts as the Signin ActorID.
type SocialOAuthLogoutConfiguration struct {
	CallbackURI            string
	FinalRedirectAllowlist []string
}

func (SocialOAuthLogoutConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.SocialOAuthLogoutConfiguration(redacted)")
}
func (SocialOAuthLogoutConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SocialOAuthLogoutConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// socialLogoutSessionHistory expands the shared session_revocations CHECK.
const socialLogoutSessionHistory = "identity_social_logout_session"

// oauthOwnerModule is the module that owns OAuth provider credentials, not a
// credential value.
const oauthOwnerModule = "identity/oauth"

type socialLogoutState struct {
	service       *oauthpg.LogoutService
	finals        []string
	schema        string
	sessionSchema string
}

func composeSocialLogout(c StoreConfiguration, d ReferenceDependencies) (*socialLogoutState, error) {
	n := c.SocialOAuth
	if n == nil || n.Logout == nil {
		return nil, nil
	}
	if n.Signin == nil || c.Session == nil || d.PostgreSQL == nil {
		return nil, identity.InvalidInputError{Field: "reference_social_logout"}
	}
	l, p, sessions := *n.Logout, *n.Signin, c.Session.Native.Execution
	validation := c.Session.Native.Validation
	validation.Clock = sessions.Clock
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: sessions.Profile.GlobalAuthorityID, PolicyNamespace: p.Completion.PolicyNamespace,
		Audience: p.Completion.Audience, AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: oauthOwnerModule}
	service, err := oauthpg.NewLogoutService(d.PostgreSQL, oauthpg.LogoutServiceConfig{
		Schema: n.Schema, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Origin: n.Origin, CallbackURI: l.CallbackURI,
		FinalRedirectAllowlist: l.FinalRedirectAllowlist, Providers: n.Providers,
		Session:  sessionpg.SessionServiceConfig{Repository: sessions.Repository, Profile: profile, Validation: validation},
		CSRFKeys: c.Session.CSRFKeys, Coordinator: n.Coordinator, ActorID: p.ActorID,
		MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime, AuditRetentionPolicyVersion: sessions.AuditRetentionVersion,
		IntentKey: n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
		CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
	})
	if err != nil {
		return nil, err
	}
	return &socialLogoutState{service: service, finals: slices.Clone(l.FinalRedirectAllowlist), schema: n.Schema, sessionSchema: sessions.Repository.Schema}, nil
}

// logoutHTTP adapts the native owner to the HTTP logout port. A lost commit
// acknowledgement becomes identity.UnknownCommitError, never an outcome.
type logoutHTTP struct{ owner *oauthpg.LogoutService }

var _ oauthhttp.LogoutService = logoutHTTP{}

func (l logoutHTTP) StartLogout(ctx context.Context, in oauthhttp.LogoutStartInput) (oauthhttp.LogoutResult, error) {
	result, err := l.owner.Start(ctx, oauthpg.LogoutStartRequest{TenantID: in.TenantID, ProviderID: in.ProviderID, IdempotencyKey: in.IdempotencyKey, FinalRedirect: in.FinalRedirect},
		oauthpg.LogoutBrowser{Session: in.Session, CSRF: in.CSRF, Origin: in.Origin})
	return logoutHTTPResult(result, err)
}

func (l logoutHTTP) LogoutRateSource(ctx context.Context, in oauthhttp.LogoutCompleteInput) (oauthhttp.LogoutRateSource, error) {
	source, err := l.owner.CompleteRateSource(ctx, oauthpg.LogoutCompleteRequest(in))
	return oauthhttp.LogoutRateSource(source), err
}

func (l logoutHTTP) CompleteLogout(ctx context.Context, in oauthhttp.LogoutCompleteInput) (oauthhttp.LogoutResult, error) {
	result, err := l.owner.Complete(ctx, oauthpg.LogoutCompleteRequest(in))
	return logoutHTTPResult(result, err)
}

func (l logoutHTTP) FinalRedirectAllowlist() []string { return l.owner.FinalRedirectAllowlist() }

func logoutHTTPResult(result oauthpg.LogoutResult, err error) (oauthhttp.LogoutResult, error) {
	if err != nil {
		return oauthhttp.LogoutResult{}, err
	}
	var outcome oauthhttp.LogoutOutcome
	switch result.Outcome {
	case oauthpg.LogoutUnknownReconciliation:
		return oauthhttp.LogoutResult{}, identity.UnknownCommitError{CommandID: result.Result.Binding.CommandID}
	case oauthpg.LogoutProviderRedirect:
		outcome = oauthhttp.LogoutProviderRedirect
	case oauthpg.LogoutLocalOnly:
		outcome = oauthhttp.LogoutLocalOnly
	case oauthpg.LogoutRedirect:
		outcome = oauthhttp.LogoutRedirect
	case oauthpg.LogoutProviderComplete:
		outcome = oauthhttp.LogoutProviderComplete
	case oauthpg.LogoutProviderError:
		outcome = oauthhttp.LogoutProviderError
	case oauthpg.LogoutTimeout:
		outcome = oauthhttp.LogoutTimeout
	default:
		return oauthhttp.LogoutResult{}, identity.UnavailableError{}
	}
	return oauthhttp.LogoutResult{Outcome: outcome, Redirect: result.Redirect()}, nil
}

// socialLogoutMigrationCatalog appends the session revocation purpose and
// the RP logout custody table after every enterprise logout expansion.
func (s StoreSet) socialLogoutMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.socialOAuth == nil || f.socialOAuth.logout == nil {
		return catalog, nil
	}
	l := f.socialOAuth.logout
	// PreviousConstraint "" selects the sole installed known predecessor at
	// execution time, so this history has one checksum whichever enterprise
	// logouts are selected before or after it. Its guard accepts any of the
	// known name-retaining purpose constraints admitting this purpose.
	revocation, err := (sessionpg.OAuthLogoutMigrationSource{Schema: l.sessionSchema, Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	custody, err := (oauthpg.LogoutMigrationSource{Schema: l.schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog,
		migrationHistory{namespace: socialLogoutSessionHistory, history: revocation,
			owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"},
			guards: []migrationGuard{{version: 1, schema: l.sessionSchema, constraintValue: "identity.oauth.logout-start", constraints: []string{
				"session_revocations.session_revocations_purpose_check",
				"session_revocations.session_revocations_purpose_oidc_v1",
				"session_revocations." + enterpriseOIDCLogoutSessionConstraint,
				"session_revocations." + enterpriseSAMLLogoutStartConstraint,
			}}}},
		migrationHistory{namespace: "identity_social_logout", history: custody,
			owners: map[migrations.Version]ModuleID{1: "identity/oauth/postgres"},
			guards: []migrationGuard{{version: 1, schema: l.schema, tables: []string{"logout_transactions"}}}},
	), nil
}
