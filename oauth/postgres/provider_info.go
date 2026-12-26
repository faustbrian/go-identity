package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// ProviderInfoRequest selects one owned account. The trusted transport supplies
// the routed tenant, current cookie session and exact self-user policy context.
// This read does not require fresh authentication or a CSRF mutation proof.
type ProviderInfoRequest struct {
	TenantID identity.TenantID
	Account  identity.AccountID
	Session  auth.BearerCredential
	Caller   authorization.DecisionContext
}

func (ProviderInfoRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ProviderInfoRequest(redacted)"))
}

func (ProviderInfoRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_provider_info_request"}
}

func (r ProviderInfoRequest) MarshalText() ([]byte, error) { return r.MarshalJSON() }

// ProviderInfoResult is bounded mapped identity metadata, not token custody,
// provider authentication or refresh eligibility. TokenVersion is the exact
// current stored version; no token, provider payload or ciphertext is returned.
type ProviderInfoResult struct {
	ProviderID      string
	ProviderSubject string
	TokenVersion    uint64
}

func (r ProviderInfoRequest) validateScope() error {
	_, accountErr := identity.ParseAccountID(string(r.Account))
	if accountErr != nil || r.Caller.Validate() != nil ||
		r.Caller.Request.Tenant != authorization.TenantID(r.TenantID) ||
		r.Caller.Request.Subject.Kind != authorization.SubjectUser ||
		r.Caller.Request.Action != "identity.account.provider-info" ||
		r.Caller.Request.Resource.Type != "identity.account" ||
		r.Caller.Request.Resource.ID != authorization.ResourceID(r.Account) {
		return identity.InvalidInputError{Field: "oauth_provider_info_request"}
	}
	return nil
}

// ProviderInfo reads an existing native account and only its token-version
// metadata on the primary. It retains the original real cookie admission and
// checks current policy before reading and before disclosure. No remote IO,
// decryption, freshness requirement, session refresh or other mutation occurs.
// Missing, foreign, inactive or stale ownership denies without partial output.
func (s *LinkService) ProviderInfo(ctx context.Context, r ProviderInfoRequest) (out ProviderInfoResult, err error) {
	if ctx == nil || s == nil || s.config == nil || s.sessions == nil || s.directory == nil || s.pool == nil || r.validateScope() != nil {
		return out, identity.InvalidInputError{Field: "oauth_provider_info_request"}
	}
	c := s.config()
	if c.Coordinator.AdmissionPolicy == nil || c.Coordinator.AdmissionPolicy.Authorization == nil || c.Session.Validation.Clock == nil || !rpSchemaName(c.Schema) {
		return out, identity.InvalidInputError{Field: "oauth_provider_info_configuration"}
	}
	ctx, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = ProviderInfoResult{}, identity.UnavailableError{}
		}
	}()
	if err := identity.CallerCause(ctx); err != nil {
		return out, err
	}
	if r.Caller.PolicyRevision != authorization.Revision(c.Coordinator.AdmissionPolicy.PolicyVersion) {
		return out, identity.ForbiddenError{}
	}
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	observed, err := s.sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return out, cause
		}
		if errors.Is(err, session.ErrUnavailable) {
			return out, identity.UnavailableError{}
		}
		return out, identity.ForbiddenError{}
	}
	bindings, err := observed.Session.Bindings()
	if err != nil || bindings.TenantID != r.TenantID || bindings.UserID != identity.UserID(r.Caller.Request.Subject.ID) ||
		bindings.Authentication.Kind == session.AuthenticationAnonymous || !s.ownsSessionBearer(r.TenantID, r.Session, observed.Session) {
		return out, identity.ForbiddenError{}
	}
	if err := s.authorizeProviderInfo(ctx, r.Caller, observed, c.Session.Validation.Clock.Now()); err != nil {
		return out, err
	}
	account, err := s.directory.GetOwnedProviderAccount(ctx, r.TenantID, bindings.UserID, r.Account)
	if err != nil {
		return out, err
	}
	// http/oauth's provider-info projection bounds provider IDs to 64 bytes,
	// narrower than the directory's bound. Never truncate provider identity.
	if len(account.Account.Provider) > 64 || account.Account.Validate(r.TenantID, bindings.UserID) != nil {
		return out, identity.UnavailableError{}
	}
	var rawVersion string
	var readAt time.Time
	row := s.pool.Raw().QueryRow(ctx, providerInfoMetadataSQL(c.Schema), providerInfoMetadataArgs(account)...)
	if err := row.Scan(&rawVersion, &readAt); err != nil {
		return out, providerInfoReadError(ctx, err)
	}
	version, err := parseProviderInfoTokenVersion(rawVersion)
	if err != nil {
		return out, err
	}
	if err := s.authorizeProviderInfo(ctx, r.Caller, observed, readAt.UTC()); err != nil {
		return out, err
	}
	if observed.ValidateAt(c.Session.Validation.Clock.Now()) != nil {
		return out, identity.ForbiddenError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return out, err
	}
	return ProviderInfoResult{ProviderID: account.Account.Provider, ProviderSubject: account.Account.Subject, TokenVersion: version}, nil
}

func (s *LinkService) authorizeProviderInfo(ctx context.Context, caller authorization.DecisionContext, observed session.GetResult, now time.Time) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	// now is database time, while the session was accepted on the session
	// service's clock: revalidate it there and judge it across clocks here.
	if observed.Validate() != nil {
		return identity.ForbiddenError{}
	}
	if _, err := observed.Session.LifetimeAcross(now); err != nil {
		return identity.ForbiddenError{}
	}
	caller = caller.Clone()
	caller.Request.Environment.Time = now
	decision, err := s.config().Coordinator.AdmissionPolicy.Authorization.Decide(ctx, caller)
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	if err != nil || decision.Outcome != authorization.Allow || decision.Revision != caller.PolicyRevision {
		return identity.ForbiddenError{}
	}
	return nil
}

func providerInfoMetadataArgs(p kernel.ProviderAccountAdmission) []any {
	a, c := p.Account, p.Credential
	return []any{string(a.TenantID), string(a.UserID), string(a.ID), a.Provider, a.Issuer, a.Subject,
		strconv.FormatUint(a.Version, 10), strconv.FormatUint(p.SocialLinkVersion, 10), string(c.Credential.ID),
		strconv.FormatUint(c.Credential.Version, 10), strconv.FormatUint(c.UserAuthorityVersion, 10),
		strconv.FormatUint(c.IdentifierAuthorityVersion, 10), strconv.FormatUint(c.CredentialAuthorityVersion, 10)}
}

func providerInfoMetadataSQL(schema string) string {
	return `SELECT v.version::text,clock_timestamp() FROM ` + rpQuotedSchema(schema) + `.token_sets v
 JOIN identity.accounts a ON a.tenant_id=v.tenant_id AND a.user_id=v.user_id AND a.account_id=v.account_id
 JOIN identity.users u ON u.tenant_id=a.tenant_id AND u.user_id=a.user_id
 JOIN identity.account_credentials m ON m.tenant_id=a.tenant_id AND m.user_id=a.user_id AND m.account_id=a.account_id AND m.credential_id=$9
 JOIN identity.credential_references c ON c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.credential_id
 WHERE v.tenant_id=$1 AND v.user_id=$2 AND v.account_id=$3 AND v.provider_id=$4 AND v.issuer=$5
 AND v.account_version=$7::numeric AND v.social_link_version=$8::numeric AND v.social_connection_version=v.version AND v.token_ciphertext IS NOT NULL
 AND a.provider=$4 AND a.issuer=$5 AND a.subject=$6 AND a.version=$7::numeric AND a.social_link_version=$8::numeric AND a.linked
 AND u.status='active' AND u.authority_version=$11::numeric AND u.identifier_version=$12::numeric AND u.credential_version=$13::numeric
 AND c.kind=3 AND c.owner='identity/oauth' AND c.version=$10::numeric AND c.enabled AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())`
}

func parseProviderInfoTokenVersion(raw string) (uint64, error) {
	version, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != raw {
		return 0, identity.UnavailableError{}
	}
	return version, nil
}

func providerInfoReadError(ctx context.Context, err error) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	return identity.UnavailableError{}
}
