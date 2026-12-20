package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// OTPMetadataService explicitly selects single-factor OTP bearer authentication
// for self-owned safe Get/List metadata only. It accepts neither password nor
// CSRF-bearing browser custody, organization ownership or fresh-action proof.
// Each call authenticates current original native OTP authority, authorizes the
// current self/configuration and preserves its exclusive observation deadline
// through disclosure. Cursors remain bounded positions, never authority.
// The original Service, primary pool and configured dependencies are borrowed
// and must outlive concurrent calls. No goroutines, cache or resources are owned.
type OTPMetadataService struct {
	owner    *Service
	sessions *session.SessionService
}

var _ apikey.MetadataService = (*OTPMetadataService)(nil)

// NewOTPMetadataService validates an explicit native OTP reader without IO.
// owner must be the configured native API-key service; sessionConfig must name
// its same primary session repository, deployment, policy namespace and audience.
// The original session/OTP and selected metadata paging histories must already
// be installed. Authentication.Bearer carries an actual zero-CSRF OTP bearer,
// never a browser-cookie conversion. This adapter shares the existing metadata
// queries/profiles; it cannot issue, verify, debit, mutate or reveal a key.
// Incumbent password/mutation and organization admission remain unchanged.
func NewOTPMetadataService(owner *Service, sessionConfig sessionpg.OTPSessionServiceConfig) (*OTPMetadataService, error) {
	if owner == nil || owner.config == nil || owner.pool == nil || owner.pool.Raw() == nil || owner.directory == nil || owner.organizationID != "" {
		return nil, apikey.ErrInvalid
	}
	c := owner.config()
	profile := sessionConfig.Profile
	if sessionConfig.Repository != c.Session || profile.GlobalAuthorityID != c.Profile.GlobalAuthorityID || profile.PolicyNamespace != c.Profile.PolicyNamespace || profile.Audience != c.Profile.Audience {
		return nil, apikey.ErrInvalid
	}
	sessions, err := sessionpg.NewOTPSessionService(owner.pool, sessionConfig)
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return &OTPMetadataService{owner: owner, sessions: sessions}, nil
}

// Get returns only the exact current OTP bearer's own safe key metadata. Revoked
// or expired key records retain the incumbent metadata meaning; the result is
// never verification authority. Missing and unauthorized targets both deny.
func (s *OTPMetadataService) Get(ctx context.Context, r apikey.GetRequest) (out apikey.GetResult, err error) {
	if ctx == nil || s == nil || s.owner == nil || s.sessions == nil || r.Validate() != nil {
		return out, apikey.ErrInvalid
	}
	if r.OrganizationID != "" {
		return out, apikey.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, s.owner.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = apikey.GetResult{}, identity.UnavailableError{}
		}
	}()
	observed, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	selected, user, err := s.owner.metadataOwnerForSession(bounded, r.Authentication, "", observed)
	if err != nil {
		return out, err
	}
	out, err = selected.getMetadata(bounded, r, user, user)
	if err != nil {
		return apikey.GetResult{}, err
	}
	if err := s.checkOriginal(bounded, observed); err != nil {
		return apikey.GetResult{}, err
	}
	return out, nil
}

// List returns the existing stable bounded self-key page and configuration-bound
// cursor. Each page reauthenticates and authorizes independently; a retained
// cursor cannot disclose metadata after source authority or permission is lost.
func (s *OTPMetadataService) List(ctx context.Context, r apikey.ListRequest) (out apikey.ListResult, err error) {
	if ctx == nil || s == nil || s.owner == nil || s.sessions == nil || r.Validate() != nil {
		return out, apikey.ErrInvalid
	}
	if r.OrganizationID != "" {
		return out, apikey.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, s.owner.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = apikey.ListResult{}, identity.UnavailableError{}
		}
	}()
	observed, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	selected, user, err := s.owner.metadataOwnerForSession(bounded, r.Authentication, "", observed)
	if err != nil {
		return out, err
	}
	out, err = selected.listMetadata(bounded, r, user, user)
	if err != nil {
		return apikey.ListResult{}, err
	}
	if err := s.checkOriginal(bounded, observed); err != nil {
		return apikey.ListResult{}, err
	}
	return out, nil
}

func (s *OTPMetadataService) authenticate(ctx context.Context, a apikey.Authentication) (session.GetResult, error) {
	token, err := session.ParseToken(a.Bearer.Token())
	if err != nil {
		return session.GetResult{}, apikey.ErrDenied
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		return session.GetResult{}, apikey.ErrDenied
	}
	observed, err := s.sessions.Get(ctx, session.GetRequest{TenantID: a.TenantID, Credential: credential})
	if err != nil {
		return session.GetResult{}, nativeError(ctx, err)
	}
	if !observed.Authenticated || observed.Session.CSRFState() != (session.CSRFState{}) {
		return session.GetResult{}, apikey.ErrDenied
	}
	if err := s.checkOriginal(ctx, observed); err != nil {
		return session.GetResult{}, err
	}
	bindings, err := observed.Session.Bindings()
	if err != nil || bindings.TenantID != a.TenantID || bindings.Authentication.Kind != session.AuthenticationOTP {
		return session.GetResult{}, apikey.ErrDenied
	}
	return observed, nil
}

func (s *OTPMetadataService) checkOriginal(ctx context.Context, observed session.GetResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if observed.ValidateAt(s.owner.config().Clock.Now()) != nil {
		return apikey.ErrDenied
	}
	return nil
}

func (OTPMetadataService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("apikey.postgres.OTPMetadataService(redacted)"))
}
func (OTPMetadataService) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
