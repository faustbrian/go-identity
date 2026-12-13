package postgres

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// DeleteExpiredCookieConfig explicitly selects the real ordinary password/TOTP
// cookie reader and one eligible synchronizer key. Its key version must match
// the original session state; no alternate key is tried. The base Service's
// session storage, password profile and lookup keys must describe that reader.
// Dependencies remain caller-owned; configuration is immutable after selection.
type DeleteExpiredCookieConfig struct {
	Sessions *session.SessionService
	CSRFKey  session.CSRFKey
}

// DeleteExpiredCookieService is the separately selected administrator-cookie
// entry. It does not broaden Service.DeleteExpired's password-bearer contract.
// It owns no pool, quota, goroutine or transaction retry. Calls reuse the base
// service's coordinator, bounded page, protected audit and original safe result.
type DeleteExpiredCookieService struct {
	native *Service
	config DeleteExpiredCookieConfig
}

// NewDeleteExpiredCookieService selects the additive cookie entry without IO.
// Use the original ordinary native password/TOTP reader, not a projection or a
// bearer-to-cookie adapter. Current primary and factor authority are rechecked
// in the exact native Work at apply and immediately before commit.
func NewDeleteExpiredCookieService(native *Service, c DeleteExpiredCookieConfig) (*DeleteExpiredCookieService, error) {
	if native == nil || native.config == nil || native.pool == nil || native.directory == nil || native.organizationID != "" || !c.Sessions.Configured() || c.CSRFKey.Version() == 0 {
		return nil, apikey.ErrInvalid
	}
	return &DeleteExpiredCookieService{native: native, config: c}, nil
}

// DeleteExpiredCookieRequest supplies one original cookie and stored
// synchronizer for an actor-derived tenant-wide batch. It never accepts an actor
// override or API-key principal. HTTP must independently enforce the original
// cookie channel, trusted origin and the shared rate.admin quota.
type DeleteExpiredCookieRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	CSRF           session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
	Cursor         string
	Limit          uint16
	CorrelationID  string
}

// Validate checks transport and bounded input shape, never admission.
func (r DeleteExpiredCookieRequest) Validate() error {
	if r.page().Validate() != nil || r.Credential.Kind() != session.CredentialCookie || r.CSRF == (session.CSRFToken{}) {
		return apikey.ErrInvalid
	}
	return nil
}

func (r DeleteExpiredCookieRequest) page() expiryPageRequest {
	return expiryPageRequest{TenantID: r.TenantID, IdempotencyKey: r.IdempotencyKey, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
}

// expiryPageRequest contains only shared page intent; neither transport is
// represented as the other transport's authentication request.
type expiryPageRequest struct {
	TenantID       identity.TenantID
	IdempotencyKey identity.IdempotencyKey
	Cursor         string
	Limit          uint16
	CorrelationID  string
}

func (r expiryPageRequest) Validate() error {
	if !scope(string(r.TenantID)) || r.IdempotencyKey == (identity.IdempotencyKey{}) || len(r.Cursor) > 512 || r.Limit < 1 || r.Limit > 500 || len(r.CorrelationID) > 128 {
		return apikey.ErrInvalid
	}
	return nil
}

// DeleteExpired executes one currently authorized cookie batch. Native callers
// own any rate admission outside this method; no HTTP or quota is implied.
func (s *DeleteExpiredCookieService) DeleteExpired(ctx context.Context, r DeleteExpiredCookieRequest) (apikey.DeleteExpiredResult, error) {
	return s.deleteExpired(ctx, r, nil)
}

// DeleteExpiredWithAdmission invokes a trusted shared administrator-quota hook
// once after real cookie authentication, tenant-wide authorization and CSRF.
// It supplies the derived human and may deny before request-key reservation or
// mutation. The callback must honor context and cannot renew original validity.
func (s *DeleteExpiredCookieService) DeleteExpiredWithAdmission(ctx context.Context, r DeleteExpiredCookieRequest, admit func(context.Context, identity.UserID) error) (apikey.DeleteExpiredResult, error) {
	if admit == nil {
		return apikey.DeleteExpiredResult{}, apikey.ErrInvalid
	}
	return s.deleteExpired(ctx, r, admit)
}

func (s *DeleteExpiredCookieService) deleteExpired(ctx context.Context, r DeleteExpiredCookieRequest, admit func(context.Context, identity.UserID) error) (apikey.DeleteExpiredResult, error) {
	if s == nil || s.native == nil || s.native.config == nil || !s.config.Sessions.Configured() || ctx == nil || r.Validate() != nil {
		return apikey.DeleteExpiredResult{}, apikey.ErrInvalid
	}
	return s.native.deleteExpired(ctx, func(ctx context.Context) (*expiryPhase, error) {
		started, err := s.native.primaryTime(ctx)
		if err != nil {
			return nil, err
		}
		observed, err := s.config.Sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: r.Credential})
		if err != nil {
			return nil, nativeError(ctx, err)
		}
		actor, err := observed.Session.Bindings()
		if err != nil || actor.TenantID != r.TenantID {
			return nil, apikey.ErrDenied
		}
		// This initial operation-specific custody check precedes the quota hook.
		// The authoritative keyed batch ID is bound later using the same original
		// observation, never a new session read or a renewed deadline.
		probeID, err := identity.NewCommandID()
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		op := deleteExpiredOperation()
		binding := identity.CommandBinding{CommandID: probeID, TenantID: r.TenantID, UserID: actor.UserID, ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(probeID), SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.native.config().PolicyID, PolicyVersion: s.native.config().PolicyVersion, CorrelationID: string(probeID)}
		original, err := s.config.Sessions.PrepareAPIKeyExpiryAdministrator(observed, binding, r.CSRF, s.config.CSRFKey)
		if err != nil {
			return nil, apikey.ErrDenied
		}
		cookie := &expiryCookieAdmission{owner: s, credential: r.Credential, token: r.CSRF, original: original}
		p, err := s.native.expiryObservedAdmission(ctx, r.page(), observed, started, cookie)
		if err != nil {
			return nil, err
		}
		if err := p.requireCookieWindow(ctx); err != nil {
			return nil, err
		}
		if admit != nil {
			bounded, stop := context.WithTimeout(ctx, p.until.Sub(s.native.config().Clock.Now()))
			defer stop()
			if err := admit(bounded, actor.UserID); err != nil {
				return nil, err
			}
			if err := p.requireCookieWindow(bounded); err != nil {
				return nil, err
			}
		}
		return p, nil
	})
}

type expiryCookieAdmission struct {
	owner      *DeleteExpiredCookieService
	credential session.Credential
	token      session.CSRFToken
	original   session.APIKeyExpiryAdministrator
}

func expiryProofDeadline(original session.Session, cookie bool) time.Time {
	spec, err := original.Bindings()
	if err != nil {
		return time.Time{}
	}
	if !cookie {
		return managementProofDeadline(spec)
	}
	remember, err := spec.Remember.Bindings()
	factor, factorErr := original.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || factor.Method != "totp" {
		return time.Time{}
	}
	return minTime(spec.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(15*time.Minute)).Truncate(time.Microsecond)
}

func (p *expiryPhase) requireCookieWindow(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.cookie == nil {
		return nil
	}
	now := p.service.config().Clock.Now()
	if p.cookie.original.Validate(p.cookie.owner.config.Sessions, now) != nil || p.observed.ValidateAt(now) != nil || !now.Before(p.until) {
		return apikey.ErrDenied
	}
	return nil
}

func (p *expiryPhase) requireCookieActor(ctx context.Context, w kernel.Work, c identity.Command) error {
	cookie, original := p.cookie, p.observed.Session
	bound, ok := cookie.original.Binding()
	if !ok || bound != p.binding || cookie.original.Caller() != original {
		return apikey.ErrDenied
	}
	if _, bearer := c.SessionToken(); bearer || cookie.credential.Kind() != session.CredentialCookie {
		return apikey.ErrDenied
	}
	spec, err := original.Bindings()
	if err != nil {
		return apikey.ErrDenied
	}
	config := p.service.config()
	key, ok := config.LookupKeys[spec.Lookup.KeyVersion]
	if !ok {
		return apikey.ErrDenied
	}
	digest, err := cookie.credential.Digest(key, string(spec.TenantID))
	if err != nil || digest.KeyVersion != spec.Lookup.KeyVersion || subtle.ConstantTimeCompare(digest.Sum[:], spec.Lookup.Sum[:]) != 1 {
		return apikey.ErrDenied
	}
	directory, credential, policy, err := sessionpg.OriginalMFAPasswordSessionAdmission(config.Profile, original, p.binding)
	if err != nil {
		return apikey.ErrDenied
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserStatus(ctx, p, p.status); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return apikey.ErrDenied
	}
	if err := mfapg.RequireAPIKeyDeleteExpiredActorTOTPSessionFactor(ctx, w, p, spec.UserID, factor.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := sessionpg.RequireCSRF(ctx, w, config.Session, original, cookie.original.CSRFToken(), cookie.owner.config.CSRFKey); err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if cookie.original.Validate(cookie.owner.config.Sessions, at) != nil {
		return apikey.ErrDenied
	}
	return nil
}

func (DeleteExpiredCookieRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeleteExpiredCookieRequest(redacted)"))
}
func (DeleteExpiredCookieRequest) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (DeleteExpiredCookieRequest) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (DeleteExpiredCookieConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeleteExpiredCookieConfig(redacted)"))
}
func (DeleteExpiredCookieConfig) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (DeleteExpiredCookieConfig) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (DeleteExpiredCookieService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeleteExpiredCookieService(redacted)"))
}
func (DeleteExpiredCookieService) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (DeleteExpiredCookieService) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }
