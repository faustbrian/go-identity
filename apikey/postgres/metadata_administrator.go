package postgres

import (
	"context"
	"crypto/sha256"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

var _ apikey.AdministrativeMetadataService = (*Service)(nil)

// GetForUser returns safe metadata for one explicitly selected active user.
// The actual native human must pass exact target and configuration permissions;
// the target is never used as the authorization subject. No key is authenticated,
// debited or changed. Missing and unauthorized targets both deny.
func (s *Service) GetForUser(ctx context.Context, r apikey.AdministrativeGetRequest) (out apikey.GetResult, err error) {
	if s == nil || s.config == nil || ctx == nil || r.Validate() != nil {
		return out, apikey.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = apikey.GetResult{}, identity.UnavailableError{}
		}
	}()
	actor, err := s.metadataAdministrator(ctx, r.Authentication, r.UserID, "identity.apikey.get", r.CorrelationID)
	if err != nil {
		return out, err
	}
	return s.getMetadata(ctx, apikey.GetRequest{Authentication: r.Authentication, KeyID: r.KeyID, CorrelationID: r.CorrelationID}, r.UserID, actor)
}

// ListForUser returns an owner-constrained live-view page. Every call repeats
// real human, active target and exact administrator admission; a cursor grants
// none of these. Existing self/organization methods and cursor bytes are unchanged.
func (s *Service) ListForUser(ctx context.Context, r apikey.AdministrativeListRequest) (out apikey.ListResult, err error) {
	if s == nil || s.config == nil || ctx == nil || r.Validate() != nil {
		return out, apikey.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = apikey.ListResult{}, identity.UnavailableError{}
		}
	}()
	actor, err := s.metadataAdministrator(ctx, r.Authentication, r.UserID, "identity.apikey.list", r.CorrelationID)
	if err != nil {
		return out, err
	}
	return s.listMetadata(ctx, apikey.ListRequest{Authentication: r.Authentication, ConfigurationIDs: r.ConfigurationIDs, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}, r.UserID, actor)
}

func (s *Service) metadataAdministrator(ctx context.Context, authentication apikey.Authentication, target identity.UserID, action, correlation string) (identity.UserID, error) {
	_, actor, err := s.metadataOwner(ctx, authentication, "")
	if err != nil {
		return "", err
	}
	// This distinct resource prevents the existing self/configuration permission
	// from implicitly admitting another user. Policy sees the actual human and
	// exact same-tenant target before any target lookup can disclose existence.
	if err := s.allow(ctx, s.decision(authentication.TenantID, actor, action, "api-key-user", string(target), correlation)); err != nil {
		return "", err
	}
	status, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: authentication.TenantID, UserID: target})
	if errors.Is(err, identity.ErrUserAbsent) {
		return "", apikey.ErrDenied
	}
	if err != nil {
		return "", nativeError(ctx, err)
	}
	if status.User.Status != identity.StatusActive {
		return "", apikey.ErrDenied
	}
	return actor, nil
}

func metadataActorCursorScope(scope [32]byte, owner, actor identity.UserID) [32]byte {
	if actor == owner {
		return scope
	}
	// The existing scope binds the exact target and configuration revisions.
	// A distinct domain plus the actual administrator binds cross-user positions
	// without changing any existing self or organization cursor bytes.
	wire := append([]byte("identity.apikey.administrator-metadata.v1\x00"), scope[:]...)
	wire = append(wire, string(actor)...)
	return sha256.Sum256(wire)
}
