package passwordpostgres

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// ChangeWorkflow binds the native keyed service to the adapter-neutral password
// port. It preserves existing direct Change/Recover signatures; no second
// workflow, journal, provider call, transaction or outcome authority is added.
// It borrows an immutable configured native service, which must outlive calls.
// Calls are concurrency-safe with independently owned secrets. Zero denies.
type ChangeWorkflow struct {
	// Opaque indirection prevents private-wrapper reflection from traversing
	// borrowed runtime owners. No request or mutable secret is retained here.
	native func() *KeyedPasswordChangeService
}

var _ password.ChangeService = (*ChangeWorkflow)(nil)

// NewChangeWorkflow selects an already constructed native keyed service without
// IO or cryptographic work. Required schemas, key retention and native owner
// lifetime remain the caller's deployment responsibilities; construction is not
// a health check. Missing composition never selects the unkeyed service.
func NewChangeWorkflow(native *KeyedPasswordChangeService) (*ChangeWorkflow, error) {
	if native == nil || native.native == nil || native.native.source == nil || native.config == nil || native.crypto == nil {
		return nil, password.ErrPasswordWork
	}
	return &ChangeWorkflow{native: func() *KeyedPasswordChangeService { return native }}, nil
}

// Change forwards the one required request key and unchanged original password,
// bearer, upstream proof and trusted provenance to the sole native workflow.
// Intrinsic request validation is not signed proof validation or authority.
// Native execution owns current admission, screening, hashing, atomic effects,
// original retry outcomes and earlier evidence expiry. No retries, fallback,
// normalization, secret destruction or request retention occur at this boundary.
func (s *ChangeWorkflow) Change(ctx context.Context, r password.ChangeRequest) (password.ChangeResult, error) {
	if s == nil || s.native == nil || ctx == nil {
		return password.ChangeResult{}, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return password.ChangeResult{}, err
	}
	if err := r.Validate(); err != nil {
		return password.ChangeResult{}, err
	}
	disposition, err := passwordChangeDisposition(r.RevokePolicy)
	if err != nil {
		return password.ChangeResult{}, err
	}
	result, err := s.native().Change(ctx, PasswordChangeRequest{TenantID: r.TenantID, Session: r.Session, Proof: r.Proof, Password: r.Password, Caller: r.Caller, Network: r.Network, SessionDisposition: disposition}, r.IdempotencyKey)
	return portableChangeResult(result, err)
}

// Recover delegates original code-free correlation to native current scoped
// result-access policy. It neither resubmits a password nor reveals or renews
// authentication material. Unknown remains unknown; standard cancellation and
// native typed/redacted outcome errors are preserved unchanged.
func (s *ChangeWorkflow) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (password.ChangeResult, error) {
	if s == nil || s.native == nil || ctx == nil {
		return password.ChangeResult{}, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return password.ChangeResult{}, err
	}
	return portableChangeResult(s.native().Recover(ctx, q, caller))
}

// portableChangeResult adds the catalog's revocation observation. A known
// commit without successor authority or disposition is not a usable success.
func portableChangeResult(r PasswordChangeResult, err error) (password.ChangeResult, error) {
	out := password.ChangeResult{CommandID: r.CommandID, Outcome: r.Outcome, CredentialVersion: r.CredentialVersion, AuthorityInvalidated: r.AuthorityInvalidated}
	// Like administrative password set, an errored observation carries no
	// revocation: callers reconcile it through original scoped recovery.
	if r.CommandID == "" || err != nil {
		return out, err
	}
	spec := session.RevocationResultSpec{CommandID: r.CommandID, Outcome: r.Outcome}
	switch r.Outcome {
	case identity.CommitOutcomeCommitted:
		policy, e := revokePolicyFor(r.SessionDisposition)
		if e != nil || r.AuthorityVersion == 0 || r.CredentialVersion == 0 {
			out.CredentialVersion, out.AuthorityInvalidated = 0, false
			return out, identity.UnavailableError{}
		}
		spec.Status, spec.AuthorityVersion = identity.RevocationCompleted, r.AuthorityVersion
		out.SessionDisposition = policy
	case identity.CommitOutcomeUnknown:
		spec.Status = identity.RevocationUnknown
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
	case identity.CommitOutcomeInvalid:
		return out, nil
	default:
		return out, nil
	}
	revocation, e := session.NewRevocationResult(spec)
	if e != nil {
		out.CredentialVersion, out.AuthorityInvalidated, out.SessionDisposition = 0, false, session.RevokePolicy{}
		return out, e
	}
	out.SessionRevocation = revocation
	return out, nil
}

func revokePolicyFor(d sessionpg.PasswordChangeSessionDisposition) (session.RevokePolicy, error) {
	switch d {
	case sessionpg.PasswordChangePreserveSessions:
		return session.NewPreserveSessionsPolicy(), nil
	case sessionpg.PasswordChangeRevokeOtherSessions:
		return session.NewRevokeOtherPolicy(), nil
	case sessionpg.PasswordChangeRevokeAllSessions:
		return session.NewRevokeAllPolicy(), nil
	}
	return session.RevokePolicy{}, password.ErrPasswordWork
}

// Format redacts implicit traversal of borrowed native owners.
func (ChangeWorkflow) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.ChangeWorkflow(redacted)")
}

// MarshalJSON denies implicit runtime composition export.
func (ChangeWorkflow) MarshalJSON() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

// MarshalText denies implicit runtime composition export.
func (ChangeWorkflow) MarshalText() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

// LogValue reports only the fixed redacted diagnostic marker.
func (ChangeWorkflow) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.ChangeWorkflow(redacted)")
}
