package session

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// TransferredSessionLookup contains the exact trusted target and at most four
// tenant-scoped keyed child digests. The reader borrows these inputs only
// during the call. They are sensitive lookup values, not credentials to log.
type TransferredSessionLookup struct {
	// TenantID selects the trusted mapped tenant, never a request override.
	TenantID identity.TenantID
	// Digests are exact child lookup alternatives under retained key versions.
	Digests []TokenDigest
	// Target is the deployment's exact transfer origin, audience and mode.
	Target SessionTransferTarget
}

// TransferredSessionObservation is one primary observation of the child and
// its exact linked source, including each complete current authority vector.
// Source and child read windows preserve their original starts and expiries;
// observation is not permission and cannot create a newer acceptance window.
type TransferredSessionObservation struct {
	// Source is the exact current primary record linked at issuance.
	Source SessionObservation
	// Child is the primary record found by the exact target-bound lookup.
	Child SessionObservation
}

// TransferredSessionReader owns the primary read of the exact durable transfer
// link, child lookup and target, original source ID/version and both current
// session/family authorities. It must return inactive or unauthenticated if
// either is withdrawn, absent or substituted; unavailability is not absence.
// Both observations must be from the same authoritative read boundary, never
// a cache hit, caller projection, replica or separately accepted results.
// Implementations honor the caller's context and must not mutate sessions.
type TransferredSessionReader interface {
	ObserveTransferredSession(context.Context, TransferredSessionLookup) (TransferredSessionObservation, error)
}

// TransferredSessionService admits response-only transfer children for one
// configured target. It reuses the ordinary owner's credential and validity
// policy but keeps the result separate from ordinary admission/caching and
// uses only the transfer-specific primary reader. Zero is invalid.
type TransferredSessionService struct {
	base   *SessionService
	target SessionTransferTarget
	reader TransferredSessionReader
}

// NewTransferredSessionService freezes the exact same-audience target without
// I/O. Both owners are borrowed and must outlive concurrent calls. This only
// selects target reads; it never enables a route, issues or rotates a token,
// or falls back to the ordinary session reader. Cookie targets are unselected.
func NewTransferredSessionService(base *SessionService, target SessionTransferTarget, reader TransferredSessionReader) (*TransferredSessionService, error) {
	if !base.Configured() || target.delivery != TransferResponseOnly || target.audience != base.config.Audience || issuerNil(reader) {
		return nil, ErrInvalidInput
	}
	return &TransferredSessionService{base: base, target: target, reader: reader}, nil
}

// Get admits only a bearer on the exact effective target origin supplied by
// trusted transport, not from a body or an untrusted forwarded header. Absent,
// invalid-origin, revoked or expired sessions return a zero result without
// discovery. Operational errors and cancellation match the underlying owner.
// The original earliest read evidence is retained; there is no stale fallback.
func (s *TransferredSessionService) Get(ctx context.Context, request GetRequest, effectiveOrigin string) (TransferredSessionGetResult, error) {
	if s == nil || !s.base.Configured() || ctx == nil || request.Credential.kind != CredentialBearer {
		return TransferredSessionGetResult{}, ErrInvalidInput
	}
	if ctx.Err() != nil {
		return TransferredSessionGetResult{}, sessionReadFailure(ctx)
	}
	if effectiveOrigin != s.target.origin {
		return TransferredSessionGetResult{}, nil
	}
	result, err := s.base.get(ctx, request, s)
	if err != nil || !result.Authenticated {
		return TransferredSessionGetResult{}, err
	}
	return TransferredSessionGetResult{&transferredSessionAdmission{selectedOrigin: s.target.origin, result: result}}, nil
}

// TransferredSessionGetResult holds original target-specific validity. It
// cannot be converted into ordinary GetResult custody for refresh or cache.
// Copies keep the original deadline. Before every use call ValidateAt with the
// current trusted origin and time. Zero is unauthenticated.
type TransferredSessionGetResult struct{ state *transferredSessionAdmission }

type transferredSessionAdmission struct {
	selectedOrigin string
	result         GetResult
}

// Authenticated reports historical admission only, not current validity.
func (r TransferredSessionGetResult) Authenticated() bool { return r.state != nil }

// Record returns structural metadata, never a proof of current admission.
func (r TransferredSessionGetResult) Record() Session {
	if r.state == nil {
		return Session{}
	}
	return r.state.result.Session
}

// ValidUntil returns the original exclusive deadline, or zero if absent.
func (r TransferredSessionGetResult) ValidUntil() time.Time {
	if r.state == nil {
		return time.Time{}
	}
	return r.state.result.ValidUntil()
}

// ValidateAt rechecks exact target binding and original bounded custody. This
// does not read current state or renew authority. Use Get for a fresh read.
func (r TransferredSessionGetResult) ValidateAt(effectiveOrigin string, now time.Time) error {
	if r.state == nil || effectiveOrigin != r.state.selectedOrigin {
		return ErrUnauthenticated
	}
	return r.state.result.ValidateAt(now)
}

// Format redacts target and session metadata.
func (TransferredSessionGetResult) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.TransferredSessionGetResult(redacted)")
}

// MarshalJSON denies implicit export of target-specific custody.
func (TransferredSessionGetResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies text/map-key export of target-specific custody.
func (TransferredSessionGetResult) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
