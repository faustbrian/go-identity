package session

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// LastLoginMethodReadAction authorizes self-access to the durable method.
// It is distinct from the host-only cookie hint and grants no mutation.
const LastLoginMethodReadAction authorization.Action = "identity.session.last-method-durable-read"

// LastLoginMethodReadStore reads one primary consent row in its exact scope.
// The boolean indicates consent for this exact notice, even when no method
// has been observed. Missing or unmatched consent returns zero,false,nil.
// The adapter honors the caller's deadline; this structural port is not a
// credential verifier or a permission to read arbitrary identities.
type LastLoginMethodReadStore interface {
	ReadLastLoginMethod(context.Context, identity.TenantID, identity.UserID, string, string) (LastLoginMethodObservation, bool, error)
}

// LastLoginMethodReadConfig supplies the selected privacy policy, current
// authorization revision and a whole-call budget from 1ms through 5s.
type LastLoginMethodReadConfig struct {
	Policy          LastLoginMethodPolicy
	Authorization   authorization.Service
	PolicyRevision  authorization.Revision
	MaximumDuration time.Duration
}

// LastLoginMethodReader exposes only the authenticated subject's consent and
// display hint. It owns no database, cache, session or permission engine.
type LastLoginMethodReader struct {
	sessions *SessionService
	store    LastLoginMethodReadStore
	config   LastLoginMethodReadConfig
}

// NewLastLoginMethodReader freezes an explicit primary-reader composition.
// Borrowed dependencies must remain valid, bounded and safe for concurrent use.
func NewLastLoginMethodReader(sessions *SessionService, store LastLoginMethodReadStore, config LastLoginMethodReadConfig) (*LastLoginMethodReader, error) {
	if !sessions.Configured() || issuerNil(store) || issuerNil(config.Authorization) || config.Policy.state == nil || config.PolicyRevision == 0 || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second {
		return nil, ErrInvalidInput
	}
	return &LastLoginMethodReader{sessions: sessions, store: store, config: config}, nil
}

// LastLoginMethodReadRequest selects a primary cookie credential and routed
// tenant. A caller cannot supply a target user, privacy namespace or notice.
type LastLoginMethodReadRequest struct {
	TenantID      identity.TenantID
	Credential    Credential
	CorrelationID string
}

// LastLoginMethodReadResult is non-authorizing display state. A transport
// must withhold it at or after ValidUntil, which never exceeds original
// credential validity or the returned observation's effective retention.
type LastLoginMethodReadResult struct {
	Consented  bool
	Resolution LastLoginMethodResolution
	ValidUntil time.Time
}

// Read requires a current primary cookie session and explicit self-read
// policy before loading the exact consent. It rechecks original admission
// after storage, and never discloses partial state on failure or cancellation.
func (s *LastLoginMethodReader) Read(ctx context.Context, request LastLoginMethodReadRequest) (LastLoginMethodReadResult, error) {
	return s.read(ctx, request, nil)
}

// ReadWithAdmission invokes a trusted transport's quota callback once for the
// verified self after current primary-cookie and policy checks, before reading
// private display state. The synchronous callback must honor the original
// bounded context; denial, cancellation or elapsed validity discloses no state.
// A nil callback is invalid. The callback grants no authentication or mutation.
func (s *LastLoginMethodReader) ReadWithAdmission(ctx context.Context, request LastLoginMethodReadRequest, admit func(context.Context, identity.UserID) error) (LastLoginMethodReadResult, error) {
	if admit == nil {
		return LastLoginMethodReadResult{}, ErrInvalidInput
	}
	return s.read(ctx, request, admit)
}

func (s *LastLoginMethodReader) read(ctx context.Context, request LastLoginMethodReadRequest, admit func(context.Context, identity.UserID) error) (out LastLoginMethodReadResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = LastLoginMethodReadResult{}, ErrUnavailable
		}
	}()
	if s == nil || s.sessions == nil || ctx == nil || request.Credential.Kind() != CredentialCookie || !authorityKey(request.CorrelationID, 128) {
		return out, ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer stop()
	caller, err := s.sessions.Get(bounded, GetRequest{TenantID: request.TenantID, Credential: request.Credential})
	if err != nil {
		return out, signOutError(err)
	}
	spec, err := caller.Session.Bindings()
	now := s.sessions.config.Clock.Now()
	if err != nil || spec.Authentication.Kind == AuthenticationAnonymous || caller.ValidateAt(now) != nil {
		return out, ErrUnauthenticated
	}
	valid, stopValidity := context.WithTimeout(bounded, caller.ValidUntil().Sub(now))
	defer stopValidity()
	if valid.Err() != nil {
		return out, sessionReadFailure(valid)
	}
	decision, err := s.config.Authorization.Decide(valid, authorization.DecisionContext{
		PolicyRevision: s.config.PolicyRevision, CorrelationID: request.CorrelationID,
		Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(spec.UserID), Kind: authorization.SubjectUser}, Action: LastLoginMethodReadAction,
			Tenant: authorization.TenantID(spec.TenantID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(spec.UserID)}, Environment: authorization.Environment{Time: now}},
	})
	if valid.Err() != nil {
		return out, sessionReadFailure(valid)
	}
	if err != nil {
		return out, ErrUnavailable
	}
	if decision.Outcome != authorization.Allow || decision.Revision != s.config.PolicyRevision {
		return out, identity.ForbiddenError{}
	}
	if caller.ValidateAt(s.sessions.config.Clock.Now()) != nil {
		return out, ErrUnauthenticated
	}
	if valid.Err() != nil {
		return out, sessionReadFailure(valid)
	}
	selected, _ := s.config.Policy.Bindings()
	if admit != nil {
		if err := admit(valid, spec.UserID); err != nil {
			return out, err
		}
		if valid.Err() != nil {
			return out, sessionReadFailure(valid)
		}
		if caller.ValidateAt(s.sessions.config.Clock.Now()) != nil {
			return out, ErrUnauthenticated
		}
		if valid.Err() != nil {
			return out, sessionReadFailure(valid)
		}
	}
	observation, consented, err := s.store.ReadLastLoginMethod(valid, spec.TenantID, spec.UserID, selected.Namespace, selected.NoticeVersion)
	if valid.Err() != nil {
		return out, sessionReadFailure(valid)
	}
	if err != nil {
		return out, signOutError(err)
	}
	if observation != (LastLoginMethodObservation{}) && (!consented || observation.Namespace != selected.Namespace || observation.NoticeVersion != selected.NoticeVersion) {
		return out, ErrUnavailable
	}
	now = s.sessions.config.Clock.Now()
	if valid.Err() != nil {
		return out, sessionReadFailure(valid)
	}
	if caller.ValidateAt(now) != nil {
		return out, ErrUnauthenticated
	}
	resolution, err := s.config.Policy.Resolve(now, observation)
	if err != nil {
		return out, ErrUnavailable
	}
	until := caller.ValidUntil()
	if resolution.Observed {
		until = earliestLastLoginReadExpiry(until, observation, selected.Retention)
	}
	return LastLoginMethodReadResult{Consented: consented, Resolution: resolution, ValidUntil: until}, nil
}

func earliestLastLoginReadExpiry(admission time.Time, observation LastLoginMethodObservation, retention time.Duration) time.Time {
	if observation.ExpiresAt.Before(admission) {
		admission = observation.ExpiresAt
	}
	if narrowed := observation.AuthenticatedAt.Add(retention); narrowed.Before(admission) {
		admission = narrowed
	}
	return admission
}

func (LastLoginMethodReadRequest) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.LastLoginMethodReadRequest(redacted)")
}

func (LastLoginMethodReadRequest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

func (LastLoginMethodReadResult) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.LastLoginMethodReadResult(redacted)")
}

func (LastLoginMethodReadResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
