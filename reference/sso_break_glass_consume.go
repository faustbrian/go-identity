package reference

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOBreakGlassConsumeService borrows selected native original-grant recovery
// operations. Every call retains tenant, organization, initialization, deadline
// and shutdown guards. It owns no resources, mounts no HTTP and grants no
// ordinary session or enforcement mutation. Zero and closed handles deny.
type SSOBreakGlassConsumeService struct{ state *storeState }

// SSOBreakGlassConsume returns only explicitly selected recovery consumption
// operations, without I/O or startup. Issuance selection alone grants no access.
func (f FeatureSet) SSOBreakGlassConsume() (*SSOBreakGlassConsumeService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_break_glass_consume"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.ssoBreakGlassConsume == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOBreakGlassConsumeService{state: s}, nil
}

func (s *SSOBreakGlassConsumeService) enter(ctx context.Context, tenant identity.TenantID, organization string) (context.Context, func(), *ssopg.BreakGlassConsumeService, error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	w, done, err := (composedPasswordReset{state: s.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	native := s.state.features.ssoBreakGlassConsume
	if native == nil || native.service == nil || tenant != native.scope.TenantID || organization != native.scope.OrganizationID {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, done, native.service, nil
}

// SSOBreakGlassBeginResult contains original browser-flow metadata, not a
// credential. Copies share a single disclosure opportunity through Reveal.
type SSOBreakGlassBeginResult struct {
	CommandID     identity.CommandID
	CommitOutcome identity.CommitOutcome
	Flow          session.PreAuthTransaction
	Replayed      bool
	RetryAfter    time.Duration
	delivery      *ssoBreakGlassBeginDelivery
}

type ssoBreakGlassBeginDelivery struct {
	guard  ssoBreakGlassDisclosure
	native session.PreAuthIssueResult
}

// BeginBreakGlassRecovery delegates the genuine native scoped browser issuer.
// Original proof possession does not spend the grant or authenticate a user.
// Failed, replayed and unknown results carry no reveal authority.
func (s *SSOBreakGlassConsumeService) BeginBreakGlassRecovery(ctx context.Context, r ssopg.BreakGlassBeginRequest) (SSOBreakGlassBeginResult, error) {
	w, done, native, err := s.enter(ctx, r.TenantID, string(r.OrganizationID))
	if err != nil {
		return SSOBreakGlassBeginResult{}, err
	}
	defer done()
	result, err := native.BeginBreakGlassRecovery(w, r)
	out := SSOBreakGlassBeginResult{CommandID: result.CommandID, CommitOutcome: result.CommitOutcome, Flow: result.Flow, Replayed: result.Replayed, RetryAfter: result.RetryAfter}
	if err == nil && w.Err() == nil && result.CommitOutcome == identity.CommitOutcomeCommitted && !result.Replayed && result.Token != (session.Token{}) {
		deadline, _ := w.Deadline()
		out.delivery = &ssoBreakGlassBeginDelivery{guard: ssoBreakGlassDisclosure{state: s.state, tenant: r.TenantID, original: ctx, deadline: deadline}, native: result}
	}
	return out, err
}

// Reveal lends the original strict-cookie token and policy to a response owner
// once. Retaining or failing the callback does not create another disclosure.
// It must finish within the original request's deadline and graph lifetime.
func (r SSOBreakGlassBeginResult) Reveal(ctx context.Context, use func(context.Context, session.Token, http.Cookie) error) (err error) {
	if r.delivery == nil || use == nil {
		return sso.ErrInvalidInput
	}
	w, done, err := r.delivery.guard.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	defer func() {
		if recover() != nil {
			err = sso.ErrUnavailable
		}
	}()
	if err := use(w, r.delivery.native.Token, r.delivery.native.Cookie); err != nil {
		return sso.ErrUnavailable
	}
	return w.Err()
}

// SSOBreakGlassConsumeResult exposes confirmed redemption metadata only.
// Copies retain the native one-use recovery token/CSRF disclosure together.
type SSOBreakGlassConsumeResult struct {
	AuditID   string
	SessionID identity.CommandID
	ExpiresAt time.Time
	delivery  *ssoBreakGlassConsumeDelivery
}

type ssoBreakGlassConsumeDelivery struct {
	guard  ssoBreakGlassDisclosure
	native ssopg.BreakGlassConsumeResult
}

// BreakGlassConsume burns the original grant and original scoped browser proof
// through the native atomic command. It cannot issue an ordinary user session.
func (s *SSOBreakGlassConsumeService) BreakGlassConsume(ctx context.Context, r ssopg.BreakGlassConsumeRequest) (SSOBreakGlassConsumeResult, error) {
	w, done, native, err := s.enter(ctx, r.TenantID, string(r.OrganizationID))
	if err != nil {
		return SSOBreakGlassConsumeResult{}, err
	}
	defer done()
	result, err := native.BreakGlassConsume(w, r)
	out := SSOBreakGlassConsumeResult{AuditID: result.AuditID, SessionID: result.SessionID, ExpiresAt: result.ExpiresAt}
	if err == nil && w.Err() == nil && result.SessionID != "" && result.AuditID != "" && !result.ExpiresAt.IsZero() {
		deadline, _ := w.Deadline()
		out.delivery = &ssoBreakGlassConsumeDelivery{guard: ssoBreakGlassDisclosure{state: s.state, tenant: r.TenantID, original: ctx, deadline: deadline}, native: result}
	}
	return out, err
}

// Reveal lends the native recovery-only credential pair once while the original
// call deadline and graph remain active. Recovery never produces this custody.
func (r SSOBreakGlassConsumeResult) Reveal(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
	if r.delivery == nil || use == nil {
		return sso.ErrInvalidInput
	}
	w, done, err := r.delivery.guard.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	return r.delivery.native.Reveal(w, use)
}

// RecoverBreakGlassConsume reads only the original receipt under the native
// query policy. It neither redeems a grant nor recreates recovery credentials.
func (s *SSOBreakGlassConsumeService) RecoverBreakGlassConsume(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	w, done, native, err := s.enter(ctx, q.TenantID, q.RecordID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return native.RecoverBreakGlassConsume(w, q, caller)
}

// The original request deadline and cancellation remain authoritative even when
// a response owner supplies a new context after the native operation returns.
// Atomic claim is shared by result copies; callbacks run outside graph locks.
type ssoBreakGlassDisclosure struct {
	state    *storeState
	tenant   identity.TenantID
	original context.Context
	deadline time.Time
	claimed  atomic.Bool
}

func (d *ssoBreakGlassDisclosure) enter(ctx context.Context) (context.Context, func(), error) {
	if d == nil || d.state == nil || ctx == nil || d.original == nil || d.deadline.IsZero() {
		return nil, nil, sso.ErrInvalidInput
	}
	if err := d.original.Err(); err != nil {
		return nil, nil, err
	}
	w, done, err := (composedPasswordReset{state: d.state}).enter(ctx, d.tenant)
	if err != nil {
		return nil, nil, err
	}
	bounded, cancel := context.WithDeadline(w, d.deadline)
	stop := context.AfterFunc(d.original, cancel)
	finish := func() { stop(); cancel(); done() }
	if err := bounded.Err(); err != nil {
		finish()
		return nil, nil, err
	}
	if !d.claimed.CompareAndSwap(false, true) {
		finish()
		return nil, nil, sso.ErrConflict
	}
	return bounded, finish, nil
}

func (*SSOBreakGlassConsumeService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOBreakGlassConsumeService(redacted)"))
}
func (*SSOBreakGlassConsumeService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOBreakGlassConsumeService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOBreakGlassBeginResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOBreakGlassBeginResult(redacted)"))
}
func (SSOBreakGlassBeginResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOBreakGlassBeginResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOBreakGlassConsumeResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOBreakGlassConsumeResult(redacted)"))
}
func (SSOBreakGlassConsumeResult) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOBreakGlassConsumeResult) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
