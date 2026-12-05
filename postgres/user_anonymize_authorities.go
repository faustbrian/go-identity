package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

const (
	anonymizeFactorOwner  = "identity/mfa"
	anonymizePasskeyOwner = "passkey"
	identitySelfPolicy    = "identity-self"
)

// UserAnonymizeAuthorityWork is the serial, borrowed stage for a selected
// native authority owner. It is not a transaction, caller permission or SQL
// sandbox. Zero, out-of-stage and retained handles deny. Its only supported
// use is bounded point authority changes for the original target user.
type UserAnonymizeAuthorityWork struct {
	state *userAnonymizeAuthorityInvocation
}

type userAnonymizeAuthorityInvocation struct {
	work   Work
	spec   identity.UserAnonymizeCommandSpec
	owner  string
	active bool
	bound  bool
}

// Format withholds target and transactional correlation.
func (UserAnonymizeAuthorityWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeAuthorityWork(redacted)"))
}

// MarshalJSON rejects serialization of borrowed custody.
func (UserAnonymizeAuthorityWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

// MarshalText rejects serialization of borrowed custody.
func (UserAnonymizeAuthorityWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (h UserAnonymizeAuthorityWork) usable() error {
	if h.state == nil || !h.state.active {
		return invalidWork()
	}
	return h.state.work.usable()
}

// TargetFor supplies the originating immutable target to its selected owner.
// Owner is a compile-time identity in the adapter, never request input.
// Call before the first owned read or write. No other owner may borrow it.
func (h UserAnonymizeAuthorityWork) TargetFor(owner string) (identity.UserAnonymizeCommandSpec, error) {
	if err := h.usable(); err != nil {
		return identity.UserAnonymizeCommandSpec{}, err
	}
	if owner != h.state.owner {
		return identity.UserAnonymizeCommandSpec{}, h.state.work.fail(h.state.work.state.ctx, invalidWork())
	}
	h.state.bound = true
	return h.state.spec, nil
}

func (h UserAnonymizeAuthorityWork) requireTarget(ctx context.Context) error {
	if err := h.usable(); err != nil {
		return err
	}
	if ctx == nil || !h.state.bound {
		return h.state.work.fail(h.state.work.state.ctx, invalidWork())
	}
	return nil
}

// Query borrows a bounded statement for the active owner's exact target.
// The trusted owner must close or fully drain rows before returning.
func (h UserAnonymizeAuthorityWork) Query(ctx context.Context, sql string, args ...any) (*WorkRows, error) {
	if err := h.requireTarget(ctx); err != nil {
		return nil, err
	}
	w := h.state.work
	rows, err := w.Query(ctx, sql, args...)
	if err != nil {
		return nil, w.fail(ctx, err)
	}
	return rows, nil
}

// Exec stages a bounded owner update in the same Work. The owner checks the
// exact affected row count. The coordinator alone can commit or abort it.
func (h UserAnonymizeAuthorityWork) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	if err := h.requireTarget(ctx); err != nil {
		return 0, err
	}
	w := h.state.work
	n, err := w.Exec(ctx, sql, args...)
	if err != nil {
		return 0, w.fail(ctx, err)
	}
	return n, nil
}

func advanceUserAnonymizeLeaf(ctx context.Context, w Work, spec identity.UserAnonymizeCommandSpec, owner string, advance func(context.Context, UserAnonymizeAuthorityWork) error) (err error) {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil || advance == nil || owner != anonymizeFactorOwner && owner != anonymizePasskeyOwner || w.state.binding != spec.Binding || w.state.rows != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	state := &userAnonymizeAuthorityInvocation{work: w, spec: spec, owner: owner, active: true}
	defer func() {
		state.active = false
		if recover() != nil {
			err = w.fail(w.state.ctx, identity.UnavailableError{})
		}
	}()
	if err := advance(ctx, UserAnonymizeAuthorityWork{state: state}); err != nil {
		return w.fail(ctx, err)
	}
	if err := w.usable(); err != nil {
		return err
	}
	if !state.bound || w.state.rows != nil {
		return w.fail(ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}

// The native executor passes the target epoch observed from the actual
// authorization owner, never a request-supplied scope. A concurrent change
// between observation and this CAS rejects the whole protected transaction.
func advanceUserAnonymizeAuthorities(ctx context.Context, w Work, observedAuthorization uint64,
	factor, passkey func(context.Context, UserAnonymizeAuthorityWork) error) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil || !w.state.anonymizePasswordConsumed || w.state.anonymizeAuthDone || w.state.anonymizeAuthInvoking ||
		w.state.execution == nil || w.state.execution.reservation == nil || w.state.feature != nil || w.state.userAnonymize != nil || factor == nil || passkey == nil ||
		observedAuthorization == 0 || observedAuthorization == ^uint64(0) {
		return w.fail(w.state.ctx, invalidWork())
	}
	e := w.state.execution
	if !e.coordinator.owns(w) || e.reservation.coordinator != e.coordinator || w.state.generation == 0 || w.state.generation != e.reservation.journal.generation {
		return w.fail(ctx, invalidWork())
	}
	q := e.reservation.request
	if q.source == nil || q.userAnonymizeCustody == ([32]byte{}) || w.state.lifecycle == nil {
		return w.fail(ctx, invalidWork())
	}
	spec, ok := q.source.UserAnonymize()
	if !ok || spec.Binding != w.state.binding || w.state.lifecycle.plan != userAnonymizeLifecyclePlan(spec) {
		return w.fail(ctx, invalidWork())
	}
	w.state.anonymizeAuthInvoking = true
	defer func() { w.state.anonymizeAuthInvoking = false }()
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(spec.Binding.TenantID), PolicyNamespace: identitySelfPolicy, SubjectID: authorization.SubjectID(spec.Binding.UserID)}
	record, err := authority.AdvanceAuthority(ctx, w, scope, observedAuthorization, time.Minute)
	if err != nil {
		if errors.Is(err, authority.ErrAuthorityConflict) {
			return w.fail(ctx, identity.ConflictError{})
		}
		return w.fail(ctx, err)
	}
	if record.Version != observedAuthorization+1 {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if err := advanceUserAnonymizeLeaf(ctx, w, spec, anonymizeFactorOwner, factor); err != nil {
		return err
	}
	if err := advanceUserAnonymizeLeaf(ctx, w, spec, anonymizePasskeyOwner, passkey); err != nil {
		return err
	}
	w.state.anonymizeAuthDone = true
	return nil
}
