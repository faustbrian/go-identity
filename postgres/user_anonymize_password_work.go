package postgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizePasswordWork borrows the reserved anonymization transaction for
// its trusted password owner. The zero value and aliases retained after the
// invocation deny. This handle owns neither the transaction nor the outcome.
// Like other native Work, it is serial-use and is not an SQL sandbox.
type UserAnonymizePasswordWork struct {
	state *userAnonymizePasswordInvocation
}

type userAnonymizePasswordInvocation struct {
	work      Work
	intent    identity.UserAnonymizeCommandSpec
	digest    [32]byte
	active    bool
	fenced    bool
	writeDone bool
}

// Format withholds the command and proof correlation.
func (UserAnonymizePasswordWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordWork(redacted)"))
}

// MarshalJSON rejects serialization of borrowed custody.
func (UserAnonymizePasswordWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

// MarshalText rejects serialization of borrowed custody.
func (UserAnonymizePasswordWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (h UserAnonymizePasswordWork) usable() error {
	if h.state == nil || !h.state.active {
		return invalidWork()
	}
	return h.state.work.usable()
}

// Intent returns the exact typed request and retained proof correlation for
// the active password owner. The digest does not authorize or renew the proof.
func (h UserAnonymizePasswordWork) Intent() (identity.UserAnonymizeCommandSpec, [32]byte, error) {
	if err := h.usable(); err != nil {
		return identity.UserAnonymizeCommandSpec{}, [32]byte{}, err
	}
	return h.state.intent, h.state.digest, nil
}

// RequireOriginal locks the current directory, the original actor and target
// user rows in canonical order, then the original actor's credential and
// authorization epoch. It does not check the session, password record, CSRF,
// or absolute proof deadline; the password owner must do so in this Work.
func (h UserAnonymizePasswordWork) RequireOriginal(ctx context.Context, d DirectoryAuthorityAdmission, c CredentialAdmission, a UserAuthorizationAdmission) error {
	if err := h.usable(); err != nil {
		return err
	}
	w := h.state.work
	if ctx == nil || h.state.fenced {
		return w.fail(w.state.ctx, invalidWork())
	}
	spec := h.state.intent
	actor := spec.Binding
	actor.UserID = identity.UserID(actor.ActorID)
	if err := w.requireActiveDirectoryAuthority(ctx, actor, d); err != nil {
		return err
	}
	if err := w.lockUserAnonymizeProofSubjects(ctx, spec); err != nil {
		return err
	}
	if _, err := w.requireActiveCredential(ctx, actor, c); err != nil {
		return err
	}
	if err := w.requireActiveUserAuthorization(ctx, actor, a); err != nil {
		return err
	}
	h.state.fenced = true
	return nil
}

func (h UserAnonymizePasswordWork) requireFenced(ctx context.Context) error {
	if err := h.usable(); err != nil {
		return err
	}
	if ctx == nil || !h.state.fenced || h.state.writeDone {
		return h.state.work.fail(h.state.work.state.ctx, invalidWork())
	}
	return nil
}

// Query borrows bounded reads and row locks after original authority is fenced.
// The trusted owner must not issue mutating SQL through Query.
func (h UserAnonymizePasswordWork) Query(ctx context.Context, sql string, args ...any) (*WorkRows, error) {
	if err := h.requireFenced(ctx); err != nil {
		return nil, err
	}
	return h.state.work.Query(ctx, sql, args...)
}

// Exec stages the one owner-provided password proof marker. It must affect
// one row; a second write, missing row, or error aborts the transaction.
func (h UserAnonymizePasswordWork) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	if err := h.requireFenced(ctx); err != nil {
		return 0, err
	}
	n, err := h.state.work.Exec(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, h.state.work.fail(ctx, identity.ForbiddenError{})
	}
	h.state.writeDone = true
	return n, nil
}

// DatabaseTime reads the primary clock after the original authority fences.
// It does not renew any input deadline or lease.
func (h UserAnonymizePasswordWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	if err := h.usable(); err != nil {
		return time.Time{}, err
	}
	if ctx == nil || !h.state.fenced {
		return time.Time{}, h.state.work.fail(h.state.work.state.ctx, invalidWork())
	}
	return h.state.work.DatabaseTime(ctx)
}

// consumeUserAnonymizePassword is selected by the native coordinator, never
// by ordinary public reservation or caller-controlled callback dispatch.
func consumeUserAnonymizePassword(ctx context.Context, w Work, consume func(context.Context, UserAnonymizePasswordWork) error) (err error) {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil || consume == nil || w.state.execution == nil || w.state.feature != nil || w.state.lifecycle == nil ||
		w.state.anonymizePasswordConsumed || w.state.anonymizePasswordInvoking || w.state.rows != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	e := w.state.execution
	if !e.coordinator.owns(w) || e.reservation.coordinator != e.coordinator || w.state.generation == 0 || w.state.generation != e.reservation.journal.generation {
		return w.fail(ctx, invalidWork())
	}
	request := e.reservation.request
	if request.source == nil || request.authentication != nil || request.userAnonymizeCustody == ([32]byte{}) {
		return w.fail(ctx, invalidWork())
	}
	intent, ok := request.source.UserAnonymize()
	if !ok || intent.Binding != w.state.binding || identity.ActorID(intent.Binding.UserID) == intent.Binding.ActorID ||
		request.commandID != intent.Binding.CommandID || request.tenant != intent.Binding.TenantID || request.purpose != identity.UserAnonymizeOperation ||
		w.state.lifecycle.plan != userAnonymizeLifecyclePlan(intent) {
		return w.fail(ctx, invalidWork())
	}
	h := &userAnonymizePasswordInvocation{work: w, intent: intent, digest: request.userAnonymizeCustody, active: true}
	w.state.anonymizePasswordInvoking = true
	defer func() {
		h.active = false
		w.state.anonymizePasswordInvoking = false
		if recover() != nil {
			err = w.fail(w.state.ctx, identity.UnavailableError{})
		}
	}()
	if err := consume(ctx, UserAnonymizePasswordWork{state: h}); err != nil {
		return w.fail(ctx, err)
	}
	if err := w.usable(); err != nil {
		return err
	}
	if !h.fenced || !h.writeDone || w.state.rows != nil || ctx.Err() != nil {
		return w.fail(ctx, invalidWork())
	}
	w.state.anonymizePasswordConsumed = true
	return nil
}
