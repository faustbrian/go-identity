package postgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// ProfileAdmission is a trusted native session adapter's read-only check, not
// an application authorization callback. Implementations freeze original
// session/token custody per call and check every selected authority on Work.
// They must close rows, honor context, and never retain the invocation handle.
type ProfileAdmission interface {
	CheckProfileUpdate(context.Context, ProfileAdmissionWork) error
}

type profileAdmissionState struct {
	work                                  Work
	command                               identity.ProfileUpdateCommand
	owner                                 ProfileAdmission
	active, final, initialDone, finalDone bool
}

// ProfileAdmissionWork lends the original profile transaction to one native
// admission invocation. Copies expire together after that invocation. There is
// no write, commit, connection or transaction escape. Errors poison Work.
type ProfileAdmissionWork struct{ state *profileAdmissionState }

func (ProfileAdmissionWork) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.ProfileAdmissionWork(redacted)"))
}
func (ProfileAdmissionWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (ProfileAdmissionWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (h ProfileAdmissionWork) usable() error {
	if h.state == nil || !h.state.active {
		return invalidWork()
	}
	return h.state.work.usable()
}

// Command returns the frozen self-profile command and final-check indicator.
func (h ProfileAdmissionWork) Command() (identity.ProfileUpdateCommand, bool, error) {
	if err := h.usable(); err != nil {
		return identity.ProfileUpdateCommand{}, false, err
	}
	// Copy the slice through the public command constructor's owned projection.
	c, err := identity.NewProfileUpdateCommand(h.state.command)
	if err != nil {
		return identity.ProfileUpdateCommand{}, false, h.failure(h.state.work.state.ctx, err)
	}
	spec, _ := c.UpdateProfile()
	return spec, h.state.final, nil
}

// Query permits bounded native read/lock queries, never caller-supplied SQL.
func (h ProfileAdmissionWork) Query(ctx context.Context, sql string, args ...any) (*WorkRows, error) {
	if err := h.usable(); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, h.failure(h.state.work.state.ctx, invalidWork())
	}
	rows, err := h.state.work.Query(ctx, sql, args...)
	return rows, h.failure(ctx, err)
}

// DatabaseTime samples primary time without renewing original validity.
func (h ProfileAdmissionWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	if err := h.usable(); err != nil {
		return time.Time{}, err
	}
	if ctx == nil {
		return time.Time{}, h.failure(h.state.work.state.ctx, invalidWork())
	}
	now, err := h.state.work.DatabaseTime(ctx)
	return now, h.failure(ctx, err)
}

// RequireActiveDirectoryAuthority fences exact original global/tenant epochs.
func (h ProfileAdmissionWork) RequireActiveDirectoryAuthority(ctx context.Context, e DirectoryAuthorityAdmission) error {
	c, _, err := h.Command()
	if err != nil {
		return err
	}
	if ctx == nil {
		return h.failure(h.state.work.state.ctx, invalidWork())
	}
	return h.failure(ctx, h.state.work.requireActiveDirectoryAuthority(ctx, c.Binding, e))
}

// RequireActiveCredential fences original user, identifier and credential state.
// The user is this mutation's target: acquire its write fence now, rather than
// upgrading a shared user lock after two concurrent writers have been admitted.
func (h ProfileAdmissionWork) RequireActiveCredential(ctx context.Context, e CredentialAdmission) (time.Time, error) {
	c, _, err := h.Command()
	if err != nil {
		return time.Time{}, err
	}
	if ctx == nil {
		return time.Time{}, h.failure(h.state.work.state.ctx, invalidWork())
	}
	now, err := h.state.work.requireActiveCredentialLock(ctx, c.Binding, e, true, 0)
	return now, h.failure(ctx, err)
}

// RequireActiveUserAuthorization fences the original authorization epoch.
func (h ProfileAdmissionWork) RequireActiveUserAuthorization(ctx context.Context, e UserAuthorizationAdmission) error {
	c, _, err := h.Command()
	if err != nil {
		return err
	}
	if ctx == nil {
		return h.failure(h.state.work.state.ctx, invalidWork())
	}
	return h.failure(ctx, h.state.work.requireActiveUserAuthorization(ctx, c.Binding, e))
}

func (h ProfileAdmissionWork) failure(ctx context.Context, err error) error {
	if err != nil {
		return h.state.work.fail(ctx, err)
	}
	return nil
}

func beginProfileAdmission(ctx context.Context, w Work, command identity.ProfileUpdateCommand, owner ProfileAdmission) error {
	if err := w.usable(); err != nil {
		return err
	}
	if w.state.profileAdmission != nil || command.Binding != w.state.binding || owner == nil {
		return w.fail(ctx, invalidWork())
	}
	w.state.profileAdmission = &profileAdmissionState{work: w, command: command, owner: owner}
	return runProfileAdmission(ctx, w, false)
}

func finalizeProfileAdmission(w Work) error {
	if w.state.profileAdmission == nil {
		return nil
	}
	s := w.state.profileAdmission
	if !s.initialDone || s.finalDone || w.state.profile == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	return runProfileAdmission(w.state.ctx, w, true)
}

func runProfileAdmission(ctx context.Context, w Work, final bool) (err error) {
	s := w.state.profileAdmission
	if s == nil || s.active || s.finalDone {
		return w.fail(ctx, invalidWork())
	}
	s.active, s.final = true, final
	defer func() {
		s.active = false
		if recover() != nil {
			err = w.fail(ctx, identity.UnavailableError{})
		}
	}()
	err = s.owner.CheckProfileUpdate(ctx, ProfileAdmissionWork{state: s})
	if err != nil {
		return w.fail(ctx, err)
	}
	if w.state.rows != nil {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if err = w.usable(); err != nil {
		return err
	}
	if final {
		s.finalDone = true
	} else {
		s.initialDone = true
	}
	return nil
}
