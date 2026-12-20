package postgres

import (
	"context"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// DeletionAdmissionWork lends only the native password/session owner the
// original request's authority fences and serial bounded statements. It owns
// no transaction closure. Zero and retained handles deny. This is a trusted
// adapter boundary, not a SQL sandbox or an application callback.
type DeletionAdmissionWork struct{ state *deletionAdmissionInvocation }
type deletionAdmissionInvocation struct {
	work                             Work
	spec                             identity.DeletionRequestCommandSpec
	active, fenced, consume, written bool
}

func (DeletionAdmissionWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeletionAdmissionWork(redacted)"))
}
func (DeletionAdmissionWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (DeletionAdmissionWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (h DeletionAdmissionWork) usable() error {
	if h.state == nil || !h.state.active {
		return invalidWork()
	}
	return h.state.work.usable()
}

// Intent returns original scope and whether this invocation must consume the
// password proof. Confirmation checks the same original session without using
// the already consumed password proof again.
func (h DeletionAdmissionWork) Intent() (identity.DeletionRequestCommandSpec, bool, error) {
	if err := h.usable(); err != nil {
		return identity.DeletionRequestCommandSpec{}, false, err
	}
	return h.state.spec, h.state.consume, nil
}

// RequireOriginal locks exact directory, identity, credential and authorization
// authority before native session/CSRF checks. All original expected versions
// remain fixed. Authentication, proof verification and freshness are not inferred.
func (h DeletionAdmissionWork) RequireOriginal(ctx context.Context, d DirectoryAuthorityAdmission, c CredentialAdmission, a UserAuthorizationAdmission) error {
	if err := h.usable(); err != nil {
		return err
	}
	w, s := h.state.work, h.state.spec
	if ctx == nil || h.state.fenced || c.UserAuthorityVersion != s.ExpectedAuthorityVersion {
		return w.fail(w.state.ctx, identity.ForbiddenError{})
	}
	if err := w.requireActiveDirectoryAuthority(ctx, s.Binding, d); err != nil {
		return err
	}
	if err := lockDeletionUser(ctx, w, s); err != nil {
		return err
	}
	if _, err := w.requireActiveCredential(ctx, s.Binding, c); err != nil {
		return err
	}
	if err := w.requireActiveUserAuthorization(ctx, s.Binding, a); err != nil {
		return err
	}
	h.state.fenced = true
	return nil
}

func lockDeletionUser(ctx context.Context, w Work, s identity.DeletionRequestCommandSpec) error {
	rows, err := w.Query(ctx, `SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND privacy_disposition='idle'
 AND version=$3::text::numeric AND authority_version=$4::text::numeric AND privacy_epoch=$5::text::numeric AND legal_hold_version=$6::text::numeric
 AND identifier_version<18446744073709551615 AND credential_version<18446744073709551615 FOR UPDATE`,
		string(s.Binding.TenantID), string(s.Binding.UserID), strconv.FormatUint(s.ExpectedUserVersion, 10), strconv.FormatUint(s.ExpectedAuthorityVersion, 10),
		strconv.FormatUint(s.ExpectedPrivacyEpoch, 10), strconv.FormatUint(s.ExpectedLegalHoldVersion, 10))
	if err != nil {
		return err
	}
	var one int
	ok := rows.Next() && rows.Scan(&one) == nil && one == 1 && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !ok {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}

// Query lends bounded primary reads after original authority fencing.
func (h DeletionAdmissionWork) Query(ctx context.Context, sql string, args ...any) (*WorkRows, error) {
	if err := h.usable(); err != nil {
		return nil, err
	}
	if ctx == nil || !h.state.fenced {
		return nil, h.state.work.fail(h.state.work.state.ctx, invalidWork())
	}
	return h.state.work.Query(ctx, sql, args...)
}

// Exec permits exactly one one-use password-record marker, only in request
// consumption. Confirmation is read-only at this borrowed native boundary.
func (h DeletionAdmissionWork) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	if err := h.usable(); err != nil {
		return 0, err
	}
	w := h.state.work
	if ctx == nil || !h.state.fenced || !h.state.consume || h.state.written {
		return 0, w.fail(w.state.ctx, invalidWork())
	}
	n, err := w.Exec(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, w.fail(ctx, identity.ForbiddenError{})
	}
	h.state.written = true
	return n, nil
}

// DatabaseTime samples the primary clock without renewing any proof deadline.
func (h DeletionAdmissionWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	if err := h.usable(); err != nil {
		return time.Time{}, err
	}
	if ctx == nil || !h.state.fenced {
		return time.Time{}, h.state.work.fail(h.state.work.state.ctx, invalidWork())
	}
	return h.state.work.DatabaseTime(ctx)
}

func runDeletionAdmission(ctx context.Context, w Work, s identity.DeletionRequestCommandSpec, consume bool, check func(context.Context, DeletionAdmissionWork) error) (err error) {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil || check == nil || w.state.rows != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	invocation := &deletionAdmissionInvocation{work: w, spec: s, active: true, consume: consume}
	defer func() {
		invocation.active = false
		if recover() != nil {
			err = w.fail(w.state.ctx, identity.UnavailableError{})
		}
	}()
	if err := check(ctx, DeletionAdmissionWork{state: invocation}); err != nil {
		return w.fail(ctx, err)
	}
	if !invocation.fenced || consume && !invocation.written || w.state.rows != nil || ctx.Err() != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return w.usable()
}
