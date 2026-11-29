//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

func TestReferencePendingPasswordMFAHonorsFinalSigninPolicy(t *testing.T) {
	policy := &referencePasswordMFALatePolicy{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passwordMFALatePolicy: policy,
	}, true)
	if !policy.denied.Load() {
		t.Fatal("genuine pending password MFA never reached the final policy denial")
	}
}

// This fixture probes the borrowed transaction rather than counting callbacks.
// Before the exact provisional session lifecycle row is visible it allows;
// seeing that row in the same transaction makes it deny. No actual SSO policy
// or authority is seeded by this fixture.
type referencePasswordMFALatePolicy struct {
	target               atomic.Pointer[referencePasswordMFAPolicyTarget]
	pendingBaseline      atomic.Pointer[int64]
	pendingCheckedBefore atomic.Bool
	pendingDeniedFinal   atomic.Bool
	denied               atomic.Bool
}

type referencePasswordMFAPolicyTarget struct {
	command [16]byte
	factor  string
}

func (p *referencePasswordMFALatePolicy) CheckPasswordSignin(ctx context.Context, work passwordpg.PasswordSigninPolicyWork, tenant identity.TenantID, user identity.UserID) error {
	intent := work.Intent()
	if baseline := p.pendingBaseline.Load(); baseline != nil && intent.Stage == passwordpg.PasswordSigninPolicyChallenge {
		if tenant != otpTenant || user == "" || intent.TOTPFactorID != "" || intent.EnrollmentVersion != 0 || intent.FactorAuthorityVersion != 0 {
			return identity.ForbiddenError{}
		}
		rows, err := work.Query(ctx, `SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1`, string(tenant))
		if err != nil {
			return err
		}
		defer rows.Close()
		var count int64
		if !rows.Next() || rows.Scan(&count) != nil || rows.Next() || rows.Err() != nil {
			return identity.UnavailableError{}
		}
		switch count {
		case *baseline:
			p.pendingCheckedBefore.Store(true)
			return nil
		case *baseline + 1:
			p.pendingDeniedFinal.Store(true)
			return identity.ForbiddenError{}
		default:
			return identity.UnavailableError{}
		}
	}
	target := p.target.Load()
	if target == nil {
		return nil
	}
	if tenant != otpTenant || user == "" || intent.Stage != passwordpg.PasswordSigninPolicyTOTP ||
		intent.TOTPFactorID != target.factor || intent.EnrollmentVersion == 0 || intent.FactorAuthorityVersion == 0 {
		return identity.ForbiddenError{}
	}
	rows, err := work.Query(ctx, `SELECT EXISTS (SELECT 1 FROM public.identity_outbox_bindings WHERE command_id=$1)`, target.command[:])
	if err != nil {
		return err
	}
	defer rows.Close()
	var provisional bool
	if !rows.Next() || rows.Scan(&provisional) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if provisional {
		p.denied.Store(true)
		return identity.ForbiddenError{}
	}
	return nil
}

func assertNewPasswordMFAChallengePolicyDenial(t *testing.T, ctx context.Context, f liveStores, challenge func() *http.Response) {
	t.Helper()
	var before, after int64
	const countPending = `SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1`
	if err := f.pool.Raw().QueryRow(ctx, countPending, otpTenant).Scan(&before); err != nil {
		t.Fatal("native challenge policy baseline unavailable", err)
	}
	policy := f.passwordMFALatePolicy
	policy.pendingBaseline.Store(&before)
	defer policy.pendingBaseline.Store(nil)
	response := challenge()
	if response.StatusCode < http.StatusBadRequest || len(response.Cookies()) != 0 || response.Header.Get("X-MFA-Token") != "" ||
		!policy.pendingCheckedBefore.Load() || !policy.pendingDeniedFinal.Load() {
		t.Fatal("configured policy did not fence both boundaries of genuine pending MFA issue", response.StatusCode)
	}
	if err := f.pool.Raw().QueryRow(ctx, countPending, otpTenant).Scan(&after); err != nil || after != before {
		t.Fatal("late denial left a new usable continuation", err)
	}
}

func assertPasswordMFALatePolicyRollback(t *testing.T, ctx context.Context, f liveStores, id identity.CommandID, factor mfa.FactorID, complete func() *http.Response) {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil || len(raw) != 16 {
		t.Fatal("test did not hold the original completion command")
	}
	target := &referencePasswordMFAPolicyTarget{command: [16]byte(raw), factor: string(factor)}
	var sessionsBefore int
	var stepBefore *int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),last_step FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor)).Scan(&sessionsBefore, &stepBefore); err != nil {
		t.Fatal("pending completion rollback baseline unavailable", err)
	}
	f.passwordMFALatePolicy.target.Store(target)
	response := complete()
	if response.StatusCode < http.StatusBadRequest || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || !f.passwordMFALatePolicy.denied.Load() {
		t.Fatal("late password policy denial did not stop genuine pending MFA without disclosure", response.StatusCode)
	}
	var sessionsAfter, successEvents int
	var stepAfter *int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$3),last_step FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor), raw).Scan(&sessionsAfter, &successEvents, &stepAfter); err != nil || sessionsAfter != sessionsBefore || successEvents != 0 || stepBefore == nil != (stepAfter == nil) || stepBefore != nil && stepAfter != nil && *stepBefore != *stepAfter {
		t.Fatal("policy denial left a provisional session, lifecycle event, or factor replay effect", err)
	}
	f.passwordMFALatePolicy.target.Store(nil)
}
