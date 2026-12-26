//go:build integration

package passwordpostgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// firstPasswordMaterialOTPSQL is the synthetic consuming OTP store the kernel
// requires for first-password execution. It owns only challenge state, not
// codes, delivery or attempt budgets; the native OTP owner proves those.
const firstPasswordMaterialOTPSQL = `CREATE TABLE IF NOT EXISTS public.identity_test_first_password_otp(tenant_id text NOT NULL,challenge_id text PRIMARY KEY,command_id text UNIQUE NOT NULL,state text NOT NULL,fingerprint bytea,attempt_id text,generation numeric,version numeric NOT NULL,expiry timestamptz NOT NULL)`

// firstPasswordMaterialOTP is the registered consuming OTP owner for the
// material tests: it reserves, checks and finalizes exactly one issued
// challenge for the exact original first-password command and session.
// It mirrors the kernel's firstPasswordKernelOTPPhase
// (postgres/first_password_otp_bridge_integration_test.go) on exported
// interfaces only; keep the two in step when the OTP protocol changes.
type firstPasswordMaterialOTP struct {
	command identity.Command
	plan    kernel.OTPAttemptPlan
}

func (*firstPasswordMaterialOTP) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/otp/postgres", ContractID: "identity.otp.store", Version: 1}
}

func (*firstPasswordMaterialOTP) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (p *firstPasswordMaterialOTP) ValidateOTPAttemptCommand(command identity.Command, plan kernel.OTPAttemptPlan) error {
	_, metadata := command.PasswordFirstSetFeature()
	_, _, _, custody := command.PasswordFirstSetCustody()
	if command != p.command || plan != p.plan || !metadata || !custody || plan.Mode != kernel.OTPConsume {
		return identity.InvalidInputError{Field: "otp"}
	}
	return nil
}

func (*firstPasswordMaterialOTP) RecordOTPAttemptDenial(context.Context, kernel.OTPAttemptWork) (kernel.OTPAttemptDisposition, error) {
	return kernel.OTPAttemptDenied, nil
}

func (p *firstPasswordMaterialOTP) ReserveOTP(ctx context.Context, w kernel.OTPReservationWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	command, err := w.NativeCommand(p)
	if err != nil || p.ValidateOTPAttemptCommand(command, b.Plan) != nil {
		return identity.InvalidInputError{Field: "otp"}
	}
	if s, _ := command.PasswordFirstSetFeature(); s.Binding != b.Command || b.PreviousGeneration != 0 {
		return identity.InvalidInputError{Field: "otp"}
	}
	n, err := w.Exec(ctx, `UPDATE public.identity_test_first_password_otp SET state='reserved',fingerprint=$4,attempt_id=$5,generation=$6::numeric WHERE tenant_id=$1 AND challenge_id=$2 AND command_id=$3 AND state='issued' AND version=$7::numeric AND expiry>clock_timestamp()`, string(b.Command.TenantID), b.Plan.ChallengeID, string(b.Command.CommandID), b.Fingerprint[:], b.Plan.AttemptID, strconv.FormatUint(b.Generation, 10), strconv.FormatUint(b.Plan.ExpectedVersion, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (*firstPasswordMaterialOTP) RebindOTP(context.Context, kernel.OTPReservationWork) error {
	return identity.InvalidInputError{Field: "otp"}
}

func (p *firstPasswordMaterialOTP) CheckOTP(ctx context.Context, w kernel.OTPApplyWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	s, err := w.CommandSpec(p)
	if err != nil || s.Binding != b.Command || b.Plan != p.plan {
		return identity.InvalidInputError{Field: "otp"}
	}
	bearer, err := w.SessionToken(p)
	_, _, original, _ := p.command.PasswordFirstSetCustody()
	if err != nil || bearer.Token() != original.Token() {
		return identity.InvalidInputError{Field: "otp"}
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_test_first_password_otp WHERE tenant_id=$1 AND challenge_id=$2 AND command_id=$3 AND state='reserved' AND fingerprint=$4 AND attempt_id=$5 AND generation=$6::numeric AND version=$7::numeric AND expiry>clock_timestamp())`, string(b.Command.TenantID), b.Plan.ChallengeID, string(b.Command.CommandID), b.Fingerprint[:], b.Plan.AttemptID, strconv.FormatUint(b.Generation, 10), strconv.FormatUint(b.Plan.ExpectedVersion, 10))
	if err != nil {
		return err
	}
	defer rows.Close()
	var valid bool
	if !rows.Next() || rows.Scan(&valid) != nil || rows.Next() || rows.Err() != nil || !valid {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *firstPasswordMaterialOTP) FinalizeOTP(ctx context.Context, w kernel.OTPFinalizeWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	s, err := w.CommandSpec(p)
	if err != nil || s.Binding != b.Command || b.Plan != p.plan {
		return identity.InvalidInputError{Field: "otp"}
	}
	n, err := w.Exec(ctx, `UPDATE public.identity_test_first_password_otp SET state='finalized' WHERE tenant_id=$1 AND challenge_id=$2 AND command_id=$3 AND state='reserved' AND fingerprint=$4 AND attempt_id=$5 AND generation=$6::numeric AND version=$7::numeric AND expiry>clock_timestamp()`, string(b.Command.TenantID), b.Plan.ChallengeID, string(b.Command.CommandID), b.Fingerprint[:], b.Plan.AttemptID, strconv.FormatUint(b.Generation, 10), strconv.FormatUint(b.Plan.ExpectedVersion, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *firstPasswordMaterialOTP) ReleaseOTP(ctx context.Context, w kernel.OTPReleaseWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE public.identity_test_first_password_otp SET state='released',generation=$7::numeric WHERE tenant_id=$1 AND challenge_id=$2 AND command_id=$3 AND state='reserved' AND fingerprint=$4 AND attempt_id=$5 AND generation=$6::numeric`, string(b.Command.TenantID), b.Plan.ChallengeID, string(b.Command.CommandID), b.Fingerprint[:], b.Plan.AttemptID, strconv.FormatUint(b.PreviousGeneration, 10), strconv.FormatUint(b.Generation, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// firstPasswordMaterialOTPPlan is the consuming OTP custody frozen in the
// original plan: one attempt and challenge named by the command itself.
func firstPasswordMaterialOTPPlan(b identity.CommandBinding) kernel.OTPAttemptPlan {
	return kernel.OTPAttemptPlan{AttemptID: string(b.CommandID), AttemptFingerprint: [32]byte{1}, FingerprintKeyVersion: 1, ChallengeID: string(b.CommandID), ScopeDigest: [32]byte{2}, DigestKeyVersion: 1, ExpectedVersion: 1, Mode: kernel.OTPConsume}
}

// prepareFirstPasswordMaterialOTP freezes the OTP custody into plan, prepares
// it through the consuming path and issues the one challenge it reserves.
func prepareFirstPasswordMaterialOTP(ctx context.Context, pool *database.Pool, coordinator *kernel.Coordinator, otp *firstPasswordMaterialOTP, b identity.CommandBinding, plan kernel.CommandPlan) (kernel.CommandPlan, error) {
	otp.plan = firstPasswordMaterialOTPPlan(b)
	custody := otp.plan
	plan.OTP = &custody
	prepared, err := coordinator.PrepareOTPReservationPlan(b, otp.command, plan)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	if _, err := pool.Raw().Exec(ctx, firstPasswordMaterialOTPSQL); err != nil {
		return kernel.CommandPlan{}, err
	}
	_, err = pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_first_password_otp(tenant_id,challenge_id,command_id,state,version,expiry) VALUES($1,$2,$3,'issued',1,clock_timestamp()+interval '1 minute')`, string(b.TenantID), otp.plan.ChallengeID, string(b.CommandID))
	return prepared, err
}
