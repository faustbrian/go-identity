//go:build integration

package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
)

// This scoped SQL fixture exercises the kernel's existing OTP transaction
// phases, not native OTP cryptography, session admission or password policy.
// Unlike the older sqlOTPDomain fixture, it retains joint first-password
// custody instead of relabelling it as generic one-code Feature custody.
type firstPasswordKernelOTPPhase struct {
	otpExecutionProbe
	command identity.Command
	plan    OTPAttemptPlan
}

func (p *firstPasswordKernelOTPPhase) ValidateOTPAttemptCommand(command identity.Command, plan OTPAttemptPlan) error {
	if command != p.command || plan != p.plan {
		return invalidWork()
	}
	_, metadata := command.PasswordFirstSetFeature()
	_, _, _, custody := command.PasswordFirstSetCustody()
	if !metadata || !custody || plan.Mode != OTPConsume {
		return invalidWork()
	}
	return nil
}

func (p *firstPasswordKernelOTPPhase) ReserveOTP(ctx context.Context, w OTPReservationWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	command, err := w.NativeCommand(p)
	if err != nil || p.ValidateOTPAttemptCommand(command, b.Plan) != nil {
		return invalidWork()
	}
	s, _ := command.PasswordFirstSetFeature()
	if s.Binding != b.Command || b.PreviousGeneration != 0 {
		return invalidWork()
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

func (*firstPasswordKernelOTPPhase) RebindOTP(context.Context, OTPReservationWork) error {
	return invalidWork()
}

func (p *firstPasswordKernelOTPPhase) CheckOTP(ctx context.Context, w OTPApplyWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	s, err := w.CommandSpec(p)
	if err != nil || s.Binding != b.Command || b.Plan != p.plan {
		return invalidWork()
	}
	bearer, err := w.SessionToken(p)
	_, _, original, _ := p.command.PasswordFirstSetCustody()
	if err != nil || bearer.Token() != original.Token() {
		return invalidWork()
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

func (p *firstPasswordKernelOTPPhase) FinalizeOTP(ctx context.Context, w OTPFinalizeWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	s, err := w.CommandSpec(p)
	if err != nil || s.Binding != b.Command || b.Plan != p.plan {
		return invalidWork()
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

func (p *firstPasswordKernelOTPPhase) ReleaseOTP(ctx context.Context, w OTPReleaseWork) error {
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
