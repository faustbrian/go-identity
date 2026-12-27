//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// Reuse the native SQL challenge fixture to prove callback dispatch, current
// primary identifier admission and atomic rollback. This is not OTP-code or
// session authentication proof; those remain the real OTP owner's contract.
type otpVerifiedIdentifierOwner struct {
	sqlOTPReservation
	expected            VerifiedIdentifierAdmission
	phase               string
	foreign             bool
	skipPreflight       bool
	changeTerminalTuple bool
	checks              int
	denial              error
}

func (p *otpVerifiedIdentifierOwner) RecordOTPAttemptDenial(ctx context.Context, w OTPAttemptWork) (OTPAttemptDisposition, error) {
	p.checks++
	owner := OTPAttemptContributor(p)
	if p.foreign {
		owner = &otpVerifiedIdentifierOwner{}
	}
	p.denial = w.RequireVerifiedIdentifier(ctx, owner, p.expected)
	// An ignored error must still prevent the coordinator accepting this
	// provisional unchanged decision or any later participant effects.
	return OTPAttemptUnchanged, nil
}

func (p *otpVerifiedIdentifierOwner) reserveIdentifier(ctx context.Context, w OTPReservationWork) error {
	if p.phase != "reservation" {
		return nil
	}
	p.checks++
	owner := OTPReservationContributor(p)
	if p.foreign {
		owner = &otpVerifiedIdentifierOwner{}
	}
	p.denial = w.RequireVerifiedIdentifier(ctx, owner, p.expected)
	return p.denial
}

func (p *otpVerifiedIdentifierOwner) ReserveOTP(ctx context.Context, w OTPReservationWork) error {
	if err := p.reserveIdentifier(ctx, w); err != nil {
		return nil // Exercise coordinator rejection even when the owner ignores denial.
	}
	return p.sqlOTPReservation.ReserveOTP(ctx, w)
}

func (p *otpVerifiedIdentifierOwner) RebindOTP(ctx context.Context, w OTPReservationWork) error {
	if err := p.reserveIdentifier(ctx, w); err != nil {
		return nil
	}
	return p.sqlOTPReservation.RebindOTP(ctx, w)
}

func (p *otpVerifiedIdentifierOwner) CheckOTP(ctx context.Context, w OTPApplyWork) error {
	if p.phase != "apply" {
		return nil
	}
	p.checks++
	if p.skipPreflight && p.checks == 1 {
		return nil
	}
	owner := OTPReservationContributor(p)
	if p.foreign {
		owner = &otpVerifiedIdentifierOwner{}
	}
	expected := p.expected
	if p.changeTerminalTuple && p.checks > 1 {
		expected.User.CredentialAuthorityVersion++
	}
	p.denial = w.RequireVerifiedIdentifier(ctx, owner, expected)
	return nil // Ignoring this error must not permit protected feature effects.
}

func (p *otpVerifiedIdentifierOwner) FinalizeOTP(ctx context.Context, w OTPFinalizeWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE public.otp_reservation_fixture SET state='finalized' WHERE tenant_id=$1 AND challenge_id=$2 AND state='reserved' AND command_id=$3 AND fingerprint=$4 AND attempt_id=$5 AND generation=$6::numeric`, string(b.Command.TenantID), b.Plan.ChallengeID, string(b.Command.CommandID), b.Fingerprint[:], b.Plan.AttemptID, strconv.FormatUint(b.Generation, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *otpVerifiedIdentifierOwner) ReleaseOTP(ctx context.Context, w OTPReleaseWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE public.otp_reservation_fixture SET state='released' WHERE tenant_id=$1 AND challenge_id=$2 AND state='reserved' AND command_id=$3 AND fingerprint=$4 AND attempt_id=$5 AND generation=$6::numeric`, string(b.Command.TenantID), b.Plan.ChallengeID, string(b.Command.CommandID), b.Fingerprint[:], b.Plan.AttemptID, strconv.FormatUint(b.PreviousGeneration, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

type otpVerifiedIdentifierFeature struct {
	scopeFeatureParticipant
	mutation string
}

func (p *otpVerifiedIdentifierFeature) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := command.Feature()
	if _, err := w.OTPConsumption(p); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := w.Exec(ctx, `INSERT INTO identity.otp_domain_fixture(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mutation != "" {
		if _, err := w.Exec(ctx, p.mutation, string(spec.Binding.TenantID), string(spec.Binding.UserID)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}, nil
}

func (*otpVerifiedIdentifierFeature) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "identity.otp_domain_fixture")
}

func TestOTPVerifiedIdentifierPostgres(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.otp_reservation_fixture(tenant_id text PRIMARY KEY,challenge_id text NOT NULL,state text NOT NULL,command_id text,fingerprint bytea,attempt_id text,generation numeric,version numeric NOT NULL,expiry timestamptz NOT NULL);
CREATE TABLE identity.otp_domain_fixture(command_id text PRIMARY KEY);
CREATE TABLE identity.otp_domain_audit(command_id text NOT NULL,event_id text PRIMARY KEY,outcome text NOT NULL);
CREATE TABLE identity.otp_domain_outbox(command_id text PRIMARY KEY,event_id text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"attempt", "reservation", "apply"} {
		modes := []string{"exact", "foreign-owner", "foreign-tenant", "reassigned", "identifier-stale", "verification-stale", "reverified", "suppressed", "changed-address", "removed", "user-epoch", "identifier-epoch", "credential-epoch", "blocked"}
		if phase == "apply" {
			modes = append(modes, "credential-advanced-in-work", "identifier-mutated-in-work", "user-mutated-in-work", "identifier-epoch-mutated-in-work", "skipped-preflight", "changed-terminal-tuple")
		}
		for _, mode := range modes {
			t.Run(phase+"/"+mode, func(t *testing.T) {
				owner := &otpVerifiedIdentifierOwner{phase: phase, expected: originalOTPIdentifier(), foreign: mode == "foreign-owner"}
				owner.registered = owner
				_, command, plan := otpAttemptFixture(t, owner)
				spec, _ := command.Feature()
				spec.Binding.CommandID, _ = identity.NewCommandID()
				spec.Binding.TenantID = identity.TenantID("otp-identifier-" + phase + "-" + mode)
				b := spec.Binding
				feature := &otpVerifiedIdentifierFeature{scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}
				switch mode {
				case "credential-advanced-in-work":
					feature.mutation = `UPDATE identity.users SET version=version+1,credential_version=credential_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "identifier-mutated-in-work":
					feature.mutation = `UPDATE identity.identifiers SET canonical_value='mutated-in-work@example.test',version=version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "user-mutated-in-work":
					feature.mutation = `UPDATE identity.users SET authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "identifier-epoch-mutated-in-work":
					feature.mutation = `UPDATE identity.users SET identifier_version=identifier_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "skipped-preflight":
					owner.skipPreflight = true
				case "changed-terminal-tuple":
					owner.changeTerminalTuple = true
				}
				registry, err := NewContributorRegistry([]Contributor{repo, &otpDomainAudit{}, &otpDomainOutbox{}, feature, owner})
				if err != nil {
					t.Fatal(err)
				}
				coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
				if err != nil {
					t.Fatal(err)
				}
				plan.Contributors = registry.Descriptors()
				plan.Feature.Contributor = feature.Descriptor()
				plan.OTP.AttemptID = string(b.CommandID)
				plan.Audits[0].BindingDigest = securityAuditScopeDigest(b, &spec.Operation, plan.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
				command = codeCodecCommand(t, spec, "123456")
				plan, err = coordinator.PrepareOTPReservationPlan(b, command, plan)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES($1,$2,'active',101,13,17,19),($1,'another-user','active',1,13,17,19)`, string(b.TenantID), string(b.UserID)); err != nil {
					t.Fatal(err)
				}
				if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES($1,$2,'original-email','email','original@example.test','original@example.test',true,true,3,2,5,clock_timestamp())`, string(b.TenantID), string(b.UserID)); err != nil {
					t.Fatal(err)
				}
				if _, err = pool.Raw().Exec(ctx, `INSERT INTO public.otp_reservation_fixture(tenant_id,challenge_id,state,version,expiry) VALUES($1,$2,'issued',1,clock_timestamp()+interval '1 minute')`, string(b.TenantID), plan.OTP.ChallengeID); err != nil {
					t.Fatal(err)
				}
				mutation := ""
				switch mode {
				case "foreign-tenant":
					if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES($1,$2,'active',1,13,17,19)`, string(b.TenantID)+"-foreign", string(b.UserID)); err != nil {
						t.Fatal(err)
					}
					mutation = `UPDATE identity.identifiers SET tenant_id=tenant_id||'-foreign' WHERE tenant_id=$1 AND user_id=$2`
				case "reassigned":
					mutation = `UPDATE identity.identifiers SET user_id='another-user' WHERE tenant_id=$1 AND user_id=$2`
				case "identifier-stale":
					owner.expected.IdentifierVersion++
				case "verification-stale":
					owner.expected.VerificationVersion++
				case "reverified":
					mutation = `UPDATE identity.identifiers SET verification_version=verification_version+1,verified_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2`
				case "suppressed":
					mutation = `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=1,verified_at=NULL,verification_version=verification_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "changed-address":
					mutation = `UPDATE identity.identifiers SET canonical_value='changed@example.test',version=version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "removed":
					mutation = `DELETE FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2`
				case "user-epoch":
					mutation = `UPDATE identity.users SET authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "identifier-epoch":
					mutation = `UPDATE identity.users SET identifier_version=identifier_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "credential-epoch":
					mutation = `UPDATE identity.users SET credential_version=credential_version+1 WHERE tenant_id=$1 AND user_id=$2`
				case "blocked":
					mutation = `UPDATE identity.users SET status='suspended' WHERE tenant_id=$1 AND user_id=$2`
				}
				// Apply observes changes AFTER the separately committed OTP
				// reservation, proving that successful reservation is not a lease.
				var reservation Reservation
				if phase == "apply" {
					reservation, _, err = coordinator.ReserveOTPCommand(ctx, b, command, plan)
					if err != nil {
						t.Fatal(err)
					}
				}
				if mutation != "" {
					if _, err = pool.Raw().Exec(ctx, mutation, string(b.TenantID), string(b.UserID)); err != nil {
						t.Fatal(err)
					}
				}
				var result identity.CommandResult
				switch phase {
				case "attempt":
					result, err = coordinator.RecordOTPAttemptDenial(ctx, b, command, plan)
				case "reservation":
					reservation, result, err = coordinator.ReserveOTPCommand(ctx, b, command, plan)
				case "apply":
					w, beginErr := coordinator.Begin(ctx, reservation)
					if beginErr != nil {
						t.Fatal(beginErr)
					}
					defer coordinator.Abort(w, identity.UnavailableError{})
					result, err = coordinator.ApplyFeature(ctx, w, command)
					if err == nil && mode == "exact" {
						for _, query := range []string{
							`SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE NOWAIT`,
							`SELECT identifier_id FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id='original-email' FOR UPDATE NOWAIT`,
						} {
							writer, e := pool.Raw().Begin(ctx)
							if e != nil {
								t.Fatal(e)
							}
							var id string
							e = writer.QueryRow(ctx, query, string(b.TenantID), string(b.UserID)).Scan(&id)
							if rollbackErr := writer.Rollback(ctx); rollbackErr != nil {
								t.Fatal(rollbackErr)
							}
							var locked interface{ SQLState() string }
							if !errors.As(e, &locked) || locked.SQLState() != "55P03" {
								t.Fatal("native identifier admission released a required lock before commit", e)
							}
						}
					}
					if err == nil {
						result, err = coordinator.Commit(w, result)
					} else {
						result, err = coordinator.Abort(w, err)
					}
				}
				if owner.checks == 0 {
					t.Fatal("native coordinator did not invoke the identifier owner")
				}
				allow := mode == "exact" || mode == "credential-advanced-in-work"
				if allow {
					if owner.denial != nil {
						t.Fatal("same native owner denied its original verified identifier", owner.denial)
					}
					if phase == "attempt" {
						var conflict identity.ConflictError
						if !errors.As(err, &conflict) || result.Outcome != identity.CommitOutcomeConflict {
							t.Fatal("unchanged counted check did not roll back", err, result.Outcome)
						}
					} else if err != nil || phase == "apply" && result.Outcome != identity.CommitOutcomeCommitted || phase == "reservation" && reservation.state == nil {
						t.Fatal("same-owner native admission failed", err, result.Outcome)
					}
				} else if owner.denial == nil || err == nil {
					t.Fatal("ignored changed-identifier denial escaped native coordinator", err)
				}
				var state string
				var domain, outbox, credentials int
				if err = pool.Raw().QueryRow(ctx, `SELECT state,(SELECT count(*) FROM identity.otp_domain_fixture WHERE command_id=$2),(SELECT count(*) FROM identity.otp_domain_outbox WHERE command_id=$2),(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1) FROM public.otp_reservation_fixture WHERE tenant_id=$1`, string(b.TenantID), string(b.CommandID)).Scan(&state, &domain, &outbox, &credentials); err != nil {
					t.Fatal(err)
				}
				if phase == "apply" && allow {
					if state != "finalized" || domain != 1 || outbox != 1 {
						t.Fatal("same-owner admission did not commit atomic native effects")
					}
				} else if domain != 0 || outbox != 0 || phase == "apply" && state != "released" || phase != "apply" && mode != "exact" && state != "issued" {
					t.Fatal("denied native identifier admission persisted participant effects", state, domain, outbox)
				}
				if credentials != 0 {
					t.Fatal("verified passwordless identifier admission invented a credential")
				}
				if mode == "credential-advanced-in-work" {
					// The previous Work's retained locks/custody cannot authorize
					// a fresh transaction against the now-stale original epoch.
					fresh := spec
					fresh.Binding.CommandID, _ = identity.NewCommandID()
					freshCommand := codeCodecCommand(t, fresh, "123456")
					freshPlan := plan
					freshPlan.OTP = cloneOTPPlan(plan.OTP)
					freshPlan.OTP.AttemptID = string(fresh.Binding.CommandID)
					freshPlan.Audits = append([]AuditPlan(nil), plan.Audits...)
					freshPlan.Audits[0].BindingDigest = securityAuditScopeDigest(fresh.Binding, &fresh.Operation, freshPlan.SubjectType, fresh.Binding.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
					freshPlan, err = coordinator.PrepareOTPAttemptPlan(fresh.Binding, freshCommand, freshPlan)
					if err != nil {
						t.Fatal(err)
					}
					_, err = coordinator.RecordOTPAttemptDenial(ctx, fresh.Binding, freshCommand, freshPlan)
					if err == nil || owner.denial == nil {
						t.Fatal("fresh Work reused historical pre-mutation credential admission")
					}
				}
				if phase != "apply" {
					raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
					var journals int
					if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE command_id=$1`, raw).Scan(&journals); err != nil {
						t.Fatal(err)
					}
					if phase == "attempt" && journals != 0 || mode != "exact" && journals != 0 {
						t.Fatal("denied or unchanged native admission retained a command prefix")
					}
				}
			})
		}
	}
	t.Run("existing-feature-owner", func(t *testing.T) { testRecipientPostgres(t, ctx, pool) })
}
