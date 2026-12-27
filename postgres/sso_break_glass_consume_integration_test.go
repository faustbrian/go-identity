//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// The real journal/coordinator owns all transactions. Existing SQL capability
// and audit participants plus these scoped flow/session witnesses prove kernel
// atomicity, not SSO authentication or production adapter interoperability.
type ssoBreakGlassConsumeSQL struct {
	command              identity.Command
	intent               SSOBreakGlassConsumeIntent
	capability           CapabilityPlan
	mode                 string
	applies, checks      int
	observedFinalization bool
}

func (*ssoBreakGlassConsumeSQL) Descriptor() ContributorDescriptor {
	return SSOBreakGlassConsumeDescriptor()
}
func (*ssoBreakGlassConsumeSQL) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SSOBreakGlassConsumeOperation()}
}
func (p *ssoBreakGlassConsumeSQL) ValidateFeatureCommand(c identity.Command, plan CommandPlan) error {
	if c != p.command || plan.Lifecycle != nil || plan.SubjectType != "organization" {
		return invalidPlan()
	}
	return nil
}
func (p *ssoBreakGlassConsumeSQL) ValidateSSOBreakGlassConsumption(c identity.Command, proof CapabilityPlan) error {
	if c != p.command || proof != p.capability {
		return invalidPlan()
	}
	return nil
}
func (p *ssoBreakGlassConsumeSQL) ApplyFeature(ctx context.Context, w Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applies++
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	reserved, err := w.SSOBreakGlassRecoveryReservation(p)
	if err != nil || reserved.Plan != p.capability {
		return identity.FeatureReceipt{}, invalidWork()
	}
	b := reserved.Command
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	changed, err := w.Exec(ctx, `UPDATE public.identity_test_break_glass_flows SET state='consumed',command_id=$1
 WHERE preauth_id=$2 AND tenant_id=$3 AND organization_id=$4 AND recipient_id=$5
 AND issuance_command=$6 AND capability_id=$7 AND policy_version=$8::numeric AND state='issued' AND expires_at>clock_timestamp()`,
		string(b.CommandID), string(p.intent.PreAuthID), string(b.TenantID), b.RecordID, string(b.UserID),
		string(p.intent.IssuanceCommandID), p.intent.CapabilityID, strconv.FormatUint(p.intent.PolicyVersion, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if changed != 1 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	changed, err = w.Exec(ctx, `INSERT INTO public.identity_test_break_glass_sessions
 (session_id,command_id,tenant_id,organization_id,recipient_id,preauth_id,issuance_command,capability_id,policy_version,restricted,issued_at,expires_at)
 SELECT $1,$2,tenant_id,organization_id,recipient_id,preauth_id,issuance_command,capability_id,policy_version,true,$3,$4
 FROM public.identity_test_break_glass_flows WHERE preauth_id=$5 AND command_id=$2 AND state='consumed'`,
		string(p.intent.SessionID), string(b.CommandID), now, now.Add(time.Minute), string(p.intent.PreAuthID))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if changed != 1 {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	rows, err := w.Query(ctx, `SELECT s.session_id,s.preauth_id,s.issuance_command,s.capability_id,s.policy_version::text,
 s.issued_at,s.expires_at,f.expires_at FROM public.identity_test_break_glass_sessions s
 JOIN public.identity_test_break_glass_flows f USING(preauth_id) WHERE s.command_id=$1 AND s.restricted`, string(b.CommandID))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var effect SSOBreakGlassRecoveryEffect
	var sessionID, preAuthID, issuanceCommand, version string
	if !rows.Next() {
		rows.Close()
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	err = rows.Scan(&sessionID, &preAuthID, &issuanceCommand, &effect.CapabilityID, &version,
		&effect.IssuedAt, &effect.ExpiresAt, &effect.PreAuthExpiresAt)
	extra, rowsErr := rows.Next(), rows.Err()
	rows.Close()
	if err != nil || rowsErr != nil {
		return identity.FeatureReceipt{}, errors.Join(err, rowsErr)
	}
	if extra {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	effect.SessionID = identity.CommandID(sessionID)
	effect.PreAuthID = identity.PreAuthTransactionID(preAuthID)
	effect.IssuanceCommand = identity.CommandID(issuanceCommand)
	effect.PolicyVersion, err = strconv.ParseUint(version, 10, 64)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode != "missing stage marker" {
		if err := w.StageSSOBreakGlassRecoveryEffect(ctx, p, c, effect); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: SSOBreakGlassConsumeOperation(), BeforeVersion: p.intent.PolicyVersion, AfterVersion: p.intent.PolicyVersion}, nil
}
func (p *ssoBreakGlassConsumeSQL) CheckFeatureCommit(ctx context.Context, w Work, c identity.Command) error {
	p.checks++
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	b, _ := c.Feature()
	rows, err := w.Query(ctx, `SELECT
 (SELECT state='finalized' FROM identity.capability_recovery_fixture WHERE capability_id=$1),
 (SELECT count(*) FROM public.identity_test_break_glass_sessions WHERE command_id=$2 AND restricted),
 (SELECT count(*) FROM public.identity_test_break_glass_flows WHERE command_id=$2 AND state='consumed'),
 (SELECT count(*) FROM public.identity_test_break_glass_audit WHERE command_id=$2 AND action='identity.sso.use_break_glass' AND outcome=$3)`,
		p.intent.CapabilityID, string(b.Binding.CommandID), int64(audit.OutcomeSucceeded))
	if err != nil {
		return err
	}
	var finalized bool
	var sessions, flows, audits int
	if !rows.Next() {
		rows.Close()
		return identity.UnavailableError{}
	}
	err = rows.Scan(&finalized, &sessions, &flows, &audits)
	extra, rowsErr := rows.Next(), rows.Err()
	rows.Close()
	if err != nil || rowsErr != nil {
		return errors.Join(err, rowsErr)
	}
	if extra || !finalized || sessions != 1 || flows != 1 || audits != 1 {
		return identity.UnavailableError{}
	}
	p.observedFinalization = true
	if p.mode == "late denial" {
		return identity.ForbiddenError{}
	}
	return nil
}
func (*ssoBreakGlassConsumeSQL) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_break_glass_sessions")
}

func TestSSOBreakGlassConsumeAuditOnlyPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE identity.capability_recovery_fixture(
 tenant_id text NOT NULL,purpose text NOT NULL,capability_id text PRIMARY KEY,expiry timestamptz NOT NULL,
 state text NOT NULL,command_id text,fingerprint bytea,generation numeric);
CREATE TABLE public.identity_test_break_glass_flows(
 preauth_id text PRIMARY KEY,tenant_id text NOT NULL,organization_id text NOT NULL,recipient_id text NOT NULL,
 issuance_command text NOT NULL,capability_id text NOT NULL,policy_version numeric NOT NULL,
 expires_at timestamptz NOT NULL,state text NOT NULL,command_id text);
CREATE TABLE public.identity_test_break_glass_sessions(
 session_id text PRIMARY KEY,command_id text UNIQUE NOT NULL,tenant_id text NOT NULL,organization_id text NOT NULL,
 recipient_id text NOT NULL,preauth_id text NOT NULL,issuance_command text NOT NULL,capability_id text NOT NULL,
 policy_version numeric NOT NULL,restricted bool NOT NULL CHECK(restricted),issued_at timestamptz NOT NULL,expires_at timestamptz NOT NULL);
CREATE TABLE public.identity_test_break_glass_audit(
 event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,action text NOT NULL,subject_type text NOT NULL,
 subject_id text NOT NULL,actor_id text NOT NULL,outcome smallint NOT NULL,before_version text NOT NULL,
 after_version text NOT NULL,retention_class text NOT NULL)`); err != nil {
		t.Fatal("install scoped kernel consume witnesses", err)
	}
	for _, mode := range []string{"commit", "late denial", "missing stage marker"} {
		t.Run(mode, func(t *testing.T) {
			binding, intent := breakGlassConsumeFixture(t)
			fields, err := SSOBreakGlassConsumeFields(intent)
			if err != nil {
				t.Fatal(err)
			}
			op := SSOBreakGlassConsumeOperation()
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
			if err != nil {
				t.Fatal(err)
			}
			var now time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			proof := CapabilityPlan{CapabilityID: intent.CapabilityID, Purpose: "identity.sso.break-glass.consume",
				ExpiresAt: now.UTC().Truncate(time.Second).Add(15 * time.Minute), MaxUses: 1,
				ReplayDigest: [32]byte{2}, ReplayKeyVersion: 1, ProofFingerprint: [32]byte{3}}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.capability_recovery_fixture VALUES($1,$2,$3,$4,'issued',NULL,NULL,NULL)`,
				string(binding.TenantID), string(proof.Purpose), proof.CapabilityID, proof.ExpiresAt); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_break_glass_flows VALUES($1,$2,$3,$4,$5,$6,$7::numeric,$8,'issued',NULL)`,
				string(intent.PreAuthID), string(binding.TenantID), binding.RecordID, string(binding.UserID), string(intent.IssuanceCommandID),
				intent.CapabilityID, strconv.FormatUint(intent.PolicyVersion, 10), now.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
			phase := &ssoBreakGlassConsumeSQL{command: command, intent: intent, capability: proof, mode: mode}
			consumer := &emailVerificationCapabilityPhase{}
			registry, err := NewContributorRegistry([]Contributor{repository, &ssoBreakGlassIssueAuditSQL{}, phase, consumer})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
				CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			seed, err := securityMutationAudit(ctx, binding, intent.PolicyVersion, intent.PolicyVersion, now, "committed",
				"identity.sso.use_break_glass", "organization", binding.RecordID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := FeatureAuditBindingDigest(binding, op, "organization", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, CommandPlan{Contributors: registry.Descriptors(),
				Feature: &FeatureRegistration{Contributor: phase.Descriptor(), Operation: op}, SubjectType: "organization",
				SSOBreakGlassPolicyVersion: intent.PolicyVersion, SSOBreakGlassConsumption: &intent, Capability: &proof,
				Audits: []AuditPlan{{EventType: "identity.sso.use_break_glass", SchemaVersion: 1, BindingDigest: digest,
					RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
			if err != nil {
				t.Fatal("prepare exact restricted consume plan", err)
			}
			reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil {
				t.Fatal("reserve exact recovery capability", err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			defer coordinator.Abort(work, identity.UnavailableError{})
			result, executionErr := coordinator.ApplyFeature(ctx, work, command)
			applyErr := executionErr
			if mode != "missing stage marker" && applyErr != nil {
				var invalid identity.InvalidInputError
				_ = errors.As(applyErr, &invalid)
				t.Fatalf("provisional recovery failed: %v; field=%s", applyErr, invalid.Field)
			}
			if executionErr == nil {
				result, executionErr = coordinator.Commit(work, result)
			} else {
				result, executionErr = coordinator.Abort(work, executionErr)
			}
			want := 0
			if mode == "commit" {
				want = 1
				if executionErr != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
					result.Feature.BeforeVersion != 7 || result.Feature.AfterVersion != 7 {
					t.Fatalf("restricted recovery did not commit unchanged policy receipt: apply=%v completed=%v applies=%d checks=%d", applyErr, executionErr, phase.applies, phase.checks)
				}
				_, replay, err := coordinator.ReserveCommand(ctx, binding, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature || phase.applies != 1 || phase.checks != 1 {
					t.Fatal("matching replay reran the restricted native effect or changed original receipt", err)
				}
			} else {
				if executionErr == nil || result.Outcome != identity.CommitOutcomeNotCommitted || result.AuditEventID != "" {
					t.Fatal("denied recovery returned a committed receipt", executionErr)
				}
				if mode == "late denial" {
					var forbidden identity.ForbiddenError
					if !errors.As(executionErr, &forbidden) || phase.checks != 1 || !phase.observedFinalization {
						t.Fatalf("late denial did not follow provisional finalization: apply=%v completed=%v applies=%d checks=%d", applyErr, executionErr, phase.applies, phase.checks)
					}
				} else if phase.checks != 0 {
					t.Fatal("missing recovery marker reached final native approval")
				}
			}
			if phase.applies != 1 {
				t.Fatal("native recovery effect did not run exactly once")
			}
			var proofState, flowState string
			var sessions, audits, issueAudits, events int
			err = pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state FROM identity.capability_recovery_fixture WHERE capability_id=$1),
 (SELECT state FROM public.identity_test_break_glass_flows WHERE preauth_id=$2),
 (SELECT count(*) FROM public.identity_test_break_glass_sessions WHERE command_id=$3 AND restricted),
 (SELECT count(*) FROM public.identity_test_break_glass_audit WHERE command_id=$3 AND action='identity.sso.use_break_glass' AND outcome=$4 AND before_version='7' AND after_version='7' AND retention_class='protected'),
 (SELECT count(*) FROM public.identity_test_break_glass_audit WHERE command_id=$3 AND action='identity.sso.issue_break_glass'),
 (SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$3)`, intent.CapabilityID, string(intent.PreAuthID), string(binding.CommandID), int64(audit.OutcomeSucceeded)).Scan(&proofState, &flowState, &sessions, &audits, &issueAudits, &events)
			if err != nil || sessions != want || audits != want || issueAudits != 0 || events != 0 {
				t.Fatal("restricted flow/session/use-only audit atomicity failed", err)
			}
			if want == 1 {
				if proofState != "finalized" || flowState != "consumed" || !phase.observedFinalization {
					t.Fatal("committed recovery omitted original proof burn or browser consumption")
				}
			} else if proofState == "consuming" || proofState == "finalized" || flowState != "issued" {
				t.Fatal("denied recovery retained provisional proof or flow consumption")
			}
		})
	}
}
