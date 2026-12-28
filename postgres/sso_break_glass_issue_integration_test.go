//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// Signed grants, journal and transaction are real. The existing SQL capability
// participant and this audit seam prove kernel atomicity, not production SSO
// authorization, capability storage interoperability or credential delivery.
type ssoBreakGlassIssueSQL struct {
	command                    identity.Command
	intent                     SSOBreakGlassIssueIntent
	issuer                     *issuanceSQLPhase
	grant                      capability.Grant
	denyFinal                  bool
	applies, finalChecks       int
	observedProvisionalEffects bool
}

func (*ssoBreakGlassIssueSQL) Descriptor() ContributorDescriptor {
	return SSOBreakGlassIssueDescriptor()
}

func (*ssoBreakGlassIssueSQL) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SSOBreakGlassIssueOperation()}
}

func (p *ssoBreakGlassIssueSQL) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	if command != p.command || plan.SubjectType != "organization" || plan.Lifecycle != nil || len(plan.Audits) != 1 ||
		plan.Audits[0].EventType != "identity.sso.issue_break_glass" || plan.CapabilityIssuance == nil || len(plan.CapabilityIssuance.Grants) != 1 {
		return invalidPlan()
	}
	return nil
}

func (p *ssoBreakGlassIssueSQL) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applies++
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := w.StageCapabilityIssuanceFor(p.issuer, 0, p.grant); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: SSOBreakGlassIssueOperation(), BeforeVersion: p.intent.PolicyVersion, AfterVersion: p.intent.PolicyVersion}, nil
}

func (p *ssoBreakGlassIssueSQL) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	p.finalChecks++
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	spec, _ := command.Feature()
	rows, err := w.Query(ctx, `SELECT
 (SELECT count(*) FROM public.identity_test_issuance WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_test_break_glass_audit WHERE command_id=$1 AND outcome=$2)`,
		string(spec.Binding.CommandID), int64(audit.OutcomeSucceeded))
	if err != nil {
		return err
	}
	var issued, audited int
	if !rows.Next() {
		rows.Close()
		return identity.UnavailableError{}
	}
	err = rows.Scan(&issued, &audited)
	extra, rowsErr := rows.Next(), rows.Err()
	rows.Close()
	if err != nil || extra || rowsErr != nil || issued != 1 || audited != 1 {
		return identity.UnavailableError{}
	}
	p.observedProvisionalEffects = true
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return nil
}

func (*ssoBreakGlassIssueSQL) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_issuance")
}

type ssoBreakGlassIssueAuditSQL struct{ domainAuditPhase }

func (*ssoBreakGlassIssueAuditSQL) PersistAudits(ctx context.Context, w Work) error {
	records, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, staged := range records {
		record := staged.Record
		attributes := record.Attributes()
		if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_break_glass_audit
 (event_id,command_id,action,subject_type,subject_id,actor_id,outcome,before_version,after_version,retention_class)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, record.ID(), attributes["command.id"], record.Action(),
			record.Subject().Type(), record.Subject().ID(), record.Actor().ID(), int64(record.Outcome()),
			attributes["aggregate.before_version"], attributes["aggregate.after_version"], attributes["retention.class"]); err != nil {
			return err
		}
	}
	return nil
}

func (*ssoBreakGlassIssueAuditSQL) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_break_glass_audit")
}

func TestSSOBreakGlassIssueAuditOnlyPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_issuance(
 command_id text UNIQUE NOT NULL,capability_id text PRIMARY KEY,proof_fingerprint bytea NOT NULL,replay_digest bytea NOT NULL,generation numeric NOT NULL);
CREATE TABLE public.identity_test_break_glass_audit(
 event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,action text NOT NULL,subject_type text NOT NULL,
 subject_id text NOT NULL,actor_id text NOT NULL,outcome smallint NOT NULL,before_version text NOT NULL,
 after_version text NOT NULL,retention_class text NOT NULL)`); err != nil {
		t.Fatal("install owned kernel issuance/audit fixture", err)
	}
	for _, mode := range []string{"commit", "final rejection"} {
		t.Run(mode, func(t *testing.T) {
			op := SSOBreakGlassIssueOperation()
			binding := codecBinding()
			commandID, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.CommandID, binding.AnonymousFlowID = commandID, ""
			binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
			binding.RecordID, binding.UserID = "break-glass-organization", "named-recovery-recipient"
			// The named recipient is the active user the break-glass grant is
			// issued to; issuance requires that user.
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, string(binding.TenantID), string(binding.UserID)); err != nil {
				t.Fatal("seed the named recipient's active user", err)
			}
			binding.ActorID, binding.ActorKind = "authenticated-owner", authorization.SubjectUser
			binding.PolicyID, binding.PolicyVersion, binding.CorrelationID = "break-glass-administration", 9, string(commandID)
			var primary time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primary); err != nil {
				t.Fatal(err)
			}
			issued := primary.UTC().Truncate(time.Second)
			intent := SSOBreakGlassIssueIntent{PolicyVersion: 7, IssuedAt: issued, ReasonDigest: sha256.Sum256([]byte("approved recovery exercise"))}
			fields, err := SSOBreakGlassIssueFields(intent)
			if err != nil {
				t.Fatal(err)
			}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
			if err != nil {
				t.Fatal(err)
			}
			issuer := &issuanceSQLPhase{}
			phase := &ssoBreakGlassIssueSQL{command: command, intent: intent, issuer: issuer, denyFinal: mode == "final rejection"}
			auditor := &ssoBreakGlassIssueAuditSQL{}
			registry, err := NewContributorRegistry([]Contributor{repository, auditor, phase, issuer})
			if err != nil {
				t.Fatal("register audit-only exact issuance participants", err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{MaximumDuration: 3 * time.Second,
				LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := coordinator.ResolveIssuancePrivacy(t.Context()); err != nil {
				t.Fatal("resolve issuance privacy", err)
			}
			key := bytes.Repeat([]byte{71}, 32)
			signer, err := capability.NewHMACSHA256Signer("break-glass-test", key)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := capability.NewHMACSHA256Verifier(key)
			if err != nil {
				t.Fatal(err)
			}
			payload := capability.Payload{Version: 1, Issuer: "https://identity.test", Audiences: []string{"identity.sso.break-glass"},
				Subject: string(binding.UserID), Resource: binding.RecordID, Operation: "identity.sso.break-glass.consume",
				IssuedAt: issued, NotBefore: issued, ExpiresAt: issued.Add(15 * time.Minute), ID: string(commandID),
				Tenant: string(binding.TenantID), CorrelationID: binding.CorrelationID, MaxUses: 1,
				Caveats: map[string]string{"sso.break-glass.policy-version": strconv.FormatUint(intent.PolicyVersion, 10)}}
			token, err := capability.Issue(ctx, payload, signer, capability.DefaultLimits())
			if err != nil {
				t.Fatal("sign real one-use recovery capability", err)
			}
			phase.grant, err = capability.Verify(ctx, token, capability.ResolverFunc(func(context.Context, string, capability.Algorithm) (capability.ResolvedKey, error) {
				return capability.ResolvedKey{Issuer: payload.Issuer, Verifier: verifier}, nil
			}), capability.VerifyOptions{Issuer: payload.Issuer, Now: issued, Limits: capability.DefaultLimits()})
			if err != nil {
				t.Fatal("verify real recovery grant", err)
			}
			issuance := issuanceTestPlan()
			issuance.Grants[0].CapabilityID, issuance.Grants[0].Purpose = payload.ID, capability.Purpose(payload.Operation)
			issuance.Grants[0].ExpiresAt, issuance.Grants[0].ProofFingerprint = payload.ExpiresAt, phase.grant.EnvelopeDigest()
			seed, err := securityMutationAudit(ctx, binding, 0, 0, issued,
				"committed", "identity.sso.issue_break_glass", "organization", binding.RecordID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := FeatureAuditBindingDigest(binding, op, "organization", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, CommandPlan{
				Contributors: registry.Descriptors(), SubjectType: "organization", Feature: &FeatureRegistration{Contributor: phase.Descriptor(), Operation: op},
				Audits: []AuditPlan{{EventType: "identity.sso.issue_break_glass", SchemaVersion: 1, BindingDigest: digest,
					RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}},
				CapabilityIssuance: issuance,
			})
			if err != nil {
				t.Fatal("prepare exact audit-only break-glass issue", err)
			}
			reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			defer coordinator.Abort(work, identity.UnavailableError{})
			result, executionErr := coordinator.ApplyFeature(ctx, work, command)
			if executionErr == nil {
				result, executionErr = coordinator.Commit(work, result)
			}
			want := 0
			expectedAudit := audit.OutcomeDenied
			if mode == "commit" {
				want = 1
				expectedAudit = audit.OutcomeSucceeded
				if executionErr != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
					result.Feature.BeforeVersion != intent.PolicyVersion || result.Feature.AfterVersion != intent.PolicyVersion {
					t.Fatal("unchanged enforcement policy issuance failed", executionErr)
				}
				_, replay, err := coordinator.ReserveCommand(ctx, binding, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || issuer.invocations != 1 || phase.applies != 1 {
					t.Fatal("committed original issue repeated signed-capability persistence", err)
				}
			} else {
				var forbidden identity.ForbiddenError
				if !errors.As(executionErr, &forbidden) || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("proven rollback must retain a denial receipt", executionErr, result.Outcome)
				}
			}
			if phase.finalChecks != 1 || !phase.observedProvisionalEffects || issuer.invocations != 1 {
				t.Fatal("final fence did not follow provisional signed grant and success audit")
			}
			var issuedCount, auditCount, successCount, lifecycleCount int
			err = pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.identity_test_issuance WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_test_break_glass_audit WHERE command_id=$1 AND outcome=$2
 AND action='identity.sso.issue_break_glass' AND subject_type='organization' AND subject_id=$3 AND actor_id=$4
 AND before_version='0' AND after_version='0' AND retention_class='protected'),
 (SELECT count(*) FROM public.identity_test_break_glass_audit WHERE command_id=$1 AND outcome=$5),
 (SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$1)`,
				string(commandID), int64(expectedAudit), binding.RecordID, string(binding.ActorID), int64(audit.OutcomeSucceeded)).Scan(&issuedCount, &auditCount, &successCount, &lifecycleCount)
			if err != nil || issuedCount != want || auditCount != 1 || successCount != want || lifecycleCount != 0 {
				t.Fatalf("audit-only atomicity issued=%d audited=%d successes=%d lifecycle=%d: %v", issuedCount, auditCount, successCount, lifecycleCount, err)
			}
		})
	}
}
