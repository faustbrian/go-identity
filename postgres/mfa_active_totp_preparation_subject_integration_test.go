//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// These exercise the real start transaction using a trusted kernel participant.
// They do not replace native session/factor interoperability acceptance.
func TestActiveTOTPPreparationFailedAdmissionOrFirstWriteLeavesNoAttribution(t *testing.T) {
	for _, mode := range []string{"failed-admit", "conflicted-first-write"} {
		t.Run(mode, func(t *testing.T) {
			ctx, pool := lifecyclePositionDatabase(t)
			privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
			preparation := PreparationMigrationSource{Base: privacy, Version: 12}
			admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 13}
			counters := CounterPreparationMigrationSource{Base: admission, Version: 14}
			installUnlinkPreparationHistory(t, ctx, pool, counters)
			if _, err := pool.Raw().Exec(ctx, mfaDirectOriginAttributionSQL); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1)`); err != nil {
				t.Fatal(err)
			}
			if mode == "conflicted-first-write" {
				// Simulate the exact CAS UPDATE being suppressed after real Admit.
				// The production path must return Conflict, not commit an unlabelled
				// declaration or generation marker.
				if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_test_totp_association() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
CREATE TRIGGER reject_test_totp_association BEFORE UPDATE ON identity.commands
FOR EACH ROW WHEN (NEW.mfa_direct_origin_subject_id IS NOT NULL)
EXECUTE FUNCTION public.reject_test_totp_association()`); err != nil {
					t.Fatal(err)
				}
			}
			c, probe, command, q, selection := activeTOTPSubjectFixture(t)
			base, _, plan := featurePlanFixture(t)
			entries := []Contributor{base.registry.state.entries[0].contributor, base.registry.state.entries[1].contributor, base.registry.state.entries[2].contributor, probe, &commandCounterProbe{}}
			registry, err := NewContributorRegistry(entries)
			if err != nil {
				t.Fatal(err)
			}
			c.registry, c.pool = registry, pool
			c.keys = claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}
			c.leaseDuration, c.maximumDuration = time.Minute, 5*time.Second
			plan.Feature, plan.SubjectType, plan.CommandCounters = selection.Feature, "factor", selection.CommandCounters
			plan.Contributors = registry.Descriptors()
			plan.Lifecycle = &LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: 1, AfterVersion: 2}
			plan.Audits[0].EventType, plan.Audits[0].RetentionClass = q.purpose, "protected"
			spec, _ := command.Feature()
			admitted := &admittedKernelPlan{registry: registry.state, binding: spec.Binding, feature: plan.Feature,
				contributors: registry.state.entries, audits: plan.Audits, lifecycle: plan.Lifecycle,
				counters: plan.CommandCounters, subjectType: plan.SubjectType,
				fingerprint: claimFingerprint(c.keys.retained[1], q.canonical)}
			probe.deny = mode == "failed-admit"
			probe.requireUnattributed = true
			bounded, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			_, _, err = c.startFeaturePreparation(bounded, command, q, admitted, probe, [16]byte{7}, true)
			if !probe.admitted {
				t.Fatal("fixture did not reach actual scoped admission", err)
			}
			if mode == "failed-admit" {
				var denied identity.ForbiddenError
				if !errors.As(err, &denied) {
					t.Fatal("failed Admit was not preserved", err)
				}
			} else {
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) {
					t.Fatal("first association CAS was not reached or did not fail closed", err)
				}
			}
			key, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
			var commands, claims int
			if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity.commands WHERE command_id=$1),
(SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1)`, key).Scan(&commands, &claims); err != nil {
				t.Fatal(err)
			}
			if commands != 0 || claims != 0 {
				t.Fatal("failed admission or first write persisted partial attribution/claim")
			}
		})
	}
}
