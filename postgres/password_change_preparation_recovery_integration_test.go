//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

// This kernel fixture uses the native password declaration shape and opaque
// retained bytes. It does not authenticate a password, proof or envelope.
func TestPasswordChangePreparationNegativeRecovery(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, preparationSchemaSQL+admissionPreparationSchemaSQL+counterPreparationSchemaSQL); err != nil {
		t.Fatal(err)
	}
	owner := &preparedReplacementPhase{replacementNativePhase: &replacementNativePhase{}}
	auditing := &anonymousCreationAuditPhase{}
	registry, err := NewContributorRegistry([]Contributor{repo, auditing, &replacementOutboxPhase{}, owner, &invitationPreparationCounterProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	config := CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
		QueryPolicy: &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9,
			Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			})}}
	c, err := NewCoordinator(pool, registry, config)
	if err != nil {
		t.Fatal(err)
	}
	b := codecBinding()
	b.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b.ActorID, b.RecordID = identity.ActorID(b.UserID), "original-password"
	op := owner.FeatureOperations()[0]
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	intent := CredentialReplacementIntent{Credential: identity.CredentialRef{ID: identity.CredentialID(b.RecordID), TenantID: b.TenantID,
		UserID: b.UserID, Kind: identity.CredentialPassword, Owner: op.Owner, Version: 7}, ExpectedUserVersion: 11, ExpectedAuthorityVersion: 13}
	fields, err := CredentialReplacementFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	original := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	_, _, plan := featurePlanFixture(t)
	plan.Contributors, plan.SubjectType, plan.Feature = registry.Descriptors(), "credential", &FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 3, Fingerprint: [32]byte{9}}
	plan.Lifecycle = &LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: 7, AfterVersion: 8}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = op.OperationID, "protected"
	seed, err := securityMutationAudit(ctx, b, 7, 8, time.Now().UTC().Truncate(time.Microsecond), "committed", op.OperationID, "credential", b.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, op, "credential", seed)
	if err != nil {
		t.Fatal(err)
	}
	q, admitted, phase, err := c.prepareFeaturePreparation(original, plan)
	if err != nil {
		t.Fatal("original native password declaration", err)
	}
	_, receipt, err := c.startFeaturePreparation(ctx, original, q, admitted, phase, [16]byte{1}, true)
	if err != nil || receipt.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("original profile-4 preparation", receipt.Outcome, err)
	}
	id, err := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	opaque := []byte("opaque original password-change output")
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_started_generation=generation,
preparation_ciphertext_generation=generation,preparation_ciphertext=$2 WHERE command_id=$1`, id, opaque); err != nil {
		t.Fatal(err)
	}
	query, caller := queryInputs(b)
	snapshot := func() string {
		t.Helper()
		var wire string
		if err := pool.Raw().QueryRow(ctx, `SELECT row_to_json(j)::text FROM identity.commands j WHERE command_id=$1`, id).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		return wire
	}
	live := snapshot()
	got, err := c.RecoverFeatureCommand(ctx, query, caller)
	if err != nil || got.Binding != b || got.Outcome != identity.CommitOutcomeInProgress || snapshot() != live {
		t.Fatal("live original preparation must remain observational", got.Outcome, err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET created_at=clock_timestamp()-interval '3 seconds',
heartbeat_at=clock_timestamp()-interval '2 seconds',updated_at=clock_timestamp()-interval '2 seconds',
lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	expired := snapshot()
	observed, err := c.readCommand(ctx, b.CommandID)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []int16{1, 2, 3} {
		other := observed
		other.preparationProfile = &profile
		if _, _, err := observedCommandPlan(b, &op, other); err == nil {
			t.Fatal("undeclared or non-native preparation profile admitted", profile)
		}
	}
	wrongFingerprint := observed
	wrongFingerprint.fingerprint = bytes.Repeat([]byte{7}, 32)
	if _, _, err := observedCommandPlan(b, &op, wrongFingerprint); err == nil {
		t.Fatal("declaration admitted against another claim fingerprint")
	}
	wrongBinding := b
	wrongBinding.RecordID = "other-password"
	if _, _, err := observedCommandPlan(wrongBinding, &op, observed); err == nil {
		t.Fatal("declaration admitted against another original binding")
	}
	for _, scenario := range []struct {
		name   string
		change func(*CommandPlan)
	}{
		{"owner-version", func(p *CommandPlan) {
			p.Feature.Contributor.Version++
			p.Contributors[3] = p.Feature.Contributor
		}},
		{"subject", func(p *CommandPlan) { p.SubjectType = "session" }},
		{"lifecycle", func(p *CommandPlan) { p.Lifecycle.EventType = "password.other.v1" }},
		{"audit", func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{"missing-counters", func(p *CommandPlan) {
			p.CommandCounters = nil
			p.Contributors = p.Contributors[:4]
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			otherPlan := admitted.snapshot()
			scenario.change(&otherPlan)
			wire, err := encodeFeaturePlan(b, [32]byte(observed.fingerprint), otherPlan)
			if err != nil {
				t.Fatal("variant must be structurally valid but outside native password preparation", err)
			}
			other := observed
			other.declaration = wire
			if _, _, err := observedCommandPlan(b, &op, other); err == nil {
				t.Fatal("non-native password declaration admitted")
			}
		})
	}
	for _, change := range []func(*identity.RecoveryQuery){
		func(q *identity.RecoveryQuery) { q.TenantID = "other" },
		func(q *identity.RecoveryQuery) { q.UserID = "other" },
		func(q *identity.RecoveryQuery) { q.ActorID = "other" },
		func(q *identity.RecoveryQuery) { q.RecordID = "other" },
	} {
		foreign := query
		change(&foreign)
		if result, err := c.RecoverFeatureCommand(ctx, foreign, callerForQuery(caller, foreign)); err == nil || result.Binding.CommandID != "" || snapshot() != expired {
			t.Fatal("foreign scope changed original preparation", result.Outcome, err)
		}
	}
	got, err = c.RecoverFeatureCommand(ctx, query, caller)
	if !errors.As(err, new(identity.UnavailableError)) || got.Binding != b || got.Outcome != identity.CommitOutcomeNotCommitted || got.Feature == nil || got.Feature.Operation != op {
		t.Fatal("expired exact preparation must retain its original negative receipt", got.Outcome, err)
	}
	settled := snapshot()
	again, err := c.RecoverFeatureCommand(ctx, query, caller)
	if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(got, again) || snapshot() != settled {
		t.Fatal("exact retry changed original receipt", again.Outcome, err)
	}
	var output []byte
	var started, generation string
	var audits, successes, lifecycle, users, credentials int
	if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,preparation_started_generation::text,preparation_ciphertext_generation::text,
(SELECT count(*) FROM public.identity_test_audits WHERE command_id=$2),
(SELECT count(*) FROM public.identity_test_audits WHERE command_id=$2 AND succeeded),
(SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$2),
(SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.credential_references)
FROM identity.commands WHERE command_id=$1`, id, string(b.CommandID)).Scan(&output, &started, &generation, &audits, &successes, &lifecycle, &users, &credentials); err != nil || !bytes.Equal(output, opaque) || started != "1" || generation != "1" || audits != 1 || successes != 0 || lifecycle != 0 || users != 0 || credentials != 0 || owner.generated != 0 || owner.restored != 0 {
		t.Fatal("negative recovery changed custody or performed a successful replacement", err)
	}
}
