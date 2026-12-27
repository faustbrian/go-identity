//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

// hookedPreparedPhase adds request-key preparation to the prepared test phase,
// so one owner runs both hook sides: ResolvePreparedRequestKey and
// ExecutePreparedFeature.
type hookedPreparedPhase struct {
	*preparedFeaturePhase
	prepared atomic.Int64
}

func (p *hookedPreparedPhase) PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
	p.prepared.Add(1)
	return []byte("hooked-original-input"), nil
}

func TestOperationHooksPreparedRequestIntegration(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	history, err := (PreparationMigrationSource{Base: RequestKeyPreparationMigrationSource{
		Base: RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_feature_audits(event_id text PRIMARY KEY,command_id text NOT NULL,event_index integer NOT NULL,retention_class text NOT NULL,UNIQUE(command_id,event_index));CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);CREATE TABLE public.identity_test_feature(tenant_id text,record_id text,command_id text UNIQUE,value text,PRIMARY KEY(tenant_id,record_id));`); err != nil {
		t.Fatal(err)
	}
	repo, err := NewRepository(pool, Config{MaximumDuration: time.Second, AttributeSchemas: []identity.AttributeSchema{storageSchema()}, ProfileSchema: ProfileSchemaRef{ID: "fields", Version: 1}})
	if err != nil {
		t.Fatal(err)
	}
	phase := &preparedFeaturePhase{}
	owner := &hookedPreparedPhase{preparedFeaturePhase: phase}
	phase.owner = owner
	registry, err := NewContributorRegistry([]Contributor{repo, &featureExecutionAuditPhase{}, &recoveryLifecyclePhase{}, owner})
	if err != nil {
		t.Fatal(err)
	}
	op := phase.FeatureOperations()[0]
	decision, beforeCalls := identity.BeforeHookReject, 0
	hook := &recordingOperationHook{before: func(in identity.BeforeHookInput) (identity.BeforeHookResult, error) {
		beforeCalls++
		if in.Context.OperationID != op.OperationID || in.Context.CommandID == "" || len(in.Fields) != 0 {
			t.Error("before hook saw the wrong context", in.Context.OperationID)
		}
		if decision == identity.BeforeHookReject {
			return identity.BeforeHookResult{Decision: decision, Reasons: []identity.PolicyReason{"blocked"}}, nil
		}
		return identity.BeforeHookResult{Decision: decision}, nil
	}}
	runner, err := identity.NewHookRunner([]identity.Hook{hook}, identity.HookRunnerConfig{MaximumDuration: time.Second, Reasons: []identity.PolicyReason{"blocked"}})
	if err != nil {
		t.Fatal(err)
	}
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	keys, err := NewRequestKeyConfig("operation-hooks", [32]byte{9}, policy)
	if err != nil {
		t.Fatal(err)
	}
	conf := CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
		RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, Hooks: runner, HookOperations: []string{op.OperationID}}
	for _, refused := range [][]string{{"identity.unregistered"}, {accountUnlinkRequestKeyOperation}, {identity.UserAnonymizeOperation}} {
		bad := conf
		bad.HookOperations = refused
		if got, err := NewCoordinatorWithRequestKeys(pool, registry, bad, keys); err == nil || got != nil {
			t.Fatal("selection without both hook sides accepted", refused)
		}
	}
	c, err := NewCoordinatorWithRequestKeys(pool, registry, conf, keys)
	if err != nil {
		t.Fatal(err)
	}
	feature := FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}
	spec := featureCodecSpec()
	scope := RequestKeyScope{TenantID: spec.Binding.TenantID, ActorID: spec.Binding.ActorID, ActorKind: spec.Binding.ActorKind, Method: "POST", RouteID: op.OperationID}
	caller := requestKeyCaller(scope)
	intent, err := identity.NewRequestIntent(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := func(name string) identity.IdempotencyKey {
		out, err := identity.NewIdempotencyKey([]byte(name))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	count := func(table string) int {
		var n int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// command builds the prepared command for one admitted command ID.
	command := func(id identity.CommandID) (identity.Command, CommandPlan) {
		s := featureCodecSpec()
		s.Operation, s.Binding.CommandID = op, id
		record, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		s.Binding.RecordID = string(record)
		s.Fields = []identity.FeatureField{{Name: "value", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-intent"}}}
		_, _, p := featurePlanFixture(t)
		p.Contributors = registry.Descriptors()
		p.Feature = &feature
		p.SubjectType = "session"
		p.Audits[0].RetentionClass = "standard"
		seed, err := securityMutationAudit(ctx, s.Binding, 0, 1, time.Now().UTC().Truncate(time.Microsecond), "committed", "session.issue", "session", s.Binding.RecordID, "standard", true)
		if err != nil {
			t.Fatal(err)
		}
		if p.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(s.Binding, s.Operation, "session", seed); err != nil {
			t.Fatal(err)
		}
		phase.declaration = p
		return featureCodecCommand(t, s), p
	}

	// A rejected Before writes no mapping, claim or preparation.
	_, _, err = c.ResolvePreparedRequestKey(ctx, scope, key("hooked-original"), intent, caller, feature, owner)
	if rejected, ok := errors.AsType[identity.HookRejectedError](err); !ok || len(rejected.Reasons) != 1 || beforeCalls != 1 || owner.prepared.Load() != 0 {
		t.Fatal("rejection did not stop before preparation", err, beforeCalls)
	}
	if count("identity.request_key_mappings") != 0 || count("identity.commands") != 0 {
		t.Fatal("rejected request left durable state")
	}
	// Entry points that skip Before refuse a selected operation.
	if _, err := c.ResolveRequestKey(ctx, scope, key("hooked-original"), intent, caller); err == nil || beforeCalls != 1 {
		t.Fatal("legacy request key bypassed the selected hook", err)
	}
	// A retry after rejection runs Before again.
	decision = identity.BeforeHookContinue
	admitted, _, err := c.ResolvePreparedRequestKey(ctx, scope, key("hooked-original"), intent, caller, feature, owner)
	if err != nil || beforeCalls != 2 || owner.prepared.Load() != 1 || count("identity.request_key_mappings") != 1 {
		t.Fatal("retry did not run before once", err, beforeCalls)
	}
	// A replay of the mapped key never runs Before.
	if again, _, err := c.ResolvePreparedRequestKey(ctx, scope, key("hooked-original"), intent, caller, feature, owner); err != nil || again != admitted || beforeCalls != 2 || owner.prepared.Load() != 1 {
		t.Fatal("key replay ran before or prepared again", err, beforeCalls)
	}

	observed := func(want identity.AttemptedCommitOutcome, replayed bool, id identity.CommandID) {
		t.Helper()
		got := hook.observed[len(hook.observed)-1]
		if got.Observation.Outcome != want || got.Observation.Replayed != replayed || got.Context.CommandID != id || got.Context.OperationID != op.OperationID {
			t.Fatal("after observed the wrong outcome", got.Observation, got.Context.CommandID)
		}
	}
	cmd, plan := command(admitted.Admission.CommandID)
	if result, err := c.ExecutePreparedFeature(ctx, cmd, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted || len(hook.observed) != 1 {
		t.Fatal("first execution", err, len(hook.observed))
	}
	observed(identity.AttemptedCommitOutcomeCommitted, false, admitted.Admission.CommandID)
	if result, err := c.ExecutePreparedFeature(ctx, cmd, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted || len(hook.observed) != 2 {
		t.Fatal("replayed execution", err, len(hook.observed))
	}
	observed(identity.AttemptedCommitOutcomeCommitted, true, admitted.Admission.CommandID)

	// A command no request key admitted cannot bypass Before: execution is
	// refused before any durable effect, and After observes nothing.
	unmapped, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	commands := count("identity.commands")
	cmd, plan = command(unmapped)
	if result, err := c.ExecutePreparedFeature(ctx, cmd, plan); err == nil || result.Outcome == identity.CommitOutcomeCommitted || len(hook.observed) != 2 || beforeCalls != 2 {
		t.Fatal("unkeyed execution of a hooked operation ran", err, result.Outcome, len(hook.observed), beforeCalls)
	}
	if count("identity.commands") != commands || count("public.identity_test_feature WHERE command_id='"+string(unmapped)+"'") != 0 {
		t.Fatal("refused unkeyed execution left durable state")
	}
	// A mapping under another tenant, actor or route does not admit the
	// command for this one.
	for name, m := range map[string][3]string{
		"other tenant": {"tenant-other", string(scope.ActorID), op.OperationID},
		"other actor":  {string(scope.TenantID), "actor-other", op.OperationID},
		"other route":  {string(scope.TenantID), string(scope.ActorID), "identity.other.route"},
	} {
		foreign, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(string(foreign))
		digest := sha256.Sum256([]byte(name))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 VALUES('operation-hooks',$1,$2,$3,'POST',$4,$5,$6,$5,1,'\x01')`, m[0], m[1], string(scope.ActorKind), m[2], digest[:], raw); err != nil {
			t.Fatal(name, err)
		}
		cmd, plan = command(foreign)
		if result, err := c.ExecutePreparedFeature(ctx, cmd, plan); err == nil || result.Outcome == identity.CommitOutcomeCommitted || len(hook.observed) != 2 {
			t.Fatal("a mapping for another scope admitted the hooked command", name, err)
		}
	}
	// A key mapped before hooks were enabled still runs, observed by After
	// without Before.
	plainConfig := conf
	plainConfig.Hooks, plainConfig.HookOperations = nil, nil
	plain, err := NewCoordinatorWithRequestKeys(pool, registry, plainConfig, keys)
	if err != nil {
		t.Fatal(err)
	}
	earlier, _, err := plain.ResolvePreparedRequestKey(ctx, scope, key("mapped-before-hooks"), intent, caller, feature, owner)
	if err != nil || beforeCalls != 2 {
		t.Fatal("unhooked mapping", err, beforeCalls)
	}
	cmd, plan = command(earlier.Admission.CommandID)
	if result, err := c.ExecutePreparedFeature(ctx, cmd, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted || len(hook.observed) != 3 || beforeCalls != 2 {
		t.Fatal("a key mapped before hooks did not run with After only", err, len(hook.observed), beforeCalls)
	}
	observed(identity.AttemptedCommitOutcomeCommitted, false, earlier.Admission.CommandID)

	// A recovered participant panic rolls back before commit; After observes
	// that final result exactly once.
	panicked, _, err := c.ResolvePreparedRequestKey(ctx, scope, key("hooked-panic"), intent, caller, feature, owner)
	if err != nil || beforeCalls != 3 {
		t.Fatal(err)
	}
	cmd, plan = command(panicked.Admission.CommandID)
	phase.afterApply = func() { panic("synthetic participant panic") }
	result, err := c.ExecutePreparedFeature(ctx, cmd, plan)
	phase.afterApply = nil
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || result.Outcome != identity.CommitOutcomeNotCommitted || len(hook.observed) != 4 {
		t.Fatal("recovered panic", result.Outcome, err, len(hook.observed))
	}
	observed(identity.AttemptedCommitOutcomeNotCommitted, false, panicked.Admission.CommandID)
	if count("public.identity_test_feature WHERE command_id='"+string(panicked.Admission.CommandID)+"'") != 0 {
		t.Fatal("panicked attempt left its effect")
	}
}
