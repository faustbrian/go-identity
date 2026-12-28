//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type oneTapRetirementApplicationPolicy struct{}

func (oneTapRetirementApplicationPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if r.Action != authorization.Action(kernel.OneTapOriginRetirementOperation().OperationID) {
		return (oneTapStartApplicationPolicy{}).Evaluate(ctx, r)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if r.Tenant == oneTapStartTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == oneTapStartActor && r.Resource.Type == "identity.anonymous-flow" && r.Resource.ID != "" {
		return authorization.Decision{Outcome: authorization.Allow}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny}, nil
}

type oneTapRetirementTestTx struct{ pgx.Tx }

func (tx oneTapRetirementTestTx) Exec(ctx context.Context, statement string, args ...any) (int64, error) {
	tag, err := tx.Tx.Exec(ctx, statement, args...)
	return tag.RowsAffected(), err
}

// oneTapRetirementFixture installs the native One Tap, provider-authority and
// disable-cascade owners and registers one enabled provider connection.
type oneTapRetirementFixture struct {
	ctx      context.Context
	pool     *database.Pool
	config   OneTapStartConfig
	start    *OneTapStartService
	operator *ProviderAuthorityOperator
	key      ProviderAuthorityKey
	register ProviderAuthorityChange
}

func newOneTapRetirementFixture(t *testing.T) oneTapRetirementFixture {
	t.Helper()
	ctx, pool, _, _, _, _, config := oneTapNativeCallbackFixtureWithStart(t, true)
	config, operator, key, register := withOneTapRetirementAuthority(t, ctx, pool, config)
	start, err := NewAssertionOneTapStartService(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	return oneTapRetirementFixture{ctx: ctx, pool: pool, config: config, start: start, operator: operator, key: key, register: register}
}

// withOneTapRetirementAuthority installs the provider-authority and
// disable-cascade history, registers the configured provider at epoch 11 and
// selects it, and admits the retirement operation in the fixture policy.
func withOneTapRetirementAuthority(t *testing.T, ctx context.Context, pool *database.Pool, config OneTapStartConfig) (OneTapStartConfig, *ProviderAuthorityOperator, ProviderAuthorityKey, ProviderAuthorityChange) {
	t.Helper()
	for _, source := range []migrations.Source{ProviderAuthorityMigrationSource{Schema: config.Schema, Version: 90}, ProviderDisableCascadeMigrationSource{Schema: config.Schema, Version: 91}, ProviderAuthorityOneTapProfileMigrationSource{Schema: config.Schema, Version: 92, ValidationVersion: 93}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	authority, err := NewProviderAuthority(pool, config.Schema, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := NewProviderAuthorityOperator(authority, config.Issuance.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	key := ProviderAuthorityKey{TenantID: config.TenantID, ProviderID: config.Provider.ID()}
	register := ProviderAuthorityChange{Key: key, Next: ProviderAuthorityState{Version: 11, ProfileVersion: config.Provider.Profile().Version, Enabled: true}, CommandID: providerAuthorityCommand(t)}
	if _, err := operator.Apply(ctx, register); err != nil {
		t.Fatal(err)
	}
	config.ProviderAuthority, err = NewOneTapProviderAuthority(authority, key, 11)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: oneTapStartPolicy, Revision: 9, Evaluator: oneTapRetirementApplicationPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	service, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	query, admission := *config.Coordinator.QueryPolicy, *config.Coordinator.AdmissionPolicy
	query.Authorization, admission.Authorization = service, service
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &query, &admission
	return config, operator, key, register
}

// startOneTapRetirementOriginal issues one original flow through real Start.
func (f oneTapRetirementFixture) startOriginal(t *testing.T, name string) (identity.CommandID, identity.PreAuthTransactionID, session.PreAuthTransaction, identity.CommandBinding) {
	t.Helper()
	_, request := oneTapStartIntegrationRequest(t, name)
	result, err := f.start.Start(f.ctx, request)
	flow, ok := result.Browser()
	if err != nil || !ok {
		t.Fatal("current original epoch did not issue", err)
	}
	record, err := sessionpg.ReadProviderPreAuth(f.ctx, f.pool.Raw(), f.config.Session, f.config.TenantID, flow.FlowID, f.start.selected)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.OneTapStartOperation()
	binding := identity.CommandBinding{CommandID: result.CommandID, CorrelationID: string(result.CommandID), TenantID: f.config.TenantID,
		ActorID: f.config.Issuance.ActorID, ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(flow.FlowID), RecordID: string(flow.FlowID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: f.config.Issuance.PolicyID, PolicyVersion: f.config.Issuance.PolicyVersion}
	return result.CommandID, flow.FlowID, record, binding
}

func TestOneTapOriginRetirementProviderDisableConsumesOriginalPendingAndReserved(t *testing.T) {
	f := newOneTapRetirementFixture(t)
	ctx, pool, config, start, operator, key, register := f.ctx, f.pool, f.config, f.start, f.operator, f.key, f.register
	type original struct {
		request OneTapOriginRetirementRequest
		record  session.PreAuthTransaction
	}
	var originals []original
	for _, state := range []string{"pending", "reserved"} {
		_, request := oneTapStartIntegrationRequest(t, "retirement-original-"+state)
		result, err := start.Start(ctx, request)
		flow, ok := result.Browser()
		if err != nil || !ok {
			t.Fatal("current original epoch did not issue", err)
		}
		record, err := sessionpg.ReadProviderPreAuth(ctx, pool.Raw(), config.Session, config.TenantID, flow.FlowID, start.selected)
		if err != nil {
			t.Fatal(err)
		}
		op := kernel.OneTapStartOperation()
		binding := identity.CommandBinding{CommandID: result.CommandID, CorrelationID: string(result.CommandID), TenantID: config.TenantID,
			ActorID: config.Issuance.ActorID, ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(flow.FlowID), RecordID: string(flow.FlowID),
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: config.Issuance.PolicyID, PolicyVersion: config.Issuance.PolicyVersion}
		if state == "reserved" {
			// Model the durable interrupted reservation using the real session
			// transition. This does not claim that a callback authenticated.
			callback, err := oneTapCallbackBinding(binding)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if err := sessionpg.ReserveAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{tx}, config.Session, record, start.selected,
				sessionpg.PreAuthUse{Command: callback, Fingerprint: [32]byte{37}, Generation: 1}); err != nil {
				t.Fatal("reserve the exact original pre-auth", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		originals = append(originals, original{request: OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: result.CommandID, FlowID: flow.FlowID}, record: record})
	}
	// A callback already consumed this original before the provider was disabled.
	_, consumedRequest := oneTapStartIntegrationRequest(t, "retirement-original-consumed")
	consumedResult, err := start.Start(ctx, consumedRequest)
	consumedFlow, ok := consumedResult.Browser()
	if err != nil || !ok {
		t.Fatal("current original epoch did not issue", err)
	}
	consumedRecord, err := sessionpg.ReadProviderPreAuth(ctx, pool.Raw(), config.Session, config.TenantID, consumedFlow.FlowID, start.selected)
	if err != nil {
		t.Fatal(err)
	}
	{
		op := kernel.OneTapStartOperation()
		binding := identity.CommandBinding{CommandID: consumedResult.CommandID, CorrelationID: string(consumedResult.CommandID), TenantID: config.TenantID,
			ActorID: config.Issuance.ActorID, ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(consumedFlow.FlowID), RecordID: string(consumedFlow.FlowID),
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: config.Issuance.PolicyID, PolicyVersion: config.Issuance.PolicyVersion}
		callback, err := oneTapCallbackBinding(binding)
		if err != nil {
			t.Fatal(err)
		}
		use := sessionpg.PreAuthUse{Command: callback, Fingerprint: [32]byte{41}, Generation: 1}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if err := sessionpg.ReserveAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{tx}, config.Session, consumedRecord, start.selected, use); err != nil {
			t.Fatal(err)
		}
		if err := sessionpg.FinalizeAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{tx}, config.Session, consumedRecord, start.selected, use); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// A callback is in flight on this original when the provider is disabled.
	_, racingRequest := oneTapStartIntegrationRequest(t, "retirement-original-racing")
	racingResult, err := start.Start(ctx, racingRequest)
	racingFlow, ok := racingResult.Browser()
	if err != nil || !ok {
		t.Fatal("current original epoch did not issue", err)
	}
	racingRecord, err := sessionpg.ReadProviderPreAuth(ctx, pool.Raw(), config.Session, config.TenantID, racingFlow.FlowID, start.selected)
	if err != nil {
		t.Fatal(err)
	}
	disable := ProviderAuthorityChange{Key: key, ExpectedVersion: 11, Next: ProviderAuthorityState{Version: 12, ProfileVersion: register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}
	disabled, err := operator.ApplyDisableCascade(ctx, disable, 0)
	if err != nil {
		t.Fatal("commit the authoritative provider-disable generation", err)
	}
	for i := range originals {
		originals[i].request.SourceCommandID, originals[i].request.CascadeID = disabled.Disable.CommandID, disabled.CascadeID
	}
	assertOriginal := func(o original, retired bool) {
		t.Helper()
		flow, _ := base64.RawURLEncoding.Strict().DecodeString(string(o.request.FlowID))
		retirement, _ := base64.RawURLEncoding.Strict().DecodeString(string(o.request.CommandID))
		var consumed, erased, revoked, checkpoint bool
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='consumed' AND version=issued_version+2 AND command_id=$3 FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT proof_ciphertext IS NULL AND erased_at IS NOT NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$4),
 (SELECT state='revoked' AND uses=0 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$5 AND purpose='identity.oauth.onetap-callback'),
 EXISTS(SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND command_id=$3 AND purpose='identity.oauth.onetap-origin-retire' AND state='committed')`,
			string(config.TenantID), string(o.request.FlowID), retirement, flow, string(o.request.OriginCommandID)).Scan(&consumed, &erased, &revoked, &checkpoint); err != nil {
			t.Fatal("read original retirement effects", err)
		}
		if consumed != retired || erased != retired || revoked != retired || checkpoint != retired {
			t.Fatal("original retirement effects were partial or absent")
		}
	}
	wrong := originals[0].request
	wrong.CascadeID, err = identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := start.RetireDisabledProviderOrigin(ctx, operator, wrong); err == nil {
		t.Fatal("foreign provider-disable generation acquired cleanup")
	}
	wrong = originals[0].request
	wrong.SourceCommandID = register.CommandID
	if _, err := start.RetireDisabledProviderOrigin(ctx, operator, wrong); err == nil {
		t.Fatal("an enabled connection command without a disable admission acquired cleanup")
	}
	wrong = originals[0].request
	wrong.CommandID = providerAuthorityCommand(t)
	wrong.OriginCommandID = originals[1].request.OriginCommandID
	if _, err := start.RetireDisabledProviderOrigin(ctx, operator, wrong); err == nil {
		t.Fatal("foreign original Start acquired cleanup")
	}
	for _, o := range originals {
		assertOriginal(o, false)
	}
	for _, o := range originals {
		receipt, err := start.RetireDisabledProviderOrigin(ctx, operator, o.request)
		if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != kernel.OneTapOriginRetirementOperation() || receipt.Validate() != nil {
			t.Fatal("original flow did not retire through the sole coordinator", err)
		}
		assertOriginal(o, true)
		// Reconstruct the native service and retry the original operation after
		// custody erasure. The original journal, not decrypted proof, recovers it.
		restarted, err := NewAssertionOneTapStartService(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := restarted.RetireDisabledProviderOrigin(ctx, operator, o.request)
		if err != nil || !reflect.DeepEqual(receipt, recovered) {
			t.Fatal("original erased retirement lost its stable checkpoint", err)
		}
		competing := o.request
		competing.CommandID = providerAuthorityCommand(t)
		settled, err := restarted.RetireDisabledProviderOrigin(ctx, operator, competing)
		if !OneTapOriginRetirementSettled(settled, err) {
			t.Fatal("already retired origin did not settle as done without a checkpoint", err)
		}
		replayed, replayErr := restarted.RetireDisabledProviderOrigin(ctx, operator, competing)
		if !OneTapOriginRetirementSettled(replayed, replayErr) || !reflect.DeepEqual(settled, replayed) {
			t.Fatal("exact settled retry did not return the same journaled outcome", replayErr)
		}
		assertOriginal(o, true)
		after, err := sessionpg.ReadProviderPreAuth(ctx, pool.Raw(), config.Session, config.TenantID, o.request.FlowID, start.selected)
		if err != nil {
			t.Fatal(err)
		}
		beforeBound, _ := o.record.ProviderBindings()
		afterBound, _ := after.ProviderBindings()
		beforeRemember, _ := beforeBound.Transaction.Binding.Intent.Remember.Bindings()
		afterRemember, _ := afterBound.Transaction.Binding.Intent.Remember.Bindings()
		beforeBound.Transaction.Binding.Intent.Remember, afterBound.Transaction.Binding.Intent.Remember = session.RememberPolicy{}, session.RememberPolicy{}
		if beforeRemember != afterRemember || beforeBound != afterBound {
			t.Fatal("retirement changed original record, cookie or RememberPolicy")
		}
	}
	consumed := OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: consumedResult.CommandID, FlowID: consumedFlow.FlowID,
		SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID}
	settled, err := start.RetireDisabledProviderOrigin(ctx, operator, consumed)
	if !OneTapOriginRetirementSettled(settled, err) {
		t.Fatal("callback-consumed original did not settle as done", err)
	}
	var untouched bool
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT proof_ciphertext IS NOT NULL AND erased_at IS NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2)
 AND (SELECT state<>'revoked' FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$3 AND purpose='identity.oauth.onetap-callback')`,
		string(config.TenantID), mustOneTapRetirementBytes(t, string(consumedFlow.FlowID)), string(consumedResult.CommandID)).Scan(&untouched); err != nil || !untouched {
		t.Fatal("settling a consumed original changed custody or capability", err)
	}
	// The callback locks the capability, then the pre-auth row. Retirement must
	// keep that order: its settled read takes no pre-auth lock, so it waits on
	// the capability instead of deadlocking (40P01) against the callback.
	{
		var deadlocksBefore int64
		if err := pool.Raw().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&deadlocksBefore); err != nil {
			t.Fatal(err)
		}
		op := kernel.OneTapStartOperation()
		binding := identity.CommandBinding{CommandID: racingResult.CommandID, CorrelationID: string(racingResult.CommandID), TenantID: config.TenantID,
			ActorID: config.Issuance.ActorID, ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(racingFlow.FlowID), RecordID: string(racingFlow.FlowID),
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: config.Issuance.PolicyID, PolicyVersion: config.Issuance.PolicyVersion}
		callbackCommand, err := oneTapCallbackBinding(binding)
		if err != nil {
			t.Fatal(err)
		}
		use := sessionpg.PreAuthUse{Command: callbackCommand, Fingerprint: [32]byte{43}, Generation: 1}
		conn, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		callback, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer callback.Rollback(context.Background())
		var locked int
		if err := callback.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$2 AND purpose='identity.oauth.onetap-callback' FOR UPDATE) c`,
			string(config.TenantID), string(racingResult.CommandID)).Scan(&locked); err != nil || locked != 1 {
			t.Fatal("callback did not lock the original capability", locked, err)
		}
		racing := OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: racingResult.CommandID, FlowID: racingFlow.FlowID,
			SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID}
		type outcome struct {
			result identity.CommandResult
			err    error
		}
		retired := make(chan outcome, 1)
		go func() {
			result, err := start.RetireDisabledProviderOrigin(ctx, operator, racing)
			retired <- outcome{result, err}
		}()
		// The fixture pool has two connections, both in use; observe separately.
		monitor, err := pgx.ConnectConfig(ctx, pool.Raw().Config().ConnConfig.Copy())
		if err != nil {
			t.Fatal(err)
		}
		defer monitor.Close(context.Background())
		deadline := time.Now().Add(10 * time.Second)
		for waiting := false; !waiting; {
			if err := monitor.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>$1 AND wait_event_type='Lock')`,
				conn.Conn().PgConn().PID()).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-retired:
				t.Fatal("retirement finished without waiting on the callback's capability lock", got.err)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("retirement never waited on the callback's capability lock")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := sessionpg.ReserveAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{callback}, config.Session, racingRecord, start.selected, use); err != nil {
			t.Fatal("callback could not take the pre-auth row after its capability", err)
		}
		if err := sessionpg.FinalizeAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{callback}, config.Session, racingRecord, start.selected, use); err != nil {
			t.Fatal(err)
		}
		if err := callback.Commit(ctx); err != nil {
			t.Fatal("callback lost to a lock-order deadlock", err)
		}
		conn.Release()
		got := <-retired
		if got.err == nil || got.result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("retirement committed over an in-flight callback", got.err)
		}
		var deadlocks int64
		for range 40 {
			if err := pool.Raw().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&deadlocks); err != nil {
				t.Fatal(err)
			}
			if deadlocks != deadlocksBefore {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if deadlocks != deadlocksBefore {
			t.Fatal("callback and retirement deadlocked (40P01)", deadlocks-deadlocksBefore)
		}
		var callbackOwns bool
		if err := pool.Raw().QueryRow(ctx, `SELECT state='consumed' AND command_id=$3 FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`,
			string(config.TenantID), string(racingFlow.FlowID), mustOneTapRetirementBytes(t, string(callbackCommand.CommandID))).Scan(&callbackOwns); err != nil || !callbackOwns {
			t.Fatal("the callback's consumption was not the single outcome", err)
		}
		// The denial replays for its own command; a fresh command converges.
		fresh := racing
		fresh.CommandID = providerAuthorityCommand(t)
		converged, err := start.RetireDisabledProviderOrigin(ctx, operator, fresh)
		if !OneTapOriginRetirementSettled(converged, err) {
			t.Fatal("a fresh command did not settle the callback-consumed original", err)
		}
	}
	// The committed journal count and the per-original effect assertions above
	// are the oracles; no fixture here issues a session.
	var journals int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-origin-retire' AND state='committed'`,
		string(config.TenantID)).Scan(&journals); err != nil || journals != 2 {
		t.Fatal("retirement duplicated or lost successful checkpoints", journals, err)
	}
}

func mustOneTapRetirementBytes(t *testing.T, id string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
