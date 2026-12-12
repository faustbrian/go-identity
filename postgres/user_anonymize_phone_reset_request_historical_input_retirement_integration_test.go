//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Real native PostgreSQL admission, mapping, claim arbitration, guards and
// nested/outer transaction boundaries are exercised here. The exact native
// matcher is deliberately opaque; real Password cryptography/public-consumer
// composition is a separate owner proof, not inferred from this fixture.
func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementNativeTransaction(t *testing.T) {
	f := historicalPhoneRetirementNativeDatabase(t)
	ctx := f.ctx
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	snapshot := func() historicalPhoneRetirementNativeState {
		t.Helper()
		var out historicalPhoneRetirementNativeState
		if err := f.pool.Raw().QueryRow(ctx, `SELECT request_preparation_ciphertext,request_preparation_erased_by
 FROM identity.request_key_mappings WHERE command_id=$1`, f.key).Scan(&out.input, &out.erased); err != nil {
			t.Fatal("read exact original mapping", err)
		}
		err := f.pool.Raw().QueryRow(ctx, lockHistoricalPhoneRetirementClaimSQL, f.key).Scan(&out.retired, &out.marker)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("read exact original claim", err)
		}
		out.claimed = err == nil
		return out
	}
	baseline := snapshot()
	if baseline.claimed || len(baseline.input) == 0 || len(baseline.erased) != 0 {
		t.Fatal("fixture did not retain an unclaimed native original")
	}

	// An observer Match cannot reserve the origin or be carried into staging.
	observed := begin()
	if got, err := f.coordinator.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, observed, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputMatch {
		t.Fatal("observe the exact native pre-cutoff original", got, err)
	}
	if err := observed.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("Match observation changed claim or input")
	}

	// The native hold writer's retained version/epoch progression is accepted
	// by lockAnonymizedExportCut. Held still precedes every input/codec read.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal("place native-versioned hold", err)
	}
	f.owner.calls = 0
	heldTx := begin()
	inputReads := 0
	traced := historicalPhoneRetirementNativeTracingTx{Tx: heldTx, inputReads: &inputReads}
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, traced, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld {
		t.Fatal("held native retirement was not inert", got, err)
	}
	if err := heldTx.Commit(ctx); err != nil {
		t.Fatal("held savepoint left a deferred refusal", err)
	}
	if inputReads != 0 || f.owner.calls != 0 || !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("held original was inspected or changed")
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal("release native-versioned hold", err)
	}

	f.owner.matched = false
	otherTx := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, otherTx, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementOther {
		t.Fatal("proved other recipient was not inert", got, err)
	}
	if err := otherTx.Commit(ctx); err != nil {
		t.Fatal("other-recipient savepoint left a deferred refusal", err)
	}
	if !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("other recipient changed original claim or input")
	}
	f.owner.matched = true

	rolledBack := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, rolledBack, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("stage exact MATCH after committed hold release", got, err)
	}
	assertHistoricalPhoneRetirementNativeStaged(t, ctx, rolledBack, f.key, f.marker)
	if err := rolledBack.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("outer rollback did not restore both ciphertext and unclaimed identity")
	}

	committed := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, committed, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("restage exact MATCH", got, err)
	}
	if err := committed.Commit(ctx); err != nil {
		t.Fatal("outer commit did not satisfy exact deferred disposition", err)
	}
	retained := snapshot()
	if len(retained.input) != 0 || !bytes.Equal(retained.erased, f.marker) || !retained.claimed || !retained.retired || !bytes.Equal(retained.marker, f.marker) {
		t.Fatal("committed retirement lost exact shared-disposition or permanent-refusal custody")
	}

	restartedOwner := &historicalPhoneRetirementNativeOwner{expected: f.owner.expected, subject: f.scope.UserID, failOnMatch: true}
	restarted := phonePreparationCoordinator(t, f.pool, false, restartedOwner)
	retry := begin()
	if got, err := restarted.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, retry, f.scope, f.selection, f.original, restartedOwner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("reconstructed exact privacy retry did not recognize disposed input", got, err)
	}
	if err := retry.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if restartedOwner.calls != 0 || !reflect.DeepEqual(snapshot(), retained) {
		t.Fatal("privacy retry decrypted disposed bytes or changed original custody")
	}

	// Exercise the existing global arbiter, not an invented replay engine.
	originalRetry := begin()
	disposition, err := lockCommandClaim(ctx, originalRetry, claimRequest{commandID: f.original, tenant: f.scope.TenantID, purpose: phoneResetRequestOutputPurpose,
		canonical: []byte("original execution attempts the same command identity"), safeFields: []byte{0xa0}}, restarted.keys)
	if err != nil || disposition != claimConflict {
		t.Fatal("existing command arbiter did not permanently refuse original execution", disposition, err)
	}
	if err := originalRetry.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	immutable := begin()
	if _, err := immutable.Exec(ctx, `UPDATE identity.identity_command_id_claims SET phone_reset_request_preparation_retired_by=$2 WHERE command_id=$1`, f.key, bytes.Repeat([]byte{9}, 16)); err == nil {
		t.Fatal("permanent original refusal accepted reassignment")
	}
	if err := immutable.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot(), retained) {
		t.Fatal("rejected execution or reassignment changed original custody")
	}
}

type historicalPhoneRetirementNativeState struct {
	input, erased, marker []byte
	claimed, retired      bool
}

func assertHistoricalPhoneRetirementNativeStaged(t *testing.T, ctx context.Context, tx pgx.Tx, key, marker []byte) {
	t.Helper()
	var present, retired bool
	var erased, source []byte
	if err := tx.QueryRow(ctx, `SELECT r.request_preparation_ciphertext IS NOT NULL,r.request_preparation_erased_by,
 k.retired,k.phone_reset_request_preparation_retired_by FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k USING(command_id) WHERE r.command_id=$1`, key).Scan(&present, &erased, &retired, &source); err != nil || present || !retired || !bytes.Equal(erased, marker) || !bytes.Equal(source, marker) {
		t.Fatal("outer transaction did not own both exact staged effects", err)
	}
}

type historicalPhoneRetirementNativeTracingTx struct {
	pgx.Tx
	inputReads *int
}

func (tx historicalPhoneRetirementNativeTracingTx) Begin(ctx context.Context) (pgx.Tx, error) {
	nested, err := tx.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return historicalPhoneRetirementNativeTracingTx{Tx: nested, inputReads: tx.inputReads}, nil
}

func (tx historicalPhoneRetirementNativeTracingTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if query == lockHistoricalPhoneRetirementMappingSQL || query == userAnonymizePhoneResetRequestHistoricalInputStorageSQL {
		*tx.inputReads++
	}
	return tx.Tx.QueryRow(ctx, query, args...)
}

type historicalPhoneRetirementNativeOwner struct {
	legacyPhonePreparationParticipant
	expected             RequestKeyPreparationBinding
	subject              identity.UserID
	matched, failOnMatch bool
	calls                int
}

func (*historicalPhoneRetirementNativeOwner) PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
	return []byte("opaque original native phone input"), nil
}

func (o *historicalPhoneRetirementNativeOwner) MatchPhonePasswordResetRequestKeySubject(_ context.Context, b RequestKeyPreparationBinding, input []byte, subject identity.UserID) (bool, error) {
	o.calls++
	if o.failOnMatch || b != o.expected || subject != o.subject || !bytes.Equal(input, []byte("opaque original native phone input")) {
		return false, identity.UnavailableError{}
	}
	return o.matched, nil
}

type historicalPhoneRetirementNativeFixture struct {
	ctx         context.Context
	pool        *database.Pool
	coordinator *Coordinator
	owner       *historicalPhoneRetirementNativeOwner
	scope       UserAnonymizeCascadeScope
	selection   UserAnonymizePhoneResetRequestInputSelection
	original    identity.CommandID
	key, marker []byte
}

func historicalPhoneRetirementNativeDatabase(t *testing.T) historicalPhoneRetirementNativeFixture {
	return historicalPhoneRetirementNativeDatabaseWithPrepare(t, nil)
}

func historicalPhoneRetirementNativeDatabaseWithPrepare(t *testing.T, beforePending func(historicalPhoneRetirementNativeFixture)) historicalPhoneRetirementNativeFixture {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	// Reuse the observer/signup native history and the retained Phone input
	// prerequisites. No grant, original command journal or generated output is
	// fabricated for the historical original.
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: privacy, Version: 12}
	preparation := PreparationMigrationSource{Base: registration, Version: 13}
	fence := UserAnonymizeFenceMigrationSource{Base: preparation, Version: 14, ValidationVersion: 15}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 16}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 17}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 18}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 19, ValidationVersion: 20}
	change := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 21}
	signup := UserAnonymizeSignupInputMigrationSource{Base: change, Version: 22}
	installUnlinkPreparationHistory(t, ctx, pool, signup)
	history, err := signup.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The same empty retained-origin projection used by the existing Phone
	// custody fixture. It installs the old committed guard, not a new profile.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.capability_identity_one_use (
 tenant_id text COLLATE "C" NOT NULL,purpose text COLLATE "C" NOT NULL,
 replay_key_version bigint NOT NULL,replay_digest bytea NOT NULL,capability_id text COLLATE "C" NOT NULL,
 origin_command_id text COLLATE "C",origin_fingerprint bytea,origin_generation numeric,subject_id text COLLATE "C",
 state text COLLATE "C" NOT NULL DEFAULT 'expired',
 PRIMARY KEY(tenant_id,purpose,replay_key_version,replay_digest),UNIQUE(tenant_id,purpose,capability_id));
CREATE INDEX capability_identity_one_use_phone_password_reset_origin_idx
 ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.phone.password-reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;`); err != nil {
		t.Fatal("install unchanged retained Phone fixture prerequisite", err)
	}
	phone, err := (UserAnonymizePhoneResetRequestInputMigrationSource{Version: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := (PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, phone...)
	history = append(history, provenance...)
	installUnlinkPreparationHistory(t, ctx, pool, historicalPhoneRetirementHistorySource(history))
	f := historicalPhoneRetirementNativeFixture{ctx: ctx, pool: pool, scope: UserAnonymizeCascadeScope{TenantID: "retirement-tenant", UserID: "retirement-subject", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}, marker: bytes.Repeat([]byte{2}, 16)}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	f.owner = &historicalPhoneRetirementNativeOwner{subject: f.scope.UserID, matched: true}
	f.coordinator = phonePreparationCoordinator(t, pool, false, f.owner)
	request := RequestKeyScope{TenantID: f.scope.TenantID, ActorID: "native-initiator-not-recipient", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	requestKey, err := identity.NewIdempotencyKey([]byte("native-phone-historical-retirement-original"))
	if err != nil {
		t.Fatal("construct native original request key", err)
	}
	intent, err := identity.NewRequestIntent(nil)
	if err != nil {
		t.Fatal("construct native original request intent", err)
	}
	binding, wire, err := f.coordinator.ResolvePreparedRequestKey(ctx, request, requestKey, intent, requestKeyCaller(request), phoneResetRequestInputRegistration, f.owner)
	clear(wire)
	if err != nil {
		t.Fatal("retain native pre-cutoff original", err)
	}
	f.owner.expected = binding
	f.original = binding.Admission.CommandID
	f.key, err = base64.RawURLEncoding.Strict().DecodeString(string(f.original))
	if err != nil {
		t.Fatal("decode native original command key", err)
	}
	if beforePending != nil {
		beforePending(f)
	}
	contracts := testUserAnonymizeContracts()
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	f.selection = UserAnonymizePhoneResetRequestInputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	admission := identity.CommandID(base64.RawURLEncoding.EncodeToString(f.marker))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id=$1 AND user_id=$2;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($3,$1,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 VALUES($3,$1,'identity.user.anonymize','committed',1,1,$3,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,
 retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES($1,$4,1,$2,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),
 1,2,1,2,1,2,false,1,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT $1,$4,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($6::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`, pgx.QueryExecModeSimpleProtocol,
		string(f.scope.TenantID), string(f.scope.UserID), f.marker, string(f.scope.CascadeID), lifecycleEventID(admission, 0), manifest); err != nil {
		t.Fatal("seed unchanged native checked pending admission fixture", err)
	}
	cutoff := PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: historicalPhoneRetirementHistorySource(history), Version: 26}
	installUnlinkPreparationHistory(t, ctx, pool, cutoff)
	retirement := UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{Base: cutoff, Version: 27, ValidationVersion: 28}
	installUnlinkPreparationHistory(t, ctx, pool, retirement)
	return f
}
