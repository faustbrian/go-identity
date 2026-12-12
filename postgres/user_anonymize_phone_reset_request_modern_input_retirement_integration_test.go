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
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Native custody and transaction proof uses the existing opaque owner fixture.
// Genuine Password cryptographic authentication is a separate consumer proof.
func TestUserAnonymizePhoneResetRequestModernInputRetirementNativeTransaction(t *testing.T) {
	f, _ := modernPhoneRetirementNativeDatabase(t)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	snapshot := func() historicalPhoneRetirementNativeState {
		t.Helper()
		var out historicalPhoneRetirementNativeState
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT request_preparation_ciphertext,request_preparation_erased_by FROM identity.request_key_mappings WHERE command_id=$1`, f.key).Scan(&out.input, &out.erased); err != nil {
			t.Fatal(err)
		}
		err := f.pool.Raw().QueryRow(f.ctx, lockHistoricalPhoneRetirementClaimSQL, f.key).Scan(&out.retired, &out.marker)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		out.claimed = err == nil
		return out
	}
	baseline := snapshot()
	if baseline.claimed || len(baseline.input) == 0 || len(baseline.erased) != 0 {
		t.Fatal("fixture did not retain an unclaimed modern original")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	held := begin()
	f.owner.calls = 0
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, held, f.scope, f.selection, f.original, f.nativeOwner); err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementHeld {
		t.Fatal("native hold did not prevent retirement", got, err)
	}
	if err := held.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.owner.calls != 0 || !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("held modern input was inspected or changed")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	f.owner.matched = false
	other := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, other, f.scope, f.selection, f.original, f.nativeOwner); err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementOther {
		t.Fatal("native authenticated other was not inert", got, err)
	}
	if err := other.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("other recipient left retirement custody")
	}
	f.owner.matched = true
	rolledBack := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, rolledBack, f.scope, f.selection, f.original, f.nativeOwner); err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementStaged {
		t.Fatal("modern stage failed", got, err)
	}
	assertHistoricalPhoneRetirementNativeStaged(t, f.ctx, rolledBack, f.key, f.marker)
	if err := rolledBack.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot(), baseline) {
		t.Fatal("outer rollback lost exact original input or unclaimed identity")
	}
	committed := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, committed, f.scope, f.selection, f.original, f.nativeOwner); err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementStaged {
		t.Fatal("modern restage failed", got, err)
	}
	if err := committed.Commit(f.ctx); err != nil {
		t.Fatal("modern deferred closure failed", err)
	}
	retained := snapshot()
	if len(retained.input) != 0 || !retained.claimed || !retained.retired || !bytes.Equal(retained.marker, f.marker) || !bytes.Equal(retained.erased, f.marker) {
		t.Fatal("commit lost permanent refusal/erasure custody")
	}
	f.owner.failOnMatch = true
	f.owner.calls = 0
	retry := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, retry, f.scope, f.selection, f.original, f.nativeOwner); err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementStaged {
		t.Fatal("exact native retry reopened disposed input", got, err)
	}
	if err := retry.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.owner.calls != 0 || !reflect.DeepEqual(snapshot(), retained) {
		t.Fatal("retry changed custody or decrypted disposed input")
	}
	original := begin()
	disposition, err := lockCommandClaim(f.ctx, original, claimRequest{commandID: f.original, tenant: f.scope.TenantID, purpose: phoneResetRequestOutputPurpose, canonical: []byte("original execution retry"), safeFields: []byte{0xa0}}, f.coordinator.keys)
	if err != nil || disposition != claimConflict {
		t.Fatal("native command arbiter reopened retired command", disposition, err)
	}
}

func TestUserAnonymizePhoneResetRequestModernInputRetirementNativeGuardsAndContention(t *testing.T) {
	f, historical := modernPhoneRetirementNativeDatabase(t)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	// This explicit old-operation assertion protects the additive shared guard.
	old := begin()
	if got, err := historical.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(f.ctx, old, historical.scope, historical.selection, historical.original, historical.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("modern migration changed historical NULL semantics", got, err)
	}
	if err := old.Commit(f.ctx); err != nil {
		t.Fatal("modern closure rejected historical disposition", err)
	}
	bare := begin()
	if _, err := bare.Exec(f.ctx, insertHistoricalPhoneRetirementClaimSQL, f.key, f.marker); err != nil {
		t.Fatal(err)
	}
	if err := bare.Commit(f.ctx); err == nil {
		t.Fatal("bare modern retirement escaped deferred erasure guard")
	}
	eraseOnly := begin()
	if _, err := eraseOnly.Exec(f.ctx, eraseModernPhoneRetirementInputSQL, f.key, f.marker, string(f.scope.TenantID), string(f.scope.UserID)); err == nil {
		t.Fatal("modern input erased without exact retirement claim")
	}
	_ = eraseOnly.Rollback(f.ctx)
	immutable := begin()
	if _, err := immutable.Exec(f.ctx, `UPDATE identity.request_key_mappings SET phone_reset_request_preparation_subject_id='other-subject' WHERE command_id=$1`, f.key); err == nil {
		t.Fatal("modern provenance could be reassigned")
	}
	_ = immutable.Rollback(f.ctx)
	foreign := begin()
	if _, err := foreign.Exec(f.ctx, insertHistoricalPhoneRetirementClaimSQL, f.key, bytes.Repeat([]byte{9}, 16)); err != nil {
		t.Fatal(err)
	}
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, foreign, f.scope, f.selection, f.original, f.nativeOwner); err == nil || got != 0 {
		t.Fatal("foreign retirement claim was adopted", got, err)
	}
	_ = foreign.Rollback(f.ctx)
	wrongRecipient := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, wrongRecipient, historical.scope, historical.selection, f.original, f.nativeOwner); err == nil || got != 0 {
		t.Fatal("modern row was retired under another admitted recipient", got, err)
	}
	_ = wrongRecipient.Rollback(f.ctx)
	wrongNamespace := *f.coordinator
	keys := *wrongNamespace.requestKeys
	keys.Namespace = "another-native-namespace"
	wrongNamespace.requestKeys = &keys
	wrongMapping := begin()
	if got, err := wrongNamespace.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, wrongMapping, f.scope, f.selection, f.original, f.nativeOwner); err == nil || got != 0 {
		t.Fatal("modern row was retired through another namespace", got, err)
	}
	_ = wrongMapping.Rollback(f.ctx)
	// A real other transaction wins the same global command-ID PK first.
	claim := begin()
	if _, err := claim.Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('a0','hex'))`, f.key, string(f.scope.TenantID), phoneResetRequestOutputPurpose); err != nil {
		t.Fatal(err)
	}
	contender := begin()
	call, cancel := context.WithTimeout(f.ctx, 100*time.Millisecond)
	got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(call, contender, f.scope, f.selection, f.original, f.nativeOwner)
	cancel()
	if err == nil || got != 0 {
		t.Fatal("retirement bypassed live global claim contention", got, err)
	}
	_ = contender.Rollback(f.ctx)
	_ = claim.Rollback(f.ctx)
	after := begin()
	if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(f.ctx, after, f.scope, f.selection, f.original, f.nativeOwner); err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementStaged {
		t.Fatal("rolled-back live claimant left refusal or input effects", got, err)
	}
	if err := after.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

type modernPhoneRetirementNativeOwner struct {
	*historicalPhoneRetirementNativeOwner
}

func (o *modernPhoneRetirementNativeOwner) PreparePhonePasswordResetRequestKey(ctx context.Context, b RequestKeyPreparationBinding, i identity.RequestIntent) ([]byte, identity.UserID, error) {
	wire, err := o.PrepareRequestKey(ctx, b, i)
	return wire, o.subject, err
}

// Reuse the exact historical installed database and native producer helpers,
// retaining its pre-cutoff original as an adjacent historical-guard assertion.
type modernPhoneRetirementNativeFixture struct {
	historicalPhoneRetirementNativeFixture
	nativeOwner *modernPhoneRetirementNativeOwner
}

func modernPhoneRetirementNativeDatabase(t *testing.T) (modernPhoneRetirementNativeFixture, historicalPhoneRetirementNativeFixture) {
	t.Helper()
	historical := historicalPhoneRetirementNativeDatabase(t)
	f := modernPhoneRetirementNativeFixture{historicalPhoneRetirementNativeFixture: historical}
	f.scope.UserID = "modern-retirement-subject"
	f.marker = bytes.Repeat([]byte{3}, 16)
	f.scope.CascadeID = identity.CascadeID(base64.RawURLEncoding.EncodeToString(f.marker))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	f.owner = &historicalPhoneRetirementNativeOwner{subject: f.scope.UserID, matched: true}
	owner := &modernPhoneRetirementNativeOwner{f.owner}
	f.nativeOwner = owner
	f.coordinator = phonePreparationCoordinator(t, f.pool, true, owner)
	request := RequestKeyScope{TenantID: f.scope.TenantID, ActorID: "native-initiator-not-recipient", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	key, err := identity.NewIdempotencyKey([]byte("native-phone-modern-retirement-original"))
	if err != nil {
		t.Fatal(err)
	}
	intent, err := identity.NewRequestIntent(nil)
	if err != nil {
		t.Fatal(err)
	}
	binding, wire, err := f.coordinator.ResolvePreparedRequestKey(f.ctx, request, key, intent, requestKeyCaller(request), phoneResetRequestInputRegistration, owner)
	clear(wire)
	if err != nil {
		t.Fatal("retain native modern provenanced original", err)
	}
	f.owner.expected = binding
	f.original = binding.Admission.CommandID
	f.key, err = base64.RawURLEncoding.Strict().DecodeString(string(f.original))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := freezeUserAnonymizeConsumers(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	admission := identity.CommandID(base64.RawURLEncoding.EncodeToString(f.marker))
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending' WHERE tenant_id=$1 AND user_id=$2;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($3,$1,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($3,$1,'identity.user.anonymize','committed',1,1,$3,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES($1,$4,1,$2,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT $1,$4,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex') FROM jsonb_array_elements($6::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`, pgx.QueryExecModeSimpleProtocol, string(f.scope.TenantID), string(f.scope.UserID), f.marker, string(f.scope.CascadeID), lifecycleEventID(admission, 0), manifest); err != nil {
		t.Fatal("seed native modern pending admission", err)
	}
	prior, err := (UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{Base: historicalPhoneRetirementHistory(t), Version: 40, ValidationVersion: 41}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource{Base: historicalPhoneRetirementHistorySource(prior), Version: 42}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, f.ctx, f.pool, history[len(history)-1:])
	return f, historical
}
