//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const anonymizeCascade = "AgICAgICAgICAgICAgICAg"
const anonymizeEvent = "04bb28b72e0979cb0af85f72f0e1c515c40346d80896f9371902d39005978389"

var anonymizeContract = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x61}}
var anonymizeCacheContract = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x62}}

type anonymizationFixture struct {
	f       nativeConsumerFixture
	s       *apikeypg.Service
	worker  *apikeypg.UserAnonymization
	scope   kernel.UserAnonymizeCascadeScope
	evidKey identity.LifecycleAcknowledgementEvidenceKey
}

// installAnonymizationSchema installs the kernel's user anonymization history
// suffix and this consumer's acknowledgement table.
func installAnonymizationSchema(t *testing.T, f nativeConsumerFixture) {
	t.Helper()
	var present bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity.user_anonymize_cascades') IS NOT NULL`).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if !present {
		base := kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
		privacy := kernel.PrivacyExportMigrationSource{Base: base, Version: 40}
		fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 41, ValidationVersion: 42}
		installed, err := base.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 43}).Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history[len(installed):] {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install native anonymization suffix", step.Name(), err)
			}
		}
	}
	steps, err := (apikeypg.UserAnonymizationMigrationSource{Version: 1, IndexVersion: 2}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("API-key anonymization history", step.Name(), err)
		}
	}
}

// admitAnonymization records the committed admission and pending cascade for
// the fixture user, as the kernel coordinator would.
func admitAnonymization(t *testing.T, f nativeConsumerFixture, held bool) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	return admitAnonymizationOf(t, f, f.user, held)
}

func admitAnonymizationOf(t *testing.T, f nativeConsumerFixture, user identity.UserID, held bool) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1,privacy_epoch=2,
 privacy_disposition='anonymization-pending',legal_hold=$3,legal_hold_version=2 WHERE tenant_id=$1 AND user_id=$2`, string(baselineTenant), string(user), held); err != nil {
		t.Fatal("suspend subject", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(repeat('01',16),'hex'),$1,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`, string(baselineTenant)); err != nil {
		t.Fatal("committed admission command", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,decode(repeat('01',16),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('01',32),'hex'),version-1,version,authority_version-1,authority_version,1,2,$5,2,7,$3,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$4
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'identity/apikey',1,$6::bytea FROM admitted UNION ALL
 SELECT tenant_id,cascade_id,generation,1,'identity/apikey/valkey',1,$7::bytea FROM admitted`, string(baselineTenant), anonymizeCascade, anonymizeEvent, string(user), held, anonymizeContract.Fingerprint[:], anonymizeCacheContract.Fingerprint[:]); err != nil {
		t.Fatal("pending cascade and frozen consumers", err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: baselineTenant, UserID: user, CascadeID: anonymizeCascade, Generation: 1}
}

func setupAnonymization(t *testing.T, keys int, held bool) (anonymizationFixture, []apikey.Record, apikey.Record) {
	t.Helper()
	return setupAnonymizationWith(t, keys, held, 64)
}

func setupAnonymizationWith(t *testing.T, keys int, held bool, evidenceBatch uint16) (anonymizationFixture, []apikey.Record, apikey.Record) {
	t.Helper()
	f := setupNativeConsumer(t)
	installAnonymizationSchema(t, f)
	s, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal("setup service", err)
	}
	if err := s.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal("setup initialize configuration", err)
	}
	metadata, err := apikey.NewMetadata(map[string]string{"team": "billing-alice"})
	if err != nil {
		t.Fatal("setup metadata", err)
	}
	var owned []apikey.Record
	for i := range keys {
		key, _ := identity.NewIdempotencyKey([]byte("anonymize-key-" + string(rune('a'+i))))
		issued, err := s.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "alice laptop", Metadata: &metadata, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.1"})
		if err != nil {
			t.Fatal("key issuance", err)
		}
		record, _ := issued.Record()
		owned = append(owned, record)
	}
	other, _ := f.register()
	neighbor := metadataIssue(t, f, s, other, "anonymize-neighbor")
	scope := admitAnonymization(t, f, held)
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{0x63})
	if err != nil {
		t.Fatal("setup evidence key", err)
	}
	worker, err := apikeypg.NewUserAnonymization(s, apikeypg.UserAnonymizationConfig{ConsumerContract: anonymizeContract, CacheConsumerContract: anonymizeCacheContract, RetentionPolicyVersion: 7, BatchSize: 1, EvidenceBatchSize: evidenceBatch, CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: evidence}})
	if err != nil {
		t.Fatal("anonymization composition", err)
	}
	if err := worker.CheckSchema(f.ctx); err != nil {
		t.Fatal("anonymization schema", err)
	}
	return anonymizationFixture{f: f, s: s, worker: worker, scope: scope, evidKey: evidence}, owned, neighbor
}

func (x anonymizationFixture) drain(t *testing.T) uint64 {
	t.Helper()
	var cursor apikeypg.UserAnonymizationCursor
	var scrubbed uint64
	for range 64 {
		page, err := x.worker.Scrub(x.f.ctx, x.scope, cursor)
		if err != nil || page.Held {
			t.Fatalf("scrub page: %+v err=%v", page, err)
		}
		scrubbed += page.Scrubbed
		if page.Done {
			return scrubbed
		}
		cursor = page.Next
	}
	t.Fatal("scrub did not finish")
	return 0
}

func (x anonymizationFixture) stored(t *testing.T, key apikey.KeyID) map[string]any {
	t.Helper()
	var raw []byte
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, string(baselineTenant), string(key)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func nonEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case []any:
		return len(x) != 0
	case map[string]any:
		return len(x) != 0
	default:
		return true
	}
}

func (x anonymizationFixture) evidence(t *testing.T, key apikey.KeyID) int {
	t.Helper()
	var n int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$2`, string(baselineTenant), string(key)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Anonymizing a user revokes every key the user owns, blanks its Name and
// Metadata, removes the keys' command evidence, and then acknowledges
// identity/apikey as Applied and identity/apikey/valkey as NotApplicable. A
// neighbor's key and evidence are untouched, and completion is idempotent.
func TestUserAnonymizationRevokesScrubsAndAcknowledges(t *testing.T) {
	x, owned, neighbor := setupAnonymization(t, 2, false)
	if result, err := x.worker.Complete(x.f.ctx, x.scope); err != nil || result.State != apikeypg.UserAnonymizationRemaining {
		t.Fatalf("completion before scrub: %+v err=%v", result, err)
	}
	if scrubbed := x.drain(t); scrubbed != uint64(len(owned)) {
		t.Fatalf("scrubbed %d keys, want %d", scrubbed, len(owned))
	}
	for _, record := range owned {
		assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, record.ID, apikey.KeyRevoked, record.Version+1, record.AuthorityVersion+1)
		if fields := x.stored(t, record.ID); fields["Name"] != "" && fields["Name"] != nil || nonEmpty(fields["Metadata"]) || nonEmpty(fields["Grant"]) {
			t.Fatalf("anonymized key kept user data: %v", fields)
		}
		if n := x.evidence(t, record.ID); n != 0 {
			t.Fatalf("anonymized key kept %d evidence rows", n)
		}
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, neighbor.ID, apikey.KeyActive, neighbor.Version, neighbor.AuthorityVersion)
	if x.evidence(t, neighbor.ID) == 0 {
		t.Fatal("neighbor evidence was removed")
	}
	if again := x.drain(t); again != 0 {
		t.Fatalf("second scrub changed %d keys", again)
	}
	result, err := x.worker.Complete(x.f.ctx, x.scope)
	if err != nil || result.State != apikeypg.UserAnonymizationApplied || result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied || result.Acknowledgement.Record().ConsumerID != "identity/apikey" {
		t.Fatalf("completion: %+v err=%v", result, err)
	}
	if prior, err := x.worker.Complete(x.f.ctx, x.scope); err != nil || prior.Acknowledgement.Record() != result.Acknowledgement.Record() {
		t.Fatal("repeated completion changed the acknowledgement", err)
	}
	tx, err := x.f.pool.Raw().BeginTx(x.f.ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(x.f.ctx) }()
	if read, err := x.worker.ReadUserAnonymizeAPIKeyCompletion(x.f.ctx, tx, x.scope); err != nil || read.Record() != result.Acknowledgement.Record() {
		t.Fatal("completion source disagreed", err)
	}
	if _, err := x.worker.ReadUserAnonymizeAPIKeyCacheCompletion(x.f.ctx, tx, x.scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("unrecorded cache completion was not pending", err)
	}
	_ = tx.Rollback(x.f.ctx)
	// A hold after the acknowledgement never hides it.
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(baselineTenant), string(x.f.user)); err != nil {
		t.Fatal("hold after acknowledgement", err)
	}
	if held, err := x.worker.Complete(x.f.ctx, x.scope); err != nil || held.State != apikeypg.UserAnonymizationApplied || held.Acknowledgement.Record() != result.Acknowledgement.Record() {
		t.Fatalf("held repeat hid the acknowledgement: %+v err=%v", held, err)
	}
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(baselineTenant), string(x.f.user)); err != nil {
		t.Fatal("release hold", err)
	}
	cache, err := x.worker.CompleteCache(x.f.ctx, x.scope)
	if err != nil || cache.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable || cache.Acknowledgement.Record().ConsumerID != "identity/apikey/valkey" {
		t.Fatalf("cache completion: %+v err=%v", cache, err)
	}
}

// A user who never owned a key is acknowledged NotApplicable.
func TestUserAnonymizationWithoutKeysIsNotApplicable(t *testing.T) {
	x, _, _ := setupAnonymization(t, 0, false)
	if scrubbed := x.drain(t); scrubbed != 0 {
		t.Fatal("scrubbed keys of a user without keys")
	}
	result, err := x.worker.Complete(x.f.ctx, x.scope)
	if err != nil || result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatalf("completion: %+v err=%v", result, err)
	}
}

// A live hold stops scrub and completion without any change.
func TestUserAnonymizationHoldChangesNothing(t *testing.T) {
	x, owned, _ := setupAnonymization(t, 1, true)
	page, err := x.worker.Scrub(x.f.ctx, x.scope, apikeypg.UserAnonymizationCursor{})
	if err != nil || !page.Held || page.Scrubbed != 0 {
		t.Fatalf("held scrub: %+v err=%v", page, err)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, owned[0].ID, apikey.KeyActive, owned[0].Version, owned[0].AuthorityVersion)
	if result, err := x.worker.Complete(x.f.ctx, x.scope); err != nil || result.State != apikeypg.UserAnonymizationHeld {
		t.Fatalf("held completion: %+v err=%v", result, err)
	}
	if _, err := x.worker.Status(x.f.ctx, x.scope); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("held scope has an acknowledgement", err)
	}
}

// A legacy-imported key's provenance survives anonymization blanked: its
// effect record copy carries no Name or Metadata and its source fingerprint
// is recomputed. The exact original request replays only its committed
// status; under a new request key the original record conflicts and the
// blanked record replays the original import. None starts a command.
func TestUserAnonymizationBlanksImportProvenance(t *testing.T) {
	f := setupNativeConsumer(t)
	installAnonymizationSchema(t, f)
	service, c := expiryLegacyService(t, f)
	// A subject with known credentials, so it can sign in again after the
	// test reactivates it to reach the import fingerprint check.
	caller, user, address, password := f.registerCredentials()
	metadata, err := apikey.NewMetadata(map[string]string{"owner": "alice"})
	if err != nil {
		t.Fatal(err)
	}
	original := evidenceImportRequestFor(t, f, c, caller, user, "01ARZ3NDEKTSV4RRFFQ69G5FAT", time.Now().UTC().Add(48*time.Hour).Truncate(time.Microsecond))
	original.Record.Metadata = metadata
	imported, err := service.Import(f.ctx, original)
	if err != nil || imported.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original import", err)
	}
	var before []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_fingerprint FROM identity_api_keys.legacy_imports WHERE tenant_id=$1 AND key_id=$2`, string(baselineTenant), string(original.Record.ID)).Scan(&before); err != nil {
		t.Fatal(err)
	}
	scope := admitAnonymizationOf(t, f, user, false)
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{0x63})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := apikeypg.NewUserAnonymization(service, apikeypg.UserAnonymizationConfig{ConsumerContract: anonymizeContract, CacheConsumerContract: anonymizeCacheContract, RetentionPolicyVersion: 7, BatchSize: 4, EvidenceBatchSize: 64, CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: evidence}})
	if err != nil {
		t.Fatal(err)
	}
	x := anonymizationFixture{f: f, s: service, worker: worker, scope: scope}
	x.drain(t)
	if result, err := worker.Complete(f.ctx, scope); err != nil || result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatalf("completion with blanked provenance: %+v err=%v", result, err)
	}
	var copy, after []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT e.record,l.source_fingerprint FROM identity_api_keys.legacy_imports l JOIN identity_api_keys.command_effects e USING(command_id) WHERE l.tenant_id=$1 AND l.key_id=$2`, string(baselineTenant), string(original.Record.ID)).Scan(&copy, &after); err != nil {
		t.Fatal("provenance was not kept", err)
	}
	fields := map[string]any{}
	if err := json.Unmarshal(copy, &fields); err != nil || nonEmpty(fields["Name"]) || nonEmpty(fields["Metadata"]) {
		t.Fatalf("provenance copy kept user data: %v err=%v", fields, err)
	}
	if string(after) == string(before) {
		t.Fatal("source fingerprint over the old text was kept")
	}
	// Reactivate the subject only to reach the import fingerprint check, and
	// sign in again: anonymization admission advanced its authority.
	for _, statement := range []string{`ALTER TABLE identity.users DISABLE TRIGGER USER`, `UPDATE identity.users SET status='active',privacy_disposition='idle',legal_hold=false WHERE tenant_id='` + string(baselineTenant) + `' AND user_id='` + string(user) + `'`, `ALTER TABLE identity.users ENABLE TRIGGER USER`} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
			t.Fatal("reactivate subject", err)
		}
	}
	fresh, signedIn, err := f.signIn(address, password)
	if err != nil || signedIn != user {
		t.Fatal("sign in after reactivation", err)
	}
	original.Authentication = fresh
	commands := journalCommands(t, f)
	// The exact original request (same request key) replays only its
	// committed status through the request-key mapping.
	if replayed, err := service.Import(f.ctx, original); err != nil || replayed.Binding != imported.Binding {
		t.Fatal("exact original re-import did not replay its committed status", err)
	}
	// Under a new request key the source fingerprint decides: the original
	// record conflicts, and the blanked record replays the original import.
	renamed := original
	renamed.IdempotencyKey = expiryKey(t, "anonymized-reimport-original")
	if _, err := service.Import(f.ctx, renamed); !errors.As(err, &identity.ConflictError{}) {
		t.Fatal("re-import of the original record did not conflict", err)
	}
	blanked := original
	blanked.IdempotencyKey = expiryKey(t, "anonymized-reimport-blanked")
	blanked.Record.Name, blanked.Record.Metadata = "", apikey.Metadata{}
	if replayed, err := service.Import(f.ctx, blanked); err != nil || replayed.Binding != imported.Binding {
		t.Fatal("blanked re-import did not replay the original import", err)
	}
	if after := journalCommands(t, f); after != commands {
		t.Fatal("re-import started a command", commands, after)
	}
}

// A key with thousands of evidence rows drains over several bounded calls,
// found through the per-key evidence index, and Done waits for the last
// evidence row; the key page itself never holds that work.
func TestUserAnonymizationDrainsManyEvidenceRowsInBoundedCalls(t *testing.T) {
	x, owned, _ := setupAnonymizationWith(t, 1, false, 500)
	const extra = 2400
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `INSERT INTO identity_api_keys.command_effects
 SELECT (jsonb_populate_record(e, jsonb_build_object('command_id', substr(md5(g::text)||md5((g+7)::text),1,22)))).*
 FROM identity_api_keys.command_effects e CROSS JOIN generate_series(1,$3) g
 WHERE e.tenant_id=$1 AND e.key_id=$2`, string(baselineTenant), string(owned[0].ID), extra); err != nil {
		t.Fatal("synthetic evidence rows", err)
	}
	// Other keys' evidence makes one key's rows a small, selective share.
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `INSERT INTO identity_api_keys.command_effects
 SELECT (jsonb_populate_record(e, jsonb_build_object('command_id', substr(md5('noise'||g::text)||md5(g::text),1,22), 'tenant_id', 'noise-tenant', 'key_id', 'noise-key-'||(g%997)::text))).*
 FROM identity_api_keys.command_effects e CROSS JOIN generate_series(1,100000) g
 WHERE e.command_id=(SELECT min(command_id) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$2)`, string(baselineTenant), string(owned[0].ID)); err != nil {
		t.Fatal("noise evidence rows", err)
	}
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `ANALYZE identity_api_keys.command_effects`); err != nil {
		t.Fatal(err)
	}
	var plan string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `EXPLAIN (FORMAT TEXT) SELECT command_id FROM identity_api_keys.command_effects WHERE tenant_id='`+string(baselineTenant)+`' AND key_id='`+string(owned[0].ID)+`'`).Scan(&plan); err != nil || !strings.Contains(plan, "identity_api_keys_command_effects_key") {
		t.Fatalf("per-key evidence lookup does not use the evidence index: %q err=%v", plan, err)
	}
	total := x.evidence(t, owned[0].ID)
	if total < extra {
		t.Fatalf("only %d evidence rows", total)
	}
	var cursor apikeypg.UserAnonymizationCursor
	var calls int
	var removed int64
	for {
		started := time.Now()
		page, err := x.worker.Scrub(x.f.ctx, x.scope, cursor)
		if err != nil || page.Held {
			t.Fatalf("scrub call %d: %+v err=%v", calls, page, err)
		}
		if elapsed := time.Since(started); elapsed > x.f.config.MaximumDuration {
			t.Fatalf("scrub call %d took %s, over MaximumDuration", calls, elapsed)
		}
		if page.Evidence > 500 {
			t.Fatalf("scrub call %d removed %d evidence rows, over the batch", calls, page.Evidence)
		}
		calls++
		removed += page.Evidence
		cursor = page.Next
		if page.Done {
			break
		}
		if calls > 32 {
			t.Fatal("evidence did not drain")
		}
	}
	if calls < total/500 || removed != int64(total) || x.evidence(t, owned[0].ID) != 0 {
		t.Fatalf("drain: calls=%d removed=%d total=%d left=%d", calls, removed, total, x.evidence(t, owned[0].ID))
	}
	if result, err := x.worker.Complete(x.f.ctx, x.scope); err != nil || result.State != apikeypg.UserAnonymizationApplied {
		t.Fatalf("completion after drain: %+v err=%v", result, err)
	}
}
