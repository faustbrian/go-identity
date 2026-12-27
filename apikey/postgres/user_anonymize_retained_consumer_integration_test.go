//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// A user holding keys of both revisions is anonymized completely: Scrub
// decodes the retained key under its stored revision behind the installed
// retained row, even after the cutoff and with that row disabled, revokes
// and blanks both keys, and completion is Applied. The retained row and its cutoff stay unchanged.
func TestUserAnonymizationSpansBothRevisions(t *testing.T) {
	f := setupNativeConsumer(t)
	installAnonymizationSchema(t, f)
	old, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	metadata, err := apikey.NewMetadata(map[string]string{"team": "billing-alice"})
	if err != nil {
		t.Fatal(err)
	}
	issue := func(service *apikeypg.Service, name string) apikey.Record {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte("anonymize-retained-" + name))
		if err != nil {
			t.Fatal(err)
		}
		issued, err := service.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "alice " + name, Metadata: &metadata, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.1"})
		if err != nil {
			t.Fatal("key issuance", name, err)
		}
		record, _ := issued.Record()
		return record
	}
	retained := issue(old, "retained")
	until := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	selected, _ := adoptRevisionUntil(t, f, f.config, apikey.ConfigurationVerifyOnly, until)
	current := issue(selected, "current")
	if retained.ConfigurationRevision == current.ConfigurationRevision {
		t.Fatal("the fixture keys share a revision")
	}
	var cutoff time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT verify_until FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, retained.ConfigurationID).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	// The retained row's enabled switch is ignored like its cutoff.
	if tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`, baselineTenant, retained.ConfigurationID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retained row was not disabled", err)
	}
	scope := admitAnonymization(t, f, false)
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{0x64})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := apikeypg.NewUserAnonymization(selected, apikeypg.UserAnonymizationConfig{ConsumerContract: anonymizeContract, CacheConsumerContract: anonymizeCacheContract, RetentionPolicyVersion: 7, BatchSize: 1, EvidenceBatchSize: 64, CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: evidence}})
	if err != nil {
		t.Fatal("anonymization composition with a retained revision", err)
	}
	x := anonymizationFixture{f: f, s: selected, worker: worker, scope: scope, evidKey: evidence}
	// Terminal work ignores the cutoff: anonymizing never needs a live lease.
	waitPast(t, until)
	if scrubbed := x.drain(t); scrubbed != 2 {
		t.Fatalf("scrubbed %d keys, want both revisions", scrubbed)
	}
	for _, record := range []apikey.Record{retained, current} {
		assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, record.ID, apikey.KeyRevoked, record.Version+1, record.AuthorityVersion+1)
		if fields := x.stored(t, record.ID); fields["Name"] != "" && fields["Name"] != nil || nonEmpty(fields["Metadata"]) || nonEmpty(fields["Grant"]) {
			t.Fatalf("an anonymized key kept user data: %v", fields)
		}
	}
	result, err := worker.Complete(f.ctx, scope)
	if err != nil || result.State != apikeypg.UserAnonymizationApplied || result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatalf("completion over both revisions: %+v err=%v", result, err)
	}
	var after time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT verify_until FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, retained.ConfigurationID).Scan(&after); err != nil || !after.Equal(cutoff) {
		t.Fatal("anonymization rewrote the retained row", err)
	}
}
