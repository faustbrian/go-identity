//go:build integration

package postgres_test

import (
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// definiteRefusal reports an error that is neither absent nor uncertain.
func definiteRefusal(err error) bool {
	var unknown identity.UnknownCommitError
	var unavailable identity.UnavailableError
	var debit apikey.ErrDebitOutcomeUnknown
	return err != nil && !errors.As(err, &unknown) && !errors.As(err, &unavailable) && !errors.As(err, &debit)
}

// Retiring the retained revision: it waits for its schema and its cutoff,
// refuses while a live retained key or a retained key's command effect
// remains, then pages the retained tombstones to the current revision and
// removes the retained row. A rerun reports done; the old revision verifies
// as a definite refusal; an instance still configured with it keeps serving
// current keys; the re-encoded tombstones still anonymize; and the next
// revision can be adopted.
func TestRetireConfigurationRevisionClearsTheRetainedRevision(t *testing.T) {
	f := setupNativeConsumer(t)
	installCommandEvidence(t, f)
	c := expiryConfig(t, f)
	old, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	live := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	a, aRequest := issueRevisionKeyAs(t, f, old, f.caller, "retire-a", live)
	b, _ := issueRevisionKeyAs(t, f, old, f.caller, "retire-b", live)
	rotated, _ := issueRevisionKeyAs(t, f, old, f.caller, "retire-rotated", live)
	until := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond)
	selected, current := adoptRevisionUntil(t, f, c, apikey.ConfigurationVerifyOnly, until)
	retainedRevision, currentRevision := current.RetainedRevision.Configuration.Spec().Revision, current.Configuration.Spec().Revision
	id := a.ConfigurationID
	epoch := func() uint64 {
		t.Helper()
		var wire string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, id).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseUint(wire, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	revisionOf := func(key apikey.KeyID) uint64 {
		t.Helper()
		var wire string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convert_from(record,'UTF8')::jsonb->>'ConfigurationRevision' FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, baselineTenant, string(key)).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseUint(wire, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	retire := func(expected uint64) (bool, error) {
		return selected.RetireConfigurationRevision(f.ctx, baselineTenant, expected, 1)
	}
	var conflict identity.ConflictError
	if _, err := retire(epoch()); !errors.Is(err, apikeypg.ErrSchemaNotReady) {
		t.Fatalf("retire ran without its effects index: error_type=%T", err)
	}
	installAnonymizationSchema(t, f)
	if _, err := retire(epoch()); !errors.As(err, &conflict) {
		t.Fatalf("retire ran before the cutoff: error_type=%T", err)
	}
	// An R1-era update commits before the cutoff; its exact retry after
	// retire must be a definite answer.
	update := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "retire-r1-update"), KeyID: b.ID, ExpectedVersion: b.Version, Name: "retire b renamed", Permissions: slices.Clone(b.Grant), Network: "192.0.2.31"}
	updated, err := selected.Update(f.ctx, update)
	if err != nil || updated.Record == nil {
		t.Fatal("R1-era update", err)
	}
	rotateKey, err := identity.NewIdempotencyKey([]byte("retire-r1-rotate"))
	if err != nil {
		t.Fatal(err)
	}
	rotation := apikey.Rotation{Authentication: f.caller, IdempotencyKey: rotateKey, KeyID: rotated.ID, ExpectedVersion: rotated.Version, Network: "192.0.2.31"}
	if _, err := selected.Rotate(f.ctx, rotation); err != nil {
		t.Fatal("R1-era rotation", err)
	}
	waitPast(t, until)
	if _, err := retire(epoch()); !errors.As(err, &conflict) {
		t.Fatalf("retire ran with live retained keys: error_type=%T", err)
	}
	expired, err := selected.DeleteExpired(f.ctx, apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "retire-expire-r1"), Limit: 10})
	if err != nil || expired.Deleted != 2 {
		t.Fatalf("DeleteExpired did not expire the retained keys at the cutoff: deleted=%d err=%v", expired.Deleted, err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, a.ID, apikey.KeyRevoked, a.Version+1, a.AuthorityVersion+1)
	if _, err := retire(epoch()); !errors.As(err, &conflict) {
		t.Fatalf("retire ran while a retained key's effect remained: error_type=%T", err)
	}
	if n := purgeAgedEvidence(t, f, selected); n == 0 {
		t.Fatal("no evidence purged")
	}
	// Effects written after the purge that carry no retained record do not
	// block: an unknown-key attempt and an R1 secret named at R2.
	unknown := aRequest
	unknown.AttemptID, unknown.DebitAmount = apikey.VerificationAttemptID(commandID(t)), 0
	unknown.Secret, _ = apikey.GenerateSecret()
	if _, err := selected.VerifyAndConsume(f.ctx, unknown); err == nil {
		t.Fatal("an unknown secret verified")
	}
	crossed := aRequest
	crossed.AttemptID, crossed.DebitAmount, crossed.ConfigurationRevision = apikey.VerificationAttemptID(commandID(t)), 0, currentRevision
	if _, err := selected.VerifyAndConsume(f.ctx, crossed); err == nil {
		t.Fatal("a retained secret verified at the current revision")
	}
	var r1Effects int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id IN ($2,$3,$4)`, baselineTenant, string(a.ID), string(b.ID), string(rotated.ID)).Scan(&r1Effects); err != nil || r1Effects != 0 {
		t.Fatal("an attempt after the cutoff wrote a retained key's effect", r1Effects, err)
	}
	before := epoch()
	pages := 0
	for done := false; !done; pages++ {
		if pages > 4 {
			t.Fatal("retire did not finish")
		}
		if done, err = retire(epoch()); err != nil {
			t.Fatalf("retire page %d: error_type=%T", pages, err)
		}
	}
	if pages != 4 {
		t.Fatalf("retire took %d calls, want three pages and the final step", pages)
	}
	for _, key := range []apikey.KeyID{a.ID, b.ID, rotated.ID} {
		if revisionOf(key) != currentRevision {
			t.Fatal("a retained tombstone was not re-encoded at the current revision")
		}
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, a.ID, apikey.KeyRevoked, a.Version+1, a.AuthorityVersion+1)
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, id).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("the retained row survived retire", rows, err)
	}
	if epoch() != before+1 {
		t.Fatal("retire did not advance the configuration epoch exactly once")
	}
	if done, err := retire(before); err != nil || !done {
		t.Fatal("a retire rerun was not done", err)
	}
	// The old revision is a definite refusal, on the instance still
	// configured with it and on one without it.
	plain := current
	plain.RetainedRevision = nil
	post, err := apikeypg.NewService(f.pool, plain)
	if err != nil {
		t.Fatal(err)
	}
	for name, service := range map[string]*apikeypg.Service{"still-configured": selected, "dropped": post} {
		attempt := aRequest
		attempt.AttemptID, attempt.DebitAmount = apikey.VerificationAttemptID(commandID(t)), 0
		if out, err := service.VerifyAndConsume(f.ctx, attempt); !definiteRefusal(err) || out.Result != nil {
			t.Fatalf("%s: a retired-revision key was not refused definitely: error_type=%T", name, err)
		}
	}
	if out, err := post.Update(f.ctx, update); !definiteRefusal(err) || out.Record != nil {
		t.Fatalf("the retry of an R1-era update after retire was not definite: error_type=%T", err)
	}
	if out, err := post.Rotate(f.ctx, rotation); err != nil && !definiteRefusal(err) {
		t.Fatalf("the retry of an R1-era rotation after retire was not definite: error_type=%T", err)
	} else if err == nil {
		if receipt, receiptErr := out.Receipt(); receiptErr != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("the retry of an R1-era rotation after retire returned no original receipt", receiptErr)
		}
	}
	// An instance still configured with the retained revision serves keys
	// of the current revision.
	fresh, freshRequest := issueRevisionKeyAs(t, f, selected, f.caller, "retire-current", live)
	if fresh.ConfigurationRevision != currentRevision {
		t.Fatal("the new key is not at the current revision")
	}
	freshRequest.DebitAmount = 0
	if out, err := selected.VerifyAndConsume(f.ctx, freshRequest); err != nil || out.Result == nil {
		t.Fatal("an instance still configured with the retired revision stopped serving current keys", err)
	}
	if retainedRevision == currentRevision {
		t.Fatal("fixture revisions collapsed")
	}
	// The next revision can be adopted.
	next := retainedRevisionConfig(t, plain, apikey.ConfigurationVerifyOnly, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
	adopted, err := apikeypg.NewService(f.pool, next)
	if err != nil {
		t.Fatal(err)
	}
	if err := adopted.MigrateConfigurationRevision(f.ctx, baselineTenant, epoch()); err != nil {
		t.Fatal("the next revision could not be adopted after retire", err)
	}
}

// Re-encoded tombstones still anonymize under a service that no longer
// knows the retired revision.
func TestRetiredTombstonesStillAnonymize(t *testing.T) {
	f := setupNativeConsumer(t)
	installCommandEvidence(t, f)
	installAnonymizationSchema(t, f)
	c := expiryConfig(t, f)
	old, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	a, _ := issueRevisionKeyAs(t, f, old, f.caller, "retire-anonymize", time.Now().UTC().Add(48*time.Hour).Truncate(time.Microsecond))
	until := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	selected, current := adoptRevisionUntil(t, f, c, apikey.ConfigurationVerifyOnly, until)
	waitPast(t, until)
	if out, err := selected.DeleteExpired(f.ctx, apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "retire-anonymize-expire"), Limit: 10}); err != nil || out.Deleted != 1 {
		t.Fatal("expire the retained key", err)
	}
	purgeAgedEvidence(t, f, selected)
	for done := false; !done; {
		var version string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, a.ConfigurationID).Scan(&version); err != nil {
			t.Fatal(err)
		}
		expected, _ := strconv.ParseUint(version, 10, 64)
		if done, err = selected.RetireConfigurationRevision(f.ctx, baselineTenant, expected, 8); err != nil {
			t.Fatalf("retire: error_type=%T", err)
		}
	}
	plain := current
	plain.RetainedRevision = nil
	post, err := apikeypg.NewService(f.pool, plain)
	if err != nil {
		t.Fatal(err)
	}
	scope := admitAnonymization(t, f, false)
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{0x64})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := apikeypg.NewUserAnonymization(post, apikeypg.UserAnonymizationConfig{ConsumerContract: anonymizeContract, CacheConsumerContract: anonymizeCacheContract, RetentionPolicyVersion: 7, BatchSize: 1, EvidenceBatchSize: 64, CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: evidence}})
	if err != nil {
		t.Fatal(err)
	}
	x := anonymizationFixture{f: f, s: post, worker: worker, scope: scope, evidKey: evidence}
	if scrubbed := x.drain(t); scrubbed != 1 {
		t.Fatalf("scrubbed %d keys, want the re-encoded tombstone", scrubbed)
	}
	if fields := x.stored(t, a.ID); fields["Name"] != "" && fields["Name"] != nil {
		t.Fatalf("the re-encoded tombstone kept its name: %v", fields)
	}
	result, err := worker.Complete(f.ctx, scope)
	if err != nil || result.State != apikeypg.UserAnonymizationApplied {
		t.Fatalf("anonymization over a re-encoded tombstone: %+v err=%v", result, err)
	}
}
