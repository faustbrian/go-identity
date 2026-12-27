//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// retainedChild reads the installed retained row that no update may rewrite.
func retainedChild(t *testing.T, f nativeConsumerFixture, configuration string) (until time.Time, enabled bool, epoch string) {
	t.Helper()
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT verify_until,enabled,authority_version::text FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, configuration).Scan(&until, &enabled, &epoch); err != nil {
		t.Fatal(err)
	}
	return until, enabled, epoch
}

// A retained-revision key updates in place at its own revision within its
// live verification lease: a rename keeps it verifiable at the retained
// revision, a widening grant is refused, a disabled child refuses, and the
// retained row and its cutoff are never rewritten. Current keys update as
// before.
func TestRetainedRevisionUpdateKeepsRevisionAndCutoff(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	old, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	target, request := issueReviewRevisionKey(t, f, old, "retained-update-target")
	sibling, _ := issueReviewRevisionKey(t, f, old, "retained-update-sibling")
	selected, configuration := adoptReviewRevision(t, f, f.config, apikey.ConfigurationVerifyOnly)
	current, _ := issueReviewRevisionKey(t, f, selected, "current-update-target")
	cutoff, _, _ := retainedChild(t, f, target.ConfigurationID)
	key := func(name string) identity.IdempotencyKey {
		t.Helper()
		k, err := identity.NewIdempotencyKey([]byte("retained-update-" + name))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	updated, err := selected.Update(f.ctx, apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: key("rename"), KeyID: target.ID, ExpectedVersion: target.Version, Name: "retained renamed", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"})
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted || updated.Record == nil || updated.Record.Name != "retained renamed" ||
		updated.Record.ConfigurationRevision != target.ConfigurationRevision || !updated.Record.ExpiresAt.Equal(target.ExpiresAt) {
		t.Fatal("a retained key was not renamed in place at its own revision", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
	if until, enabled, _ := retainedChild(t, f, target.ConfigurationID); !until.Equal(cutoff) || !enabled {
		t.Fatal("updating a retained key rewrote its retained row")
	}
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if verified, err := selected.VerifyAndConsume(f.ctx, request); err != nil || verified.Result == nil {
		t.Fatal("the renamed retained key no longer verifies at its revision", err)
	}
	widened, err := selected.Update(f.ctx, apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: key("widen"), KeyID: target.ID, ExpectedVersion: updated.Record.Version, Name: "retained widened", Permissions: []string{"invoice.read", "invoice.write"}, Network: "192.0.2.31"})
	if err == nil || widened.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a retained key widened its grant", err)
	}
	if renamed, err := selected.Update(f.ctx, apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: key("current"), KeyID: current.ID, ExpectedVersion: current.Version, Name: "current renamed", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}); err != nil || renamed.Record == nil || renamed.Record.ConfigurationRevision != configuration.Configuration.Spec().Revision {
		t.Fatal("a current key no longer updates", err)
	}
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`, baselineTenant, target.ConfigurationID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retained row was not disabled", err)
	}
	if out, err := selected.Update(f.ctx, apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: key("disabled"), KeyID: sibling.ID, ExpectedVersion: sibling.Version, Name: "disabled child", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a disabled retained child admitted an update", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
}

// After the cutoff a new update of a retained key is a definite refusal, while
// the retry of an update committed before it returns its original receipt.
func TestRetainedRevisionUpdateAcrossCutoff(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	old, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := issueReviewRevisionKey(t, f, old, "cutoff-update-target")
	sibling, _ := issueReviewRevisionKey(t, f, old, "cutoff-update-sibling")
	until := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	selected, _ := adoptRevisionUntil(t, f, f.config, apikey.ConfigurationVerifyOnly, until)
	key, err := identity.NewIdempotencyKey([]byte("cutoff-update-committed"))
	if err != nil {
		t.Fatal(err)
	}
	request := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: key, KeyID: target.ID, ExpectedVersion: target.Version, Name: "before cutoff", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}
	original, err := selected.Update(f.ctx, request)
	if err != nil || original.Receipt.Outcome != identity.CommitOutcomeCommitted || original.Record == nil {
		t.Fatal("a retained key did not update before its cutoff", err)
	}
	waitPast(t, until)
	replay, err := selected.Update(f.ctx, request)
	if err != nil || replay.Receipt.Binding != original.Receipt.Binding || replay.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the retry of a committed update lost its original receipt after the cutoff", err)
	}
	fresh, err := identity.NewIdempotencyKey([]byte("cutoff-update-fresh"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := selected.Update(f.ctx, apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: fresh, KeyID: sibling.ID, ExpectedVersion: sibling.Version, Name: "after cutoff", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"})
	var unknown identity.UnknownCommitError
	if !errors.Is(err, apikey.ErrDenied) || errors.As(err, &unknown) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatalf("an update after the cutoff was not a definite refusal: error_type=%T outcome=%d", err, out.Receipt.Outcome)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
}
