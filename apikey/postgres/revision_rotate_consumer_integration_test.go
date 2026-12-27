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

// Rotating a retained-revision key within its verification lease revokes it
// at its own revision and issues a current-revision successor that keeps the
// original deadline but not the retained cutoff: the successor verifies after
// the cutoff, while the retained row is never rewritten. After the cutoff a
// new rotation of a retained key is a definite refusal, and the retry of a
// rotation committed before it returns the original receipt.
func TestRetainedRevisionRotateMovesToCurrentRevision(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	old, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	target, _ := issueReviewRevisionKey(t, f, old, "retained-rotate-target")
	sibling, _ := issueReviewRevisionKey(t, f, old, "retained-rotate-sibling")
	until := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond)
	selected, configuration := adoptRevisionUntil(t, f, f.config, apikey.ConfigurationVerifyOnly, until)
	cutoff, _, _ := retainedChild(t, f, target.ConfigurationID)
	key := func(name string) identity.IdempotencyKey {
		t.Helper()
		k, err := identity.NewIdempotencyKey([]byte("retained-rotate-" + name))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	request := apikey.Rotation{Authentication: f.caller, IdempotencyKey: key("committed"), KeyID: target.ID, ExpectedVersion: target.Version, Network: "192.0.2.31"}
	rotated, err := selected.Rotate(f.ctx, request)
	if err != nil {
		t.Fatal("a retained key did not rotate within its lease", err)
	}
	successor, ok := rotated.Record()
	if !ok || successor.PreviousID != target.ID || successor.ConfigurationRevision != configuration.Configuration.Spec().Revision || !successor.ExpiresAt.Equal(target.ExpiresAt) {
		t.Fatal("the successor is not a current-revision key keeping the original deadline")
	}
	receipt, err := rotated.Receipt()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := rotated.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, target.ID, apikey.KeyRevoked, target.Version+1, target.AuthorityVersion+1)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
	if until, enabled, _ := retainedChild(t, f, target.ConfigurationID); !until.Equal(cutoff) || !enabled {
		t.Fatal("rotating a retained key rewrote its retained row")
	}
	waitPast(t, until)
	verify := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: successor.ConfigurationID, ConfigurationRevision: successor.ConfigurationRevision, Candidate: successor.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
	if out, err := selected.VerifyAndConsume(f.ctx, verify); err != nil || out.Result == nil {
		t.Fatal("the current-revision successor inherited the retained cutoff", err)
	}
	replay, err := selected.Rotate(f.ctx, request)
	if err != nil {
		t.Fatal("the retry of a committed rotation failed after the cutoff", err)
	}
	if again, err := replay.Receipt(); err != nil || again.Binding != receipt.Binding || again.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the retry of a committed rotation lost its original receipt", err)
	}
	out, err := selected.Rotate(f.ctx, apikey.Rotation{Authentication: f.caller, IdempotencyKey: key("after-cutoff"), KeyID: sibling.ID, ExpectedVersion: sibling.Version, Network: "192.0.2.31"})
	var unknown identity.UnknownCommitError
	if !errors.Is(err, apikey.ErrDenied) || errors.As(err, &unknown) {
		t.Fatalf("a rotation after the cutoff was not a definite refusal: error_type=%T", err)
	}
	if _, ok := out.Record(); ok {
		t.Fatal("a refused rotation disclosed a successor")
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
}

// A disabled retained row refuses rotation before the cutoff: the refusal is
// definite, discloses no successor and leaves the key and its sibling intact.
func TestRetainedRevisionRotateRefusesDisabledRow(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	old, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	target, _ := issueReviewRevisionKey(t, f, old, "retained-rotate-disabled-target")
	sibling, _ := issueReviewRevisionKey(t, f, old, "retained-rotate-disabled-sibling")
	selected, _ := adoptRevisionUntil(t, f, f.config, apikey.ConfigurationVerifyOnly, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`, baselineTenant, target.ConfigurationID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retained row was not disabled", err)
	}
	k, err := identity.NewIdempotencyKey([]byte("retained-rotate-disabled"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := selected.Rotate(f.ctx, apikey.Rotation{Authentication: f.caller, IdempotencyKey: k, KeyID: target.ID, ExpectedVersion: target.Version, Network: "192.0.2.31"})
	var unknown identity.UnknownCommitError
	if !errors.Is(err, apikey.ErrDenied) || errors.As(err, &unknown) {
		t.Fatalf("rotation under a disabled retained row was not a definite refusal: error_type=%T", err)
	}
	if _, ok := out.Record(); ok {
		t.Fatal("a refused rotation disclosed a successor")
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, target.ID, apikey.KeyActive, target.Version, target.AuthorityVersion)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
}
