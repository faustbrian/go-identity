//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// assertDefiniteDenial requires the pre-check refusal: ErrDenied, no
// principal, NotCommitted and NotDebited, with no claimed command.
func assertDefiniteDenial(t *testing.T, x archiveFixture, name string, out apikey.AtomicVerificationResult, err error) {
	t.Helper()
	if !errors.Is(err, apikey.ErrDenied) || out.Result != nil || out.Outcome != identity.CommitOutcomeNotCommitted || out.State != apikey.VerificationAttemptNotDebited {
		t.Fatalf("%s: got %T %v outcome %v state %v, want a definite NotCommitted denial", name, err, err, out.Outcome, out.State)
	}
}

func commandRows(t *testing.T, x archiveFixture, attempt apikey.VerificationAttemptID) int {
	t.Helper()
	var n int
	if err := x.native.pool.Raw().QueryRow(x.native.ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE command_id=$1`, string(attempt)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An archived organization's key is refused definitely before its attempt
// is claimed, for a fresh attempt and for a retry of an attempt the archive
// interrupted between the pre-check and Work.
func TestOrganizationArchiveRefusesVerificationDefinitely(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, request := x.issueUsable(t, "precheck")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := x.primary.VerifyAndConsume(x.native.ctx, request); err != nil || out.Result == nil {
		t.Fatal("active organization key did not verify", err)
	}

	raced := request
	raced.AttemptID = apikey.VerificationAttemptID(commandID(t))
	archive := func() {
		x.permission.Store(nil)
		x.setState(t, "archived")
	}
	x.permission.Store(&archive)
	out, err := x.primary.VerifyAndConsume(x.native.ctx, raced)
	x.permission.Store(nil)
	// The in-Work fence answers the race fail-closed: a denial, unknown or
	// unavailable outcome that never commits or authenticates.
	var unknown identity.UnknownCommitError
	if out.Result != nil || out.Outcome == identity.CommitOutcomeCommitted || err == nil || !errors.Is(err, apikey.ErrDenied) && !errors.As(err, &unknown) && !errors.Is(err, identity.UnavailableError{}) {
		t.Fatalf("archive racing Work: got %T %v outcome %v, want a fail-closed non-committed answer", err, err, out.Outcome)
	}
	t.Logf("archive racing Work answered %T %v outcome %v", err, err, out.Outcome)
	if n := commandRows(t, x, raced.AttemptID); n != 0 {
		t.Fatal("archive racing Work left a committed effect", n)
	}
	out, err = x.primary.VerifyAndConsume(x.native.ctx, raced)
	assertDefiniteDenial(t, x, "retry after the race", out, err)

	fresh := request
	fresh.AttemptID = apikey.VerificationAttemptID(commandID(t))
	out, err = x.primary.VerifyAndConsume(x.native.ctx, fresh)
	assertDefiniteDenial(t, x, "fresh attempt", out, err)
	if out.Fingerprint != ([32]byte{}) || commandRows(t, x, fresh.AttemptID) != 0 {
		t.Fatal("the pre-check refusal claimed or executed the attempt")
	}
}

// A retry of an attempt that committed before the archive is not replaced
// by the pre-check refusal: it replays its original committed outcome.
func TestOrganizationArchiveKeepsCommittedOriginalReplay(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, request := x.issueUsable(t, "replay")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	original, err := x.primary.VerifyAndConsume(x.native.ctx, request)
	if err != nil || original.Result == nil {
		t.Fatal("active organization key did not verify", err)
	}
	x.setState(t, "archived")
	replay, err := x.primary.VerifyAndConsume(x.native.ctx, request)
	t.Logf("committed replay after archive: %T %v outcome %v state %v principal %v", err, err, replay.Outcome, replay.State, replay.Result != nil)
	if replay.Outcome != identity.CommitOutcomeCommitted || replay.Fingerprint != original.Fingerprint {
		t.Fatal("committed original replay was replaced by a current refusal", err)
	}
}
