package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func recoveryMatchBinding() identity.CommandBinding {
	return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", OperationID: "identity.risk.lockout.start", RecordID: "record", SchemaID: "schema", SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 3}
}

func TestRecoveryCommandIDAcceptsOnlySixteenRawBytes(t *testing.T) {
	raw, ok := recoveryCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	if !ok || !bytes.Equal(raw, bytes.Repeat([]byte{1}, 16)) {
		t.Fatal("a valid command ID was refused", raw, ok)
	}
	for _, id := range []identity.CommandID{"", "AQEBAQEBAQEBAQEBAQEB", "AQEBAQEBAQEBAQEBAQEBAQEB", "AQEBAQEBAQEBAQEBAQEBA!", "AQEBAQEBAQEBAQEBAQEBAQ=="} {
		if raw, ok := recoveryCommandID(id); ok || raw != nil {
			t.Fatal("a malformed command ID was decoded", id)
		}
	}
}

func TestBindingDigestMatchesRefusesEveryOtherDigest(t *testing.T) {
	b := recoveryMatchBinding()
	digest := bindingDigest(b)
	if !bindingDigestMatches(b, digest[:]) {
		t.Fatal("the original digest was refused")
	}
	flipped := digest
	flipped[31] ^= 1
	other := b
	other.PolicyVersion++
	otherDigest := bindingDigest(other)
	for name, stored := range map[string][]byte{"empty": nil, "short": digest[:31], "long": append(digest[:], 0), "flipped": flipped[:], "other binding": otherDigest[:]} {
		if bindingDigestMatches(b, stored) {
			t.Fatal("a foreign digest matched", name)
		}
	}
}

func TestLockoutTransitionMatchesRefusesEveryForeignRow(t *testing.T) {
	b := recoveryMatchBinding()
	l := identitypostgres.LifecyclePlan{BeforeVersion: 5, AfterVersion: 6}
	digest := bindingDigest(b)
	if !lockoutTransitionMatches(b, l, "record", b.OperationID, "5", "6", digest[:]) {
		t.Fatal("the original transition was refused")
	}
	for name, matches := range map[string]bool{
		"other record":    lockoutTransitionMatches(b, l, "other", b.OperationID, "5", "6", digest[:]),
		"other operation": lockoutTransitionMatches(b, l, "record", "identity.risk.lockout.end", "5", "6", digest[:]),
		"other before":    lockoutTransitionMatches(b, l, "record", b.OperationID, "4", "6", digest[:]),
		"other after":     lockoutTransitionMatches(b, l, "record", b.OperationID, "5", "7", digest[:]),
		"other digest":    lockoutTransitionMatches(b, l, "record", b.OperationID, "5", "6", digest[:31]),
	} {
		if matches {
			t.Fatal("a foreign lockout transition matched", name)
		}
	}
}

func TestIssuedEvidenceMatchesRefusesEveryForeignRow(t *testing.T) {
	b := recoveryMatchBinding()
	digest := bindingDigest(b)
	if !issuedEvidenceMatches(b, "record", "user", b.OperationID, digest[:]) {
		t.Fatal("the original evidence was refused")
	}
	for name, matches := range map[string]bool{
		"other record":  issuedEvidenceMatches(b, "other", "user", b.OperationID, digest[:]),
		"other user":    issuedEvidenceMatches(b, "record", "other", b.OperationID, digest[:]),
		"other purpose": issuedEvidenceMatches(b, "record", "user", "other", digest[:]),
		"other digest":  issuedEvidenceMatches(b, "record", "user", b.OperationID, nil),
	} {
		if matches {
			t.Fatal("foreign issued evidence matched", name)
		}
	}
}

type fakeRecoveryRows struct {
	rows    int
	scanErr error
	err     error
	read    int
}

func (f *fakeRecoveryRows) Next() bool {
	if f.read == f.rows {
		return false
	}
	f.read++
	return true
}

func (f *fakeRecoveryRows) Scan(dest ...any) error {
	if f.scanErr != nil {
		return f.scanErr
	}
	*dest[0].(*string) = "scanned"
	return nil
}

func (f *fakeRecoveryRows) Err() error { return f.err }

// Only a clean empty result is absence, and only one scanned row is evidence:
// every failure or extra row stays unknown, never noncommit.
func TestSingleRecoveryRowClassifiesEveryResult(t *testing.T) {
	failed := errors.New("synthetic")
	for name, tc := range map[string]struct {
		rows fakeRecoveryRows
		want recoveryRow
	}{
		"absent":            {fakeRecoveryRows{}, recoveryRowAbsent},
		"absent read error": {fakeRecoveryRows{err: failed}, recoveryRowUnknown},
		"one":               {fakeRecoveryRows{rows: 1}, recoveryRowOne},
		"scan error":        {fakeRecoveryRows{rows: 1, scanErr: failed}, recoveryRowUnknown},
		"second row":        {fakeRecoveryRows{rows: 2}, recoveryRowUnknown},
		"trailing error":    {fakeRecoveryRows{rows: 1, err: failed}, recoveryRowUnknown},
	} {
		var dest string
		rows := tc.rows
		if got := singleRecoveryRow(&rows, &dest); got != tc.want {
			t.Fatal("single recovery row misclassified", name, got)
		}
		if tc.want == recoveryRowOne && dest != "scanned" {
			t.Fatal("the row was not scanned into its destination", name)
		}
	}
}

func TestOwnsLockoutRecoveryRefusesEveryForeignFeature(t *testing.T) {
	owner, err := NewRepository(lockoutMutationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	own := identitypostgres.FeatureRegistration{Contributor: owner.Descriptor(), Operation: LockoutOperation(risk.StartLockout)}
	ending := own
	ending.Operation = LockoutOperation(risk.EndLockout)
	if !owner.ownsLockoutRecovery(own) || !owner.ownsLockoutRecovery(ending) {
		t.Fatal("the owner's own lockout recovery was refused")
	}
	foreign := own
	foreign.Contributor = identitypostgres.ContributorDescriptor{}
	other := own
	other.Operation = issueOperationFor("subject")
	unconfigured := *owner
	unconfigured.lockoutMutation = nil
	for name, owns := range map[string]bool{
		"foreign contributor": owner.ownsLockoutRecovery(foreign),
		"other operation":     owner.ownsLockoutRecovery(other),
		"no lockout mutation": unconfigured.ownsLockoutRecovery(own),
	} {
		if owns {
			t.Fatal("a foreign lockout recovery was owned", name)
		}
	}
}

func TestRepositoryRecoveryUsableRefusesUnconstructed(t *testing.T) {
	owner, err := NewRepository(lockoutMutationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if !owner.recoveryUsable(context.Background()) {
		t.Fatal("a constructed repository refused recovery")
	}
	var absent *Repository
	for name, usable := range map[string]bool{
		//glippy:ignore nil-context -- this row proves a nil context is refused.
		"nil context":    owner.recoveryUsable(nil),
		"nil repository": absent.recoveryUsable(context.Background()),
		"empty schema":   (&Repository{}).recoveryUsable(context.Background()),
	} {
		if usable {
			t.Fatal("an unusable recovery was admitted", name)
		}
	}
}

func TestCaptchaSiteDisableRecoveryClassifiesEveryRow(t *testing.T) {
	command, event := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	other := bytes.Repeat([]byte{3}, 16)
	for name, tc := range map[string]struct {
		revision         string
		enabled          bool
		stored, storedEv []byte
		orig, origEv     []byte
		want             identitypostgres.RecoveryStatus
	}{
		"untouched":               {"1", true, nil, nil, command, event, identitypostgres.RecoveryNotCommitted},
		"first disabled":          {"1", false, nil, nil, command, event, identitypostgres.RecoveryUnknown},
		"first with command":      {"1", true, command, nil, command, event, identitypostgres.RecoveryUnknown},
		"first with event":        {"1", true, nil, event, command, event, identitypostgres.RecoveryUnknown},
		"second revision enabled": {"2", true, nil, nil, command, event, identitypostgres.RecoveryUnknown},
		"original disable":        {"2", false, command, event, command, event, identitypostgres.RecoveryCommitted},
		"second still enabled":    {"2", true, command, event, command, event, identitypostgres.RecoveryUnknown},
		"third revision":          {"3", false, command, event, command, event, identitypostgres.RecoveryUnknown},
		"other command":           {"2", false, other, event, command, event, identitypostgres.RecoveryUnknown},
		"other event":             {"2", false, command, other, command, event, identitypostgres.RecoveryUnknown},
		"undecodable command":     {"2", false, nil, event, nil, event, identitypostgres.RecoveryUnknown},
		"undecodable event":       {"2", false, command, nil, command, nil, identitypostgres.RecoveryUnknown},
	} {
		if got := captchaSiteDisableRecovery(tc.revision, tc.enabled, tc.stored, tc.storedEv, tc.orig, tc.origEv); got != tc.want {
			t.Fatal("captcha site disable recovery misclassified", name, got)
		}
	}
}

// A CAPTCHA reservation is never negative proof for the counter or phone
// evidence the same command selected: absent CAPTCHA evidence with any
// retained, unknown or failed later role is never noncommit.
func TestFirstRetainedRecoveryNeverProvesNoncommitOverRetainedEvidence(t *testing.T) {
	failed := errors.New("synthetic")
	step := func(status identitypostgres.RecoveryStatus, err error) recoveryStep {
		return func() (identitypostgres.RecoveryStatus, error) { return status, err }
	}
	unread := func() (identitypostgres.RecoveryStatus, error) {
		t.Fatal("a later role was read after an earlier one decided")
		return identitypostgres.RecoveryUnknown, nil
	}
	absent := step(identitypostgres.RecoveryNotCommitted, nil)
	for name, tc := range map[string]struct {
		steps  []recoveryStep
		status identitypostgres.RecoveryStatus
		err    error
	}{
		"captcha only absent":          {[]recoveryStep{absent, nil, nil}, identitypostgres.RecoveryNotCommitted, nil},
		"every role absent":            {[]recoveryStep{absent, absent, absent}, identitypostgres.RecoveryNotCommitted, nil},
		"retained counter":             {[]recoveryStep{absent, step(identitypostgres.RecoveryCommitted, nil), unread}, identitypostgres.RecoveryCommitted, nil},
		"unknown counter":              {[]recoveryStep{absent, step(identitypostgres.RecoveryUnknown, nil), unread}, identitypostgres.RecoveryUnknown, nil},
		"failed counter":               {[]recoveryStep{absent, step(identitypostgres.RecoveryNotCommitted, failed), unread}, identitypostgres.RecoveryNotCommitted, failed},
		"retained phone evidence":      {[]recoveryStep{absent, nil, step(identitypostgres.RecoveryCommitted, nil)}, identitypostgres.RecoveryCommitted, nil},
		"retained phone after counter": {[]recoveryStep{absent, absent, step(identitypostgres.RecoveryCommitted, nil)}, identitypostgres.RecoveryCommitted, nil},
		"unknown phone evidence":       {[]recoveryStep{absent, absent, step(identitypostgres.RecoveryUnknown, nil)}, identitypostgres.RecoveryUnknown, nil},
		"retained captcha decides":     {[]recoveryStep{step(identitypostgres.RecoveryCommitted, nil), unread, unread}, identitypostgres.RecoveryCommitted, nil},
		"failed captcha decides":       {[]recoveryStep{step(identitypostgres.RecoveryNotCommitted, failed), unread, unread}, identitypostgres.RecoveryNotCommitted, failed},
	} {
		status, err := firstRetainedRecovery(tc.steps...)
		if status != tc.status || !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
			t.Fatal("selected roles recovered the wrong outcome", name, status, err)
		}
	}
}
