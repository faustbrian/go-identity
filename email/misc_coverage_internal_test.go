package email

import (
	"context"
	"errors"
	"math"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestZeroAddressHasNoValues(t *testing.T) {
	t.Parallel()
	var zero Address
	if zero.Display() != "" || zero.Canonical().Record().Value != "" {
		t.Fatal("a zero address exposed a value")
	}
}

// A local-part profile applies its own rules to the joined mailbox too: a
// profile bounded to 64 bytes admits the local part and the domain alone,
// but refuses the joined value, so the final re-normalization is reachable.
func TestParseAppliesTheLocalProfileToTheWholeMailbox(t *testing.T) {
	t.Parallel()
	local, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "mailboxes", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := NewAddressParser(AddressPolicy{MaximumBytes: 512, Canonicalization: local})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Parse("a@example.test"); err != nil {
		t.Fatal("a short mailbox was refused", err)
	}
	long := "a@" + strings.Repeat("b", 50) + "." + strings.Repeat("c", 20) + ".example"
	if _, err := parser.Parse(AddressInput(long)); !errors.Is(err, ErrInvalidAddress) {
		t.Fatal("a mailbox longer than the local-part profile was admitted", err)
	}
}

func TestParseRefusesEmptyLocalPart(t *testing.T) {
	t.Parallel()
	profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "mailboxes", Version: 3, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := NewAddressParser(AddressPolicy{MaximumBytes: 512, Canonicalization: profile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Parse("@example.test"); !errors.Is(err, ErrInvalidAddress) {
		t.Fatal("an empty local part was admitted", err)
	}
}

func TestVerificationURLRefusesHostlessAndRawControlCharacters(t *testing.T) {
	t.Parallel()
	for name, u := range map[string]*url.URL{
		"no host":         {Scheme: "https", Path: "/done"},
		"raw query space": {Scheme: "https", Host: "app.example.test", Path: "/done", RawQuery: "a b"},
	} {
		if _, ok := verificationURL(u, 2048); ok {
			t.Errorf("%s: admitted", name)
		}
	}
}

func TestRemovalPlanRefusesFailedAndNonEmailChanges(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 15, 1, 0, 0, 0, time.UTC)
	state := identity.IdentifierState{User: identity.User{ID: "user", TenantID: "tenant", Status: identity.StatusActive, Version: 9}, AuthorityVersion: 4,
		Identifiers: []identity.Identifier{
			{ID: "a", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "old@example.test", Verified: true, Primary: true, Version: 2},
			{ID: "u", UserID: "user", Kind: identity.IdentifierUsername, CanonicalValue: "handle", Version: 1},
		},
		Verifications: []identity.Verification{
			{IdentifierID: "a", State: identity.VerificationVerified, Version: 2, VerifiedAt: now.Add(-time.Hour)},
			{IdentifierID: "u", State: identity.VerificationPending, Version: 1},
		}}
	policy := RemovalProfile{Sessions: InvalidateIdentifierSessions, Recovery: PreserveVerifiedEmailRecovery}
	stale := identity.IdentifierChange{TenantID: "tenant", UserID: "user", ID: "a", Action: identity.IdentifierRemove, ExpectedUserVersion: 8, ExpectedAuthorityVersion: 4, ExpectedIdentifierVersion: 2, ExpectedVerificationVersion: 2}
	if got, err := policy.PlanRemoval(state, stale, now); err != (identity.ConflictError{}) || got.Retired != nil || got.State.User.Version != 0 {
		t.Fatal("a stale change was not refused by the kernel as a conflict", err)
	}
	username := identity.IdentifierChange{TenantID: "tenant", UserID: "user", ID: "u", Action: identity.IdentifierRemove, ExpectedUserVersion: 9, ExpectedAuthorityVersion: 4, ExpectedIdentifierVersion: 1, ExpectedVerificationVersion: 1}
	if got, err := policy.PlanRemoval(state, username, now); !errors.Is(err, ErrInvalidRemoval) || got.Retired != nil {
		t.Fatal("an email removal policy removed a username", err)
	}
}

func TestSelectPreviousSkipsOtherRowsAndRefusesMalformedCandidate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	state := identity.IdentifierState{User: identity.User{ID: "user", TenantID: "tenant", Status: identity.StatusActive, Version: 9}, AuthorityVersion: 4,
		Identifiers: []identity.Identifier{
			{ID: "candidate", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "new@example.test", Version: 1},
			{ID: "handle", UserID: "user", Kind: identity.IdentifierUsername, CanonicalValue: "handle", Version: 1},
			{ID: "old", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "old@example.test", Verified: true, Primary: true, Version: 2},
			{ID: "pending", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "pending@example.test", Version: 1},
		},
		Verifications: []identity.Verification{
			{IdentifierID: "candidate", State: identity.VerificationPending, Version: 1},
			{IdentifierID: "handle", State: identity.VerificationPending, Version: 1},
			{IdentifierID: "old", State: identity.VerificationVerified, Version: 2, VerifiedAt: now.Add(-time.Hour)},
			{IdentifierID: "pending", State: identity.VerificationPending, Version: 1},
		}}
	profile := ChangeProfile{CurrentAddress: RequirePrimaryAddress, Sessions: InvalidateIdentifierSessions}
	got, err := profile.SelectPrevious(state, "candidate", now)
	if err != nil || got.ID != "old" || !got.Primary {
		t.Fatal("the primary was not selected past the other rows", err, got)
	}
	if _, err := profile.SelectPrevious(state, "bad id", now); !errors.Is(err, ErrInvalidVerification) {
		t.Fatal("a malformed candidate was admitted", err)
	}
	// The kernel partition accepts an exhausted version; selection does not,
	// since the switch could never advance it.
	exhausted := state
	exhausted.Identifiers = slices.Clone(state.Identifiers)
	exhausted.Identifiers[2].Version = math.MaxUint64
	if _, err := profile.SelectPrevious(exhausted, "candidate", now); !errors.Is(err, ErrInvalidVerification) {
		t.Fatal("an exhausted identifier version was selected", err)
	}
}

func TestLifecycleCommandsRefuseMalformedScope(t *testing.T) {
	t.Parallel()
	c := LifecycleCheckpointCommand{Operation: LifecycleCheckpointAnonymize, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	for name, edit := range map[string]func(*LifecycleCheckpointCommand){
		"malformed subject":  func(c *LifecycleCheckpointCommand) { c.SubjectID = "bad subject" },
		"malformed snapshot": func(c *LifecycleCheckpointCommand) { c.SnapshotID = "bad snapshot" },
	} {
		changed := c
		edit(&changed)
		if changed.Validate() == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	export := emailExportCommandFixture(t)
	mismatch := export
	mismatch.ExpectedVersion++
	if mismatch.Validate() == nil {
		t.Error("an export command not bound to its snapshot was admitted")
	}
	// An email cut staged under another projection is not this contributor's.
	key, _ := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	spec := identity.PrivacyExportSnapshotSpecV1{ExportID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: export.TenantID, SubjectID: export.SubjectID, CommandID: export.CommandID, IdentityVersion: export.ExpectedVersion, PrivacyEpoch: export.PrivacyEpoch, LifecycleSequence: 5, RequestedAtMicroseconds: 1}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		projection := identity.PrivacyExportStagedSubjectV1
		if owner == "identity/email" {
			projection = identity.PrivacyExportSubjectJournalV1
		}
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: projection, CheckpointPosition: 7})
	}
	journal, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	foreignCut := export
	foreignCut.ExportSnapshot = journal
	if foreignCut.Validate() == nil {
		t.Error("an export command over another projection's cut was admitted")
	}
	if (LifecycleCheckpointResult{Command: export}).ValidateExportFor(c) == nil {
		t.Error("an anonymization command validated an export result")
	}
}

func TestVerificationHooksOperationRefusesNilOwner(t *testing.T) {
	t.Parallel()
	var none *VerificationHooks
	if _, err := none.operation(context.Background(), identity.CommandBinding{}); !errors.Is(err, ErrInvalidVerification) {
		t.Fatal("a nil hook owner produced an operation", err)
	}
}
