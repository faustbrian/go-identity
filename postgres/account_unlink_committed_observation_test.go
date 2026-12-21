package postgres

import (
	"bytes"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func committedUnlinkObservationFixture(t *testing.T) (CommittedAccountUnlinkSource, commandObservation, identity.AccountUnlinkReceipt) {
	t.Helper()
	b, plan := unlinkPlanFixture(t)
	fp := [32]byte{5}
	wire, err := encodeKernelPlan(b, fp, plan)
	if err != nil {
		t.Fatal(err)
	}
	receipt := identity.AccountUnlinkReceipt{AccountID: identity.AccountID(b.RecordID), ExpectedAccountVersion: 1, ExpectedSocialLinkVersion: 7, ExpectedCredentialVersion: 3, TombstoneVersion: 2, SocialLinkVersion: 8, CredentialVersion: 4, InvalidatesCredential: true, ProviderOutcome: identity.ProviderRevocationNotRequested}
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, User: identity.User{TenantID: b.TenantID, ID: b.UserID, Status: identity.StatusActive, Version: 2}, ExpectedVersion: 1, Unlink: &receipt, AuditEventID: "audit-a"}
	scope := commandSafeFields(b, nil)
	encoded, err := encodeJournalResult(claimRequest{safeFields: scope}, result)
	if err != nil {
		t.Fatal(err)
	}
	state, class := "committed", "committed"
	now := time.Unix(1000, 0).UTC()
	version := int32(1)
	source := CommittedAccountUnlinkSource{TenantID: b.TenantID, UserID: b.UserID, AccountID: identity.AccountID(b.RecordID), CommandID: b.CommandID, BeforeVersion: 1, AfterVersion: 2, EventID: lifecycleEventID(b.CommandID, plan.Lifecycle.EventIndex), EventIndex: plan.Lifecycle.EventIndex, CanonicalSHA256: [32]byte{9}}
	o := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: scope, fingerprint: fp[:], fingerprintKeyVersion: 1, state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: encoded, plan: wire}
	return source, o, receipt
}

func TestCommittedAccountUnlinkObservationPreservesOriginalIndependentLinkGeneration(t *testing.T) {
	source, o, want := committedUnlinkObservationFixture(t)
	before := bytes.Clone(o.result)
	got, err := committedAccountUnlinkReceipt(source, o)
	if err != nil || got != want || !bytes.Equal(before, o.result) {
		t.Fatal("committed unlink lost its original independent link generation", err)
	}
	for name, change := range map[string]func(*CommittedAccountUnlinkSource){
		"tenant":         func(s *CommittedAccountUnlinkSource) { s.TenantID = "other" },
		"user":           func(s *CommittedAccountUnlinkSource) { s.UserID = "other" },
		"account":        func(s *CommittedAccountUnlinkSource) { s.AccountID = "other" },
		"command":        func(s *CommittedAccountUnlinkSource) { s.CommandID = "AAAAAAAAAAAAAAAAAAAABg" },
		"before version": func(s *CommittedAccountUnlinkSource) { s.BeforeVersion = 2; s.AfterVersion = 3 },
		"event": func(s *CommittedAccountUnlinkSource) {
			s.EventID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
		"event index":               func(s *CommittedAccountUnlinkSource) { s.EventIndex++ },
		"oversized event":           func(s *CommittedAccountUnlinkSource) { s.EventID += s.EventID },
		"missing canonical binding": func(s *CommittedAccountUnlinkSource) { s.CanonicalSHA256 = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			other := source
			change(&other)
			if got, err := committedAccountUnlinkReceipt(other, o); err == nil || got != (identity.AccountUnlinkReceipt{}) {
				t.Fatal("another original received unlink receipt")
			}
		})
	}
}

func TestCommittedAccountUnlinkObservationDoesNotPromoteNonCommittedHistory(t *testing.T) {
	source, original, _ := committedUnlinkObservationFixture(t)
	for name, change := range map[string]func(*commandObservation){
		"pending":         func(o *commandObservation) { o.state = new("pending") },
		"aborted":         func(o *commandObservation) { o.state = new("aborted") },
		"retired":         func(o *commandObservation) { o.retired = true },
		"foreign purpose": func(o *commandObservation) { o.purpose = "identity.account.link-token" },
		"missing result":  func(o *commandObservation) { o.result = nil },
		"missing plan":    func(o *commandObservation) { o.plan = nil },
	} {
		t.Run(name, func(t *testing.T) {
			o := original
			change(&o)
			if got, err := committedAccountUnlinkReceipt(source, o); err == nil || got != (identity.AccountUnlinkReceipt{}) {
				t.Fatal("noncommitted original supplied unlink generation")
			}
		})
	}
}
