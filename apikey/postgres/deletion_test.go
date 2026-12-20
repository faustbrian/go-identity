package postgres

import (
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDeletionTombstoneIsExactOwnedMonotonicAndTerminal(t *testing.T) {
	c, before := recordFixture(t)
	target := before.Owner.Spec()
	after, changed, err := revokeDeletionRecord(before, c, target.TenantID, target.UserID)
	want := before
	want.Version++
	want.AuthorityVersion++
	want.RootVersion++
	want.Status = apikey.KeyRevoked
	want.Grant = []string{}
	if err != nil || !changed || !reflect.DeepEqual(after, want) {
		t.Fatal("deletion tombstone widened or rewrote native key history", err)
	}
	again, changed, err := revokeDeletionRecord(after, c, target.TenantID, target.UserID)
	if err != nil || changed || !reflect.DeepEqual(after, again) {
		t.Fatal("terminal key revocation was applied twice", err)
	}
	for _, foreign := range []bool{false, true} {
		other := before
		if foreign {
			other.Owner, _ = apikey.NewOwner(apikey.OwnerSpec{TenantID: target.TenantID, Kind: apikey.OwnerOrganization, OrganizationID: "org-a", Version: 1})
		} else {
			other.Owner, _ = apikey.NewOwner(apikey.OwnerSpec{TenantID: target.TenantID, Kind: apikey.OwnerUser, UserID: "neighbor", Version: 1})
		}
		if _, _, err := revokeDeletionRecord(other, c, target.TenantID, target.UserID); err == nil {
			t.Fatal("deletion changed an organization or neighbor key")
		}
	}
	before.Version = ^uint64(0)
	if _, _, err := revokeDeletionRecord(before, c, target.TenantID, target.UserID); err == nil {
		t.Fatal("overflowed deletion tombstone reset authority")
	}
}

func TestDeletionCheckpointRetainsOriginalEvidenceKeyAndExactCompletion(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	next, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x74})
	if err != nil {
		t.Fatal(err)
	}
	s := &DeletionContributor{config: DeletionConfig{ActorID: "maintenance", ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1, CurrentEvidenceKeyVersion: 6, RetainedEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key, 6: next}}}
	r := apikey.DeletionKeyCommand{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", OriginalCommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", UserID: "subject", CascadeID: "AwMDAwMDAwMDAwMDAwMDAw", Generation: 1, UserVersion: 3, AuthorityVersion: 4, PrivacyEpoch: 2}
	event := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	at := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC).UnixMicro()
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: r.CascadeID, Generation: 1, ConsumerID: "identity/apikey", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: event, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, OccurredAtMicroseconds: at, Status: identity.LifecycleAcknowledgementApplied}, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	core := deletionCore{Schema: 1, Request: deletionWire(r), ActorID: s.config.ActorID, Contract: s.config.ConsumerContract, RetentionPolicyVersion: 1, EventID: event, Version: 1, Processed: 1, Revoked: 1, CursorConfiguration: "config", CursorKey: "key", Changes: []deletionChange{}, Complete: true, OccurredAtMicroseconds: at}
	effect := deletionEffect{deletionPayload: deletionPayload{Core: core, Evidence: wire, KeyVersion: 5}}
	if got, err := s.authenticateEffect(effect, r, event); err != nil || got.Record() != ack.Record() {
		t.Fatal("retained original evidence was replaced by the current key", err)
	}
	for _, change := range []func(*deletionEffect){
		func(e *deletionEffect) { e.Core.Complete = false },
		func(e *deletionEffect) { e.Core.Request.OriginalCommandID = r.CommandID },
		func(e *deletionEffect) { e.Core.Request.AuthorityVersion++ },
		func(e *deletionEffect) { e.Core.Contract.Version++ },
		func(e *deletionEffect) { e.Core.EventID = "foreign" },
		func(e *deletionEffect) { e.Core.Version++ },
		func(e *deletionEffect) { e.KeyVersion = 6 },
	} {
		bad := effect
		change(&bad)
		if got, err := s.authenticateEffect(bad, r, event); err == nil || got.Valid() {
			t.Fatal("foreign or partial checkpoint exposed completion")
		}
	}
	delete(s.config.RetainedEvidenceKeys, 5)
	if got, err := s.authenticateEffect(effect, r, event); err == nil || got.Valid() {
		t.Fatal("missing old evidence key silently used the current key")
	}
}
