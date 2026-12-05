package postgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAnonymizedSessionCheckpointBindsOriginalGeneration(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "checkpoint-tenant", UserID: "checkpoint-recipient", CascadeID: cascade, Generation: 2}
	contract := kernel.StatusConsumerContract{Version: 3, Fingerprint: [32]byte{0xa1}}
	event := strings.Repeat("d1", 32)
	when := time.Date(2026, 12, 5, 6, 30, 0, 123456000, time.UTC)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x51})
	if err != nil {
		t.Fatal(err)
	}
	worker := &AnonymizedSessionCompletion{selection: kernel.UserAnonymizeConsumerSelection{ID: "identity/session", Contract: contract, RetentionPolicyVersion: 7},
		currentKeyVersion: 5, keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	admission := kernel.UserAnonymizeConsumerAdmission{EventID: event, EventSchemaVersion: 1, UserVersion: 11, PrivacyEpoch: 13}
	ack, err := worker.seal(scope, admission, when)
	if err != nil {
		t.Fatal(err)
	}
	r := ack.Record()
	if r.CascadeID != cascade || r.Generation != 2 || r.ConsumerID != "identity/session" || r.ContractVersion != 3 ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.Status != identity.LifecycleAcknowledgementApplied || r.LimitationCode != "" ||
		r.OccurredAtMicroseconds != when.UnixMicro() || r.EvidenceKeyVersion != 5 || r.Digest == ([32]byte{}) {
		t.Fatal("applied checkpoint lost its owned mutation, trigger, or exact generation")
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	row := storedSessionAnonymizationCheckpoint{wire: wire, occurred: when, keyVersion: 5, event: event, eventSchema: 1,
		contractVersion: 3, contractFingerprint: contract.Fingerprint[:]}
	for _, kind := range []string{"exact", "other-generation", "other-trigger", "other-key", "wrong-contract", "wrong-time", "damaged-wire"} {
		t.Run(kind, func(t *testing.T) {
			readScope, retained := scope, row
			switch kind {
			case "other-generation":
				readScope.Generation++
			case "other-trigger":
				retained.event = strings.Repeat("a1", 32)
			case "other-key":
				retained.keyVersion++
			case "wrong-contract":
				retained.contractFingerprint = make([]byte, 32)
			case "wrong-time":
				retained.occurred = when.Add(time.Microsecond)
			case "damaged-wire":
				retained.wire = append([]byte{}, wire...)
				retained.wire[len(retained.wire)-1] ^= 1
			}
			got, err := worker.verify(readScope, retained)
			if kind == "exact" {
				if err != nil || got.Record() != r {
					t.Fatal("exact retained evidence changed on retry", err)
				}
				return
			}
			if err == nil || got.Valid() {
				t.Fatal("nonmatching or unavailable history must not acknowledge", err)
			}
		})
	}
}
