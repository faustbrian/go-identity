package postgres

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDeletionPreferenceAuthenticatesOriginalCheckpoint(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.DeletionCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	worker := &DeletionPreferenceContributor{
		selection: kernel.DeletionConsumerSelection{ID: "identity/i18n", Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1},
		keys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key},
	}
	when := time.Unix(100, 1000).UTC()
	for _, present := range []bool{true, false} {
		status, prior, checkpoint := identity.LifecycleAcknowledgementApplied, "3", uint64(4)
		if !present {
			status, prior, checkpoint = identity.LifecycleAcknowledgementNotApplicable, "0", 1
		}
		spec := identity.LifecycleAcknowledgementSpecV1{
			CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "identity/i18n", ContractVersion: 1,
			EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: strings.Repeat("a", 64), EventSchemaMajor: 1,
			CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: when.UnixMicro(),
		}
		ack, err := identity.SealLifecycleAcknowledgementV1(spec, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := ack.MarshalBinary()
		row := storedPreferenceDeletion{wire: wire, occurred: when, keyVersion: 5, status: string(status), checkpoint: "4", priorCheckpoint: prior, prior: prior, present: present,
			erasedThrough: prior,
			commandID:     "AgICAgICAgICAgICAgICAg", manifest: "identity-lifecycle-consumers-v1", event: spec.EventID, eventSchema: 1, contractVersion: 1,
			contractFingerprint: append([]byte(nil), worker.selection.Contract.Fingerprint[:]...)}
		row.commandKey, _ = base64.RawURLEncoding.DecodeString(row.commandID)
		if !present {
			row.checkpoint = "1"
		}
		if got, err := worker.verify(scope, row); err != nil || got.Record() != ack.Record() {
			t.Fatal("original authenticated checkpoint did not survive native decoding", err)
		}
		for _, variant := range []struct {
			name string
			edit func(*storedPreferenceDeletion)
		}{
			{"changed wire", func(r *storedPreferenceDeletion) { r.wire = append(append([]byte(nil), r.wire...), 0) }},
			{"missing key", func(r *storedPreferenceDeletion) { r.keyVersion = 6 }},
			{"current key substitution", func(r *storedPreferenceDeletion) { r.keyVersion = 1 }},
			{"wrong consumer contract", func(r *storedPreferenceDeletion) { r.contractVersion++ }},
			{"changed fingerprint", func(r *storedPreferenceDeletion) { r.contractFingerprint = make([]byte, 32) }},
			{"changed event", func(r *storedPreferenceDeletion) { r.event = strings.Repeat("b", 64) }},
			{"changed event schema", func(r *storedPreferenceDeletion) { r.eventSchema++ }},
			{"changed checkpoint", func(r *storedPreferenceDeletion) { r.checkpoint = "5" }},
			{"changed prior checkpoint", func(r *storedPreferenceDeletion) { r.priorCheckpoint = "2" }},
			{"unexhausted cursor", func(r *storedPreferenceDeletion) { r.erasedThrough = "1" }},
			{"impossible original version", func(r *storedPreferenceDeletion) { r.prior = "5" }},
			{"different command", func(r *storedPreferenceDeletion) { r.commandID = "AwMDAwMDAwMDAwMDAwMDAw" }},
			{"different manifest", func(r *storedPreferenceDeletion) { r.manifest = "identity-lifecycle-consumers-v2" }},
			{"pending status", func(r *storedPreferenceDeletion) { r.status = "pending" }},
			{"different applicability", func(r *storedPreferenceDeletion) { r.present = !r.present }},
			{"different timestamp", func(r *storedPreferenceDeletion) { r.occurred = r.occurred.Add(time.Microsecond) }},
		} {
			t.Run(string(status)+"/"+variant.name, func(t *testing.T) {
				changed := row
				variant.edit(&changed)
				if got, err := worker.verify(scope, changed); err == nil || got.Valid() {
					t.Fatal("altered retained checkpoint returned authenticated completion")
				}
			})
		}
		for _, edit := range []func(*kernel.DeletionCascadeScope){
			func(s *kernel.DeletionCascadeScope) { s.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw" },
			func(s *kernel.DeletionCascadeScope) { s.Generation++ },
		} {
			changed := scope
			edit(&changed)
			if got, err := worker.verify(changed, row); err == nil || got.Valid() {
				t.Fatal("an exact authenticated acknowledgement crossed its original scope")
			}
		}
	}
}
