package postgres

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePreferenceAuthenticatesOriginalCheckpoint(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	worker := &UserAnonymizePreferenceContributor{
		selection: kernel.UserAnonymizeConsumerSelection{ID: "identity/i18n", Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1},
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
		row := storedPreferenceAnonymization{wire: wire, occurred: when, keyVersion: 5, status: string(status), checkpoint: "4", priorCheckpoint: prior, prior: prior, present: present,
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
			edit func(*storedPreferenceAnonymization)
		}{
			{"changed wire", func(r *storedPreferenceAnonymization) { r.wire = append(append([]byte(nil), r.wire...), 0) }},
			{"missing key", func(r *storedPreferenceAnonymization) { r.keyVersion = 6 }},
			{"current key substitution", func(r *storedPreferenceAnonymization) { r.keyVersion = 1 }},
			{"wrong consumer contract", func(r *storedPreferenceAnonymization) { r.contractVersion++ }},
			{"changed fingerprint", func(r *storedPreferenceAnonymization) { r.contractFingerprint = make([]byte, 32) }},
			{"changed event", func(r *storedPreferenceAnonymization) { r.event = strings.Repeat("b", 64) }},
			{"changed event schema", func(r *storedPreferenceAnonymization) { r.eventSchema++ }},
			{"changed checkpoint", func(r *storedPreferenceAnonymization) { r.checkpoint = "5" }},
			{"changed prior checkpoint", func(r *storedPreferenceAnonymization) { r.priorCheckpoint = "2" }},
			{"unexhausted cursor", func(r *storedPreferenceAnonymization) { r.erasedThrough = "1" }},
			{"impossible original version", func(r *storedPreferenceAnonymization) { r.prior = "5" }},
			{"different command", func(r *storedPreferenceAnonymization) { r.commandID = "AwMDAwMDAwMDAwMDAwMDAw" }},
			{"different manifest", func(r *storedPreferenceAnonymization) { r.manifest = "identity-lifecycle-consumers-v2" }},
			{"pending status", func(r *storedPreferenceAnonymization) { r.status = "pending" }},
			{"different applicability", func(r *storedPreferenceAnonymization) { r.present = !r.present }},
			{"different timestamp", func(r *storedPreferenceAnonymization) { r.occurred = r.occurred.Add(time.Microsecond) }},
		} {
			t.Run(string(status)+"/"+variant.name, func(t *testing.T) {
				changed := row
				variant.edit(&changed)
				if got, err := worker.verify(scope, changed); err == nil || got.Valid() {
					t.Fatal("altered retained checkpoint returned authenticated completion")
				}
			})
		}
		for _, edit := range []func(*kernel.UserAnonymizeCascadeScope){
			func(s *kernel.UserAnonymizeCascadeScope) { s.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw" },
			func(s *kernel.UserAnonymizeCascadeScope) { s.Generation++ },
		} {
			changed := scope
			edit(&changed)
			if got, err := worker.verify(changed, row); err == nil || got.Valid() {
				t.Fatal("an exact authenticated acknowledgement crossed its original scope")
			}
		}
	}
}
