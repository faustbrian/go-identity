package postgres

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAnonymizedSessionCacheCompletionBindsExhaustedRevisionAndPermitsHold(t *testing.T) {
	worker, scope, admission, progress, when := cacheCompletionFixture(t)
	admission.Held = true
	ack, err := worker.seal(scope, admission, progress, when)
	if err != nil {
		t.Fatal("hold must permit acknowledgement of confirmed authority invalidation", err)
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != "identity/session/valkey" ||
		r.ContractVersion != 3 || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != admission.EventID || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != progress.Revision || r.MutationVersion != progress.Revision ||
		r.Status != identity.LifecycleAcknowledgementApplied || r.LimitationCode != "" ||
		r.OccurredAtMicroseconds != when.UnixMicro() || r.EvidenceKeyVersion != 5 {
		t.Fatal("acknowledgement lost its exact native cache consumer, exhausted revision or trigger")
	}
	progress = sessionCacheInvalidationCheckpoint{SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: 1, Exhausted: true}}
	ack, err = worker.seal(scope, admission, progress, when)
	if err != nil || ack.Record().CheckpointVersion != 1 || ack.Record().MutationVersion != 1 {
		t.Fatal("a durably proved empty generation must retain its actual exhausted revision", err)
	}
}

func TestAnonymizedSessionCacheCompletionNeverSealsAbsentPendingOrCorruptProgress(t *testing.T) {
	worker, scope, admission, progress, when := cacheCompletionFixture(t)
	for name, changed := range map[string]sessionCacheInvalidationCheckpoint{
		"absent":                  {},
		"pending":                 {SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: 2, Confirmed: 2}, after: "session-b"},
		"zero exhausted revision": {SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Exhausted: true}},
		"bad empty history":       {SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: 2, Exhausted: true}},
		"impossible count":        {SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: 2, Confirmed: 65, Exhausted: true}, after: "session-z"},
		"missing cursor":          {SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: 2, Confirmed: 3, Exhausted: true}},
		"overflow revision":       {SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: math.MaxUint64, Confirmed: 3, Exhausted: true}, after: "session-c"},
	} {
		t.Run(name, func(t *testing.T) {
			ack, err := worker.seal(scope, admission, changed, when)
			if err == nil || ack.Valid() {
				t.Fatal("unconfirmed or corrupt progress became applied evidence")
			}
		})
	}
	admission.EventSchemaVersion = 2
	if ack, err := worker.seal(scope, admission, progress, when); err == nil || ack.Valid() {
		t.Fatal("unknown trigger schema became applied")
	}
	admission.EventSchemaVersion = 1
	if ack, err := worker.seal(scope, admission, progress, when.Add(time.Nanosecond)); err == nil || ack.Valid() {
		t.Fatal("non-PostgreSQL timestamp precision became retained evidence")
	}
}

func TestAnonymizedSessionCacheCompletionAuthenticatesOriginalEvidenceAcrossRotation(t *testing.T) {
	worker, scope, admission, progress, when := cacheCompletionFixture(t)
	ack, err := worker.seal(scope, admission, progress, when)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	worker.keys[6], worker.currentKeyVersion = newKey, 6
	contract := worker.invalidator.targets.selection.Contract
	row := storedSessionCacheAcknowledgement{wire: wire, occurred: when, keyVersion: 5,
		event: admission.EventID, eventSchema: 1, contractVersion: int64(contract.Version), contractFingerprint: contract.Fingerprint[:],
		projection: worker.invalidator.projection[:], progress: progress, revision: int64(progress.Revision)}
	for _, kind := range []string{"exact retained key", "other generation", "other trigger", "other consumer contract", "other fingerprint", "other projection", "other revision", "pending progress", "damaged wire", "other timestamp", "missing retained key"} {
		t.Run(kind, func(t *testing.T) {
			readScope, retained := scope, row
			reader := *worker
			switch kind {
			case "other generation":
				readScope.Generation++
			case "other trigger":
				retained.event = strings.Repeat("a1", 32)
			case "other consumer contract":
				retained.contractVersion++
			case "other fingerprint":
				retained.contractFingerprint = make([]byte, 32)
			case "other projection":
				retained.projection = make([]byte, 32)
			case "other revision":
				retained.revision++
			case "pending progress":
				retained.progress.Exhausted = false
			case "damaged wire":
				retained.wire = append([]byte{}, wire...)
				retained.wire[len(retained.wire)-1] ^= 1
			case "other timestamp":
				retained.occurred = when.Add(time.Microsecond)
			case "missing retained key":
				reader.keys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{6: newKey}
			}
			got, err := reader.verify(readScope, retained)
			if kind == "exact retained key" {
				if err != nil || got.Record() != ack.Record() {
					t.Fatal("rotation changed original acknowledgement evidence", err)
				}
				return
			}
			if err == nil || got.Valid() {
				t.Fatal("untrusted retained evidence became an applied acknowledgement", err)
			}
		})
	}
}

func TestAnonymizedSessionCacheCompletionRejectsUnconstructedPublicBoundary(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	config := SessionCacheAnonymizationCompletionConfiguration{CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: key}}
	for _, invalidator := range []*AnonymizedSessionCacheInvalidator{nil, {}, {targets: &AnonymizedSessionCacheTargetReader{}}} {
		if worker, err := NewAnonymizedSessionCacheCompletion(invalidator, config); err == nil || worker != nil {
			t.Fatal("unconstructed cache invalidator established completion authority")
		}
	}
	var worker *AnonymizedSessionCacheCompletion
	if result, err := worker.Complete(t.Context(), cacheTargetTestScope()); err == nil || result.Acknowledgement.Valid() || result.State != "" {
		t.Fatal("nil completion worker produced an outcome")
	}
	if ack, err := worker.Status(context.Background(), cacheTargetTestScope()); err == nil || ack.Valid() {
		t.Fatal("nil completion worker exposed evidence")
	}
}

func cacheCompletionFixture(t *testing.T) (*AnonymizedSessionCacheCompletion, kernel.UserAnonymizeCascadeScope, kernel.UserAnonymizeConsumerAdmission, sessionCacheInvalidationCheckpoint, time.Time) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x51})
	if err != nil {
		t.Fatal(err)
	}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/session/valkey", Contract: kernel.StatusConsumerContract{Version: 3, Fingerprint: [32]byte{0xa1}}, RetentionPolicyVersion: 7}
	worker := &AnonymizedSessionCacheCompletion{invalidator: &AnonymizedSessionCacheInvalidator{
		targets: &AnonymizedSessionCacheTargetReader{selection: selection}, projection: [32]byte{0x21}},
		currentKeyVersion: 5, keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	admission := kernel.UserAnonymizeConsumerAdmission{EventID: strings.Repeat("d1", 32), EventSchemaVersion: 1}
	progress := sessionCacheInvalidationCheckpoint{SessionCacheInvalidationProgress: SessionCacheInvalidationProgress{Revision: 2, Confirmed: 3, Exhausted: true}, after: "session-c"}
	when := time.Date(2026, 12, 5, 6, 30, 0, 123456000, time.UTC)
	return worker, cacheTargetTestScope(), admission, progress, when
}
