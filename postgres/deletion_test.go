package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestDeletionManifestRequiresEveryConfiguredOwner(t *testing.T) {
	contracts := make(map[string]StatusConsumerContract)
	for _, id := range identity.DeletionConsumers() {
		contracts[id] = StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	digest, err := DeletionConsumerManifestDigest(contracts)
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("complete deletion manifest rejected", err)
	}
	delete(contracts, "identity/oauth/proxy")
	if _, err := DeletionConsumerManifestDigest(contracts); err == nil {
		t.Fatal("unavailable required proxy silently omitted")
	}
	contracts["identity/oauth/proxy"] = StatusConsumerContract{Version: 1, Fingerprint: [32]byte{2}}
	changed, err := DeletionConsumerManifestDigest(contracts)
	if err != nil || changed == digest {
		t.Fatal("changed native consumer contract retained old intent")
	}
}

func TestDeletionBorrowedAdmissionDeniesZeroAndWrongGeneration(t *testing.T) {
	var w DeletionAdmissionWork
	if _, _, err := w.Intent(); err == nil {
		t.Fatal("zero borrowed admission admitted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	scope := DeletionCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	selection := DeletionConsumerSelection{ID: "identity/i18n", Contract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1}
	if !validDeletionConsumer(ctx, scope, selection) {
		t.Fatal("exact native consumer scope rejected")
	}
	scope.Generation = 2
	if validDeletionConsumer(ctx, scope, selection) {
		t.Fatal("unadmitted deletion generation accepted")
	}
	if _, err := LockDeletionConsumerAdmission(ctx, nil, scope, selection); err == nil {
		t.Fatal("missing owning transaction admitted cleanup")
	}
}
