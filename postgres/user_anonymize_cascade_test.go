package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeManifestBindsOrderedOwnerContracts(t *testing.T) {
	contracts := testUserAnonymizeContracts()
	value, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID          string `json:"consumer_id"`
		Version     uint32 `json:"contract_version"`
		Fingerprint string `json:"contract_fingerprint"`
	}
	ids := identity.UserAnonymizeConsumers()
	if err := json.Unmarshal([]byte(value), &rows); err != nil || len(rows) != len(ids) {
		t.Fatal("expected the full manifest exactly once", err)
	}
	for i, id := range ids {
		contract := contracts[id]
		if rows[i].ID != id || rows[i].Version != contract.Version || rows[i].Fingerprint != fmt.Sprintf("%x", contract.Fingerprint) {
			t.Fatalf("manifest lost ordered owner %d: %+v", i, rows[i])
		}
	}
	original, err := UserAnonymizeConsumerManifestDigest(contracts)
	if err != nil || original != sha256.Sum256([]byte(value)) {
		t.Fatal("digest does not represent the persisted snapshot", err)
	}
	for _, edit := range []func(*StatusConsumerContract){
		func(c *StatusConsumerContract) { c.Version++ },
		func(c *StatusConsumerContract) { c.Fingerprint[0] ^= 0xff },
	} {
		before := contracts[ids[0]]
		changed := before
		edit(&changed)
		contracts[ids[0]] = changed
		got, err := UserAnonymizeConsumerManifestDigest(contracts)
		if err != nil || got == original {
			t.Fatal("changed owner contract retained the original manifest identity", err)
		}
		contracts[ids[0]] = before
	}
	contract := contracts[ids[0]]
	delete(contracts, ids[0])
	assertInvalid := func() {
		t.Helper()
		if digest, err := UserAnonymizeConsumerManifestDigest(contracts); err == nil || digest != ([32]byte{}) {
			t.Fatal("invalid manifest returned a usable identity")
		}
	}
	assertInvalid()
	contracts["unregistered"] = contract
	assertInvalid()
	delete(contracts, "unregistered")
	contracts[ids[0]] = StatusConsumerContract{Version: 1}
	assertInvalid()
	contracts[ids[0]] = StatusConsumerContract{Fingerprint: contract.Fingerprint}
	assertInvalid()
}

func testUserAnonymizeContracts() map[string]StatusConsumerContract {
	contracts := make(map[string]StatusConsumerContract)
	for i, id := range identity.UserAnonymizeConsumers() {
		contracts[id] = StatusConsumerContract{Version: uint32(i) + 1, Fingerprint: sha256.Sum256([]byte(id))}
	}
	return contracts
}

func TestUserAnonymizeCascadeMigrationRequiresValidatedFence(t *testing.T) {
	ctx := context.Background()
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	fence := UserAnonymizeFenceMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	forward := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 14}
	original, err := fence.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := forward.Load(ctx)
	if err != nil || len(got) != len(original)+1 {
		t.Fatal("expected one forward migration", err)
	}
	for i := range original {
		if got[i].Name() != original[i].Name() || got[i].Version() != original[i].Version() || got[i].UpSQL() != original[i].UpSQL() {
			t.Fatalf("native migration %d was rewritten", i)
		}
	}
	if m := got[len(original)]; m.Version() != 14 || m.DownSQL() != "" || m.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("cascade migration must append in its own forward-only transaction")
	}
	for _, source := range []migrations.Source{
		base,
		anonymizeAdmissionsHistory(original[:len(original)-1]),
		forward,
	} {
		if _, err := (UserAnonymizeCascadeMigrationSource{Base: source, Version: 15}).Load(ctx); err == nil {
			t.Fatal("missing validation or duplicate cascade was accepted")
		}
	}
}

type anonymizeAdmissionsHistory []migrations.Migration

func (s anonymizeAdmissionsHistory) Load(context.Context) ([]migrations.Migration, error) {
	return s, nil
}
