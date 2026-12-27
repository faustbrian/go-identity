package impersonationpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestStatusRevocationRequiresSelectedOriginalWork(t *testing.T) {
	for _, service := range []*Service{nil, {}, {activation: &activationService{}}, {revocation: true, activation: &activationService{}, quorumMode: directStartStorage}, {revocation: true, statusRevocation: true, activation: &activationService{}, quorumMode: approvalStorageProfile(9)}} {
		if _, err := NewStatusRevocationContributor(service); err == nil {
			t.Fatal("incomplete or different native profile selected status revocation")
		}
	}
	for _, participant := range []*StatusRevocationContributor{nil, {}} {
		if err := participant.ApplyStatusImpersonation(context.Background(), kernel.Work{}); err == nil {
			t.Fatal("zero/foreign Work supplied event authority")
		}
		if state, err := participant.RecoverParticipant(context.Background(), kernel.RecoveryWork{}); err == nil || state != kernel.RecoveryUnknown {
			t.Fatal("zero recovery Work supplied native evidence")
		}
	}
}

func TestStatusRevocationMigrationPreservesNativeHistory(t *testing.T) {
	ctx := context.Background()
	before, err := (ReasonRetentionMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	after, err := (StatusRevocationMigrationSource{}).Load(ctx)
	if err != nil || len(before) != 13 || len(after) != 22 {
		t.Fatal("selected status history did not append the bounded suffix", err)
	}
	for i, old := range before {
		if old.Version() != after[i].Version() || old.Checksum() != after[i].Checksum() {
			t.Fatal("installed native history changed")
		}
	}
	for i, step := range after[13:] {
		if uint64(step.Version()) != 14+uint64(i) || step.DownSQL() != "" {
			t.Fatal("status revocation is not forward-only")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := (StatusRevocationMigrationSource{}).Load(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled selected migration ignored", err)
	}
	//glippy:ignore nil-context -- proves the exported loader rejects a nil context
	if _, err := (StatusRevocationMigrationSource{}).Load(nil); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("nil selected migration context admitted", err)
	}
}
