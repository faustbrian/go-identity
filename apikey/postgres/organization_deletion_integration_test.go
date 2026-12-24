//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// The API-key consumer acknowledges an organization deletion only beside a
// completed revocation checkpoint at the organization's current credential
// epoch: before the drain it reports keys remaining, after it every key is
// revoked and the applied acknowledgement cites that epoch.
func TestOrganizationDeletionAPIKeyConsumerAcknowledgesAfterTheDrain(t *testing.T) {
	x := setupOrganizationArchive(t)
	keys := []apikey.Record{x.issue(t, "one"), x.issue(t, "two")}
	x.setState(t, "archived")
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{53})
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := apikeypg.NewOrganizationDeletionAPIKeyConsumer(x.revoker, key)
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := apikeypg.OrganizationDeletionScope{TenantID: baselineTenant, OrganizationID: apikey.OrganizationID(x.id), CascadeID: cascade, Generation: 1, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	apply := func() apikeypg.OrganizationDeletionAPIKeyResult {
		t.Helper()
		tx, err := x.native.pool.Raw().Begin(x.native.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(x.native.ctx)) }()
		got, err := consumer.Apply(x.native.ctx, tx, scope)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := apply(); !got.Remaining || got.Acknowledgement.Valid() {
		t.Fatal("the consumer acknowledged before the keys were revoked")
	}
	if n, err := consumer.Drain(x.native.ctx, scope); err != nil || n != uint64(len(keys)) {
		t.Fatal("drain the organization's keys", n, err)
	}
	for _, k := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, k.ID, apikey.KeyRevoked, k.Version+1, k.AuthorityVersion+1)
	}
	got := apply()
	r := got.Acknowledgement.Record()
	if got.Remaining || !got.Acknowledgement.Valid() || r.ConsumerID != apikeypg.OrganizationDeletionAPIKeyConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion < 2 || r.EventID != scope.EventID || r.CascadeID != cascade {
		t.Fatal("the consumer did not acknowledge applied at the credential epoch", got.Remaining, r)
	}
	other := scope
	other.TenantID = "other-tenant"
	tx, err := x.native.pool.Raw().Begin(x.native.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(x.native.ctx)) }()
	if _, err := consumer.Apply(x.native.ctx, tx, other); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("the consumer acknowledged another tenant's organization")
	}
}
