//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func setupCreationMetadataConsumer(t *testing.T) nativeConsumerFixture {
	t.Helper()
	// Use the already supported complete ordered public bootstrap batches.
	// The native helper rejects omitted/reordered owners and pending steps.
	return setupNativeConsumerWithMigrationBatches(t, [][]reference.ModuleID{
		{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres"},
		{"audit/postgres", "outbox/postgres", "outbox/postgres/identity"},
		{"rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"},
	})
}

func TestGenuineUserCreationMetadataUsesOriginalWorkAndRevealCustody(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	service, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	empty := apikey.Metadata{}
	fields := map[string]string{"label": "nightly automation", "cost_center": "engineering"}
	populated, err := apikey.NewMetadata(fields)
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.keys WHERE tenant_id=$1`, baselineTenant).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for _, test := range []struct {
		name     string
		metadata *apikey.Metadata
	}{
		{"omitted", nil},
		{"empty", &empty},
		{"fields", &populated},
	} {
		t.Run(test.name, func(t *testing.T) {
			key, err := identity.NewIdempotencyKey([]byte("user-creation-metadata-" + test.name))
			if err != nil {
				t.Fatal(err)
			}
			request := apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "self-owned automation", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Metadata: test.metadata, Network: "192.0.2.44"}
			before := count()
			issued, err := service.Create(f.ctx, request)
			if err != nil {
				t.Fatal("original USER metadata creation failed", err)
			}
			record, present := issued.Record()
			receipt, receiptErr := issued.Receipt()
			expected := apikey.Metadata{}
			if test.metadata != nil {
				expected = *test.metadata
			}
			if !present || receiptErr != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.OperationID != "identity.apikey.create" {
				t.Fatal("original create did not prove its committed record")
			}
			if record.Metadata != expected || record.Version != 1 || record.AuthorityVersion != 1 {
				t.Fatal("metadata was not bound to first-version creation")
			}
			owner := record.Owner.Spec()
			if owner.Kind != apikey.OwnerUser || owner.UserID != f.user || owner.OrganizationID != "" {
				t.Fatal("self creation changed the credential owner")
			}
			if count() != before+1 {
				t.Fatal("original create did not insert exactly one key")
			}
			wire, err := issued.Reveal()
			if err != nil {
				t.Fatal("original committed secret unavailable", err)
			}
			if _, err := apikey.ParseSecret(wire); err != nil {
				t.Fatal("original result did not retain modern secret profile", err)
			}
			if _, err := issued.Reveal(); !errors.Is(err, apikey.ErrAlreadyRevealed) {
				t.Fatal("creation revealed more than once", err)
			}
			var stored []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, record.ConfigurationID, string(record.ID)).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			var persisted struct {
				Metadata map[string]string
				Version  uint64
			}
			if json.Unmarshal(stored, &persisted) != nil || !maps.Equal(persisted.Metadata, expected.Fields()) || persisted.Version != 1 {
				t.Fatal("metadata was not stored in original create Work")
			}
			replayed, err := service.Create(f.ctx, request)
			if err != nil {
				t.Fatal("matching original USER metadata retry failed", err)
			}
			original, present := replayed.Record()
			replayReceipt, receiptErr := replayed.Receipt()
			if !present || original.ID != record.ID || original.Metadata != expected || receiptErr != nil || replayReceipt.Binding.CommandID != receipt.Binding.CommandID || count() != before+1 {
				t.Fatal("matching retry created another key or lost original metadata")
			}
			if _, err := replayed.Reveal(); !errors.Is(err, apikey.ErrDisclosure) {
				t.Fatal("matching retry re-revealed original secret", err)
			}
			changed := request
			if test.metadata == nil {
				changed.Metadata = &empty
			} else {
				changed.Metadata = nil
			}
			out, err := service.Create(f.ctx, changed)
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed || count() != before+1 {
				t.Fatal("changed metadata or omitted-versus-empty reused original intent", err)
			}
			if test.metadata != nil {
				changed.Metadata = &populated
				if test.metadata == &populated {
					changed.Metadata = &empty
				}
				out, err = service.Create(f.ctx, changed)
				if !errors.As(err, &conflict) || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed || count() != before+1 {
					t.Fatal("different metadata fields reused original intent", err)
				}
			}
		})
	}
	deniedKey, _ := identity.NewIdempotencyKey([]byte("user-create-metadata-current-denial"))
	denied := apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: deniedKey, Name: "denied metadata", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Metadata: &populated, Network: "192.0.2.44"}
	before := count()
	f.deniedManagement.Store(true)
	out, err := service.Create(f.ctx, denied)
	f.deniedManagement.Store(false)
	if err == nil || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed || count() != before {
		t.Fatal("metadata creation bypassed current management authority", err)
	}
	denied.Authentication.TenantID = "foreign-tenant"
	if out, err := service.Create(f.ctx, denied); err == nil || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed || count() != before {
		t.Fatal("metadata creation bypassed original tenant binding", err)
	}
}
