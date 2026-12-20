//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

func TestGenuineKeyMetadataReplacementPreservationClearAndReplay(t *testing.T) {
	f := setupNativeConsumer(t)
	config := metadataPolicy(t, f.config, metadataConsumerPolicy{base: &baselineEvaluator{}})
	service, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	issued, err := service.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "metadata-original-create"), Name: "metadata-update", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.44"})
	if err != nil {
		t.Fatal("original metadata fixture issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Metadata != (apikey.Metadata{}) {
		t.Fatal("original Create did not retain empty metadata")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original invocation reveal", err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	credential := keyCredentialState(t, f, record.ID)
	metadata, err := apikey.NewMetadata(map[string]string{"environment": "staging", "label": "<customer & automation>"})
	if err != nil {
		t.Fatal(err)
	}
	request := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "metadata-replace"), KeyID: record.ID, ExpectedVersion: record.Version, Name: record.Name, Permissions: slices.Clone(record.Grant), Metadata: &metadata, Network: "192.0.2.44"}
	first, err := service.Update(f.ctx, request)
	if err != nil || first.Receipt.Outcome != identity.CommitOutcomeCommitted || first.Record == nil {
		t.Fatal("native metadata replacement", err)
	}
	want := record
	want.Version++
	want.Metadata = metadata
	if !reflect.DeepEqual(*first.Record, want) || first.ConfigurationAuthority.Version != 1 || keyCredentialState(t, f, record.ID) != credential {
		t.Fatal("metadata update changed credential or authority")
	}
	assertUpdateEffects(t, f, first, "api_key.updated.v1")
	reader := metadataReader(t, service)
	got, err := reader.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: record.ID})
	if err != nil || !reflect.DeepEqual(got.Record, want) {
		t.Fatal("authorized exact Get lost metadata", err)
	}
	installMetadataPages(t, f, false)
	listed, err := reader.List(f.ctx, apikey.ListRequest{Authentication: f.caller, Limit: 10})
	if err != nil || len(listed.Records) != 1 || listed.Records[0].Metadata != metadata {
		t.Fatal("authorized List lost metadata", err)
	}
	fields := got.Record.Metadata.Fields()
	fields["environment"] = "caller mutation"
	if first.Record.Metadata.Fields()["environment"] != "staging" {
		t.Fatal("metadata returned a shared mutable map")
	}
	restarted, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := restarted.Update(f.ctx, request); err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatal("restarted metadata replay changed original snapshot", err)
	}
	changed := request
	changedMetadata, _ := apikey.NewMetadata(map[string]string{"environment": "production"})
	changed.Metadata = &changedMetadata
	if out, err := restarted.Update(f.ctx, changed); !errors.Is(err, identity.ConflictError{}) || out.Record != nil {
		t.Fatal("metadata omitted from exact command intent", err)
	}
	preserve := request
	preserve.IdempotencyKey = updateKey(t, "metadata-preserve")
	preserve.ExpectedVersion = first.Record.Version
	preserve.Name = "renamed with metadata"
	preserve.Metadata = nil
	preserved, err := restarted.Update(f.ctx, preserve)
	if err != nil || preserved.Record == nil || preserved.Record.Metadata != metadata || preserved.Record.AuthorityVersion != record.AuthorityVersion || preserved.ConfigurationAuthority.Version != 1 {
		t.Fatal("nil metadata did not preserve prior value", err)
	}
	empty := apikey.Metadata{}
	clear := preserve
	clear.IdempotencyKey = updateKey(t, "metadata-clear")
	clear.ExpectedVersion = preserved.Record.Version
	clear.Metadata = &empty
	cleared, err := restarted.Update(f.ctx, clear)
	if err != nil || cleared.Record == nil || cleared.Record.Metadata != empty || cleared.Record.Version != record.Version+3 || cleared.Record.AuthorityVersion != record.AuthorityVersion || cleared.ConfigurationAuthority.Version != 1 {
		t.Fatal("explicit empty metadata did not clear without authority renewal", err)
	}
	if replay, err := restarted.Update(f.ctx, request); err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatal("later clear rewrote original metadata replay", err)
	}
	if replay, err := restarted.Update(f.ctx, clear); err != nil || !reflect.DeepEqual(replay, cleared) {
		t.Fatal("clear metadata replay changed original snapshot", err)
	}
	other, _ := f.register()
	before := metadataState(t, f)
	for i, mutate := range []func(*apikey.UpdateRequest){
		func(r *apikey.UpdateRequest) { r.Authentication = other },
		func(r *apikey.UpdateRequest) { r.Authentication.TenantID = "other-tenant" },
		func(r *apikey.UpdateRequest) { r.ExpectedVersion-- },
		func(r *apikey.UpdateRequest) { r.OrganizationID = "unselected-organization" },
		func(r *apikey.UpdateRequest) { r.Permissions = []string{"invoice.read", "invoice.write"} },
	} {
		denied := clear
		denied.IdempotencyKey = updateKey(t, fmt.Sprintf("metadata-denied-%d", i))
		denied.ExpectedVersion = cleared.Record.Version
		denied.Metadata = &metadata
		mutate(&denied)
		if out, err := restarted.Update(f.ctx, denied); err == nil || out.Record != nil || out.ConfigurationAuthority != nil || metadataState(t, f) != before {
			t.Fatal("foreign or stale metadata update changed durable state", err)
		}
	}
	if out, err := reader.Get(f.ctx, apikey.GetRequest{Authentication: other, KeyID: record.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("metadata leaked through foreign owner Get", err)
	}
	if out, err := reader.List(f.ctx, apikey.ListRequest{Authentication: other, Limit: 10}); err != nil || len(out.Records) != 0 {
		t.Fatal("metadata leaked through foreign owner List", err)
	}
	verification := apikey.AtomicVerificationRequest{TenantID: baselineTenant, ConfigurationID: f.config.Configuration.Spec().ID, ConfigurationRevision: f.config.Configuration.Spec().Revision, Secret: secret}
	for _, permission := range []string{"invoice.read", "invoice.write"} {
		verification.AttemptID = apikey.VerificationAttemptID(commandID(t))
		verification.RequiredPermissions = []string{permission}
		out, err := restarted.VerifyAndConsume(f.ctx, verification)
		if permission == "invoice.read" {
			if err != nil || out.Result == nil || !slices.Equal(out.Result.Grant, record.Grant) {
				t.Fatal("metadata changed original credential access", err)
			}
		} else if !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
			t.Fatal("metadata broadened original credential permissions", err)
		}
	}
	revoked, err := restarted.Revoke(f.ctx, apikey.Revocation{Authentication: f.caller, IdempotencyKey: updateKey(t, "metadata-revoke"), KeyID: record.ID, ExpectedVersion: cleared.Record.Version, Network: "192.0.2.44"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("metadata key revocation", err)
	}
	terminal, err := reader.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: record.ID})
	if err != nil || terminal.Record.Status != apikey.KeyRevoked {
		t.Fatal("metadata key lost revoked tombstone", err)
	}
	before = metadataState(t, f)
	resurrect := clear
	resurrect.IdempotencyKey = updateKey(t, "metadata-after-revoke")
	resurrect.ExpectedVersion = terminal.Record.Version
	resurrect.Permissions = []string{}
	resurrect.Metadata = &metadata
	if out, err := restarted.Update(f.ctx, resurrect); !errors.Is(err, apikey.ErrDenied) || out.Record != nil || metadataState(t, f) != before {
		t.Fatal("metadata update resurrected a revoked credential", err)
	}
	verification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	verification.RequiredPermissions = []string{"invoice.read"}
	if out, err := restarted.VerifyAndConsume(f.ctx, verification); !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatal("original credential survived revocation", err)
	}
}
