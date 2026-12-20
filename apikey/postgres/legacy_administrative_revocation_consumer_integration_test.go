//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

type legacyAdministratorPolicy struct {
	administrativeRevocationPolicy
	denyConfiguration atomic.Bool
}

func (p *legacyAdministratorPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if p.denyConfiguration.Load() && r.Action == "identity.apikey.delete" && r.Resource.Type == "api-key" && r.Resource.ID == "legacy" {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, ctx.Err()
	}
	return p.administrativeRevocationPolicy.Evaluate(ctx, r)
}

func TestGenuineImportedUSERAdministrativeRevocation(t *testing.T) {
	f := setupNativeConsumer(t)
	target, targetID := f.register()
	other, _ := f.register()
	_, config := expiryLegacyService(t, f)
	policy := &legacyAdministratorPolicy{administrativeRevocationPolicy: administrativeRevocationPolicy{admin: f.user, target: targetID}}
	config = metadataPolicy(t, config, metadataConsumerPolicy{base: policy})
	query := *config.Coordinator.QueryPolicy
	query.Authorization = config.Authorization
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &query, &query
	config.RequestKeys.Policy.Authorization = config.Authorization
	service, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	record := expiryImport(t, f, service, config, target, targetID, "01ARZ3NDEKTSV4RRFFQ69G5FAV", time.Time{}, false)
	neighbor := expiryImport(t, f, service, config, f.caller, f.user, "01ARZ3NDEKTSV4RRFFQ69G5FAW", time.Time{}, false)
	modern := metadataIssue(t, f, service, target, "modern-target-outside-legacy-selection")
	read := func(id apikey.KeyID) ([]byte, []byte) {
		t.Helper()
		var wire, digest []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record,lookup_digest FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, baselineTenant, string(id)).Scan(&wire, &digest); err != nil {
			t.Fatal(err)
		}
		return wire, digest
	}
	neighborBefore, _ := read(neighbor.ID)
	modernBefore, _ := read(modern.ID)
	recordBefore, digestBefore := read(record.ID)
	verify := func(key apikey.Record, allow bool) {
		t.Helper()
		raw, err := apikey.ParseLegacySecret("cleanup-historical-" + string(key.ID))
		if err != nil {
			t.Fatal(err)
		}
		out, err := service.VerifyAndConsume(f.ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: config.LegacyConfiguration.Spec().ID, ConfigurationRevision: config.LegacyConfiguration.Spec().Revision, LegacySecret: raw, RequiredPermissions: []string{"invoice.read"}})
		if allow {
			if err != nil || out.Result == nil || out.Result.Record.ID != key.ID {
				t.Fatal("unchanged bare legacy credential rejected", err)
			}
		} else if err == nil || out.Result != nil {
			t.Fatal("revoked/suspended imported credential retained authority")
		}
	}
	verify(record, true)
	verify(neighbor, true)
	owner, err := apikeypg.NewLegacyAdministrativeRevoker(service)
	if err != nil {
		t.Fatal(err)
	}
	r := apikey.AdministrativeRevocation{Authentication: f.caller, UserID: targetID, KeyID: record.ID, ExpectedVersion: record.Version, IdempotencyKey: expiryKey(t, "legacy-admin-original"), Network: "192.0.2.44"}
	if out, err := service.RevokeForUser(f.ctx, r); !errors.Is(err, apikey.ErrDenied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ordinary modern administrator profile widened to imported keys", err)
	}
	for _, change := range []func(*apikey.AdministrativeRevocation){
		func(r *apikey.AdministrativeRevocation) { r.Authentication = other },
		func(r *apikey.AdministrativeRevocation) { r.Authentication.TenantID = "foreign" },
		func(r *apikey.AdministrativeRevocation) { r.UserID = f.user },
		func(r *apikey.AdministrativeRevocation) { r.KeyID = neighbor.ID },
		func(r *apikey.AdministrativeRevocation) { r.KeyID = modern.ID },
	} {
		wrong := r
		wrong.IdempotencyKey = expiryKey(t, "legacy-admin-wrong-"+string(commandID(t)))
		change(&wrong)
		if out, err := owner.RevokeForUser(f.ctx, wrong); !errors.Is(err, apikey.ErrDenied) || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("foreign actor/tenant/owner/profile admitted imported revoke", err)
		}
	}
	stale := r
	stale.IdempotencyKey = expiryKey(t, "legacy-admin-stale")
	stale.ExpectedVersion++
	if out, err := owner.RevokeForUser(f.ctx, stale); !errors.Is(err, identity.ConflictError{}) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("stale imported record CAS admitted", err)
	}
	policy.denyConfiguration.Store(true)
	if out, err := owner.RevokeForUser(f.ctx, r); !errors.Is(err, apikey.ErrDenied) || out.Binding.CommandID != "" {
		t.Fatal("missing exact legacy configuration permission admitted", err)
	}
	policy.denyConfiguration.Store(false)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, baselineTenant, string(targetID)); err != nil {
		t.Fatal(err)
	}
	verify(record, false)
	before := metadataState(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.reject_legacy_admin_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='identity.api_key.delete' THEN RAISE EXCEPTION 'injected required legacy revoke effect failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_legacy_admin_audit BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION public.reject_legacy_admin_audit()`); err != nil {
		t.Fatal(err)
	}
	failed := r
	failed.IdempotencyKey = expiryKey(t, "legacy-admin-rollback")
	if out, err := owner.RevokeForUser(f.ctx, failed); err == nil || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("required effect failure published imported revoke")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER reject_legacy_admin_audit ON audit.records; DROP FUNCTION public.reject_legacy_admin_audit()`); err != nil {
		t.Fatal(err)
	}
	if before != metadataState(t, f) {
		t.Fatal("failed Work leaked imported tombstone or epoch")
	}
	out, err := owner.RevokeForUser(f.ctx, r)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Binding.UserID != targetID || out.Binding.ActorID != identity.ActorID(f.user) {
		t.Fatal("current administrator could not revoke suspended imported owner", err)
	}
	terminalWire, digestAfter := read(record.ID)
	var terminal, beforeFields map[string]json.RawMessage
	if err := json.Unmarshal(terminalWire, &terminal); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(recordBefore, &beforeFields); err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]any{"Version": record.Version + 1, "AuthorityVersion": record.AuthorityVersion + 1, "RootVersion": record.RootVersion + 1, "Status": apikey.KeyRevoked, "Grant": []string{}} {
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		beforeFields[field] = wire
	}
	if !reflect.DeepEqual(terminal, beforeFields) || !bytes.Equal(digestBefore, digestAfter) {
		t.Fatal("imported revoke changed digest, owner, expiry or lineage")
	}
	committed := metadataState(t, f)
	if replay, err := owner.RevokeForUser(f.ctx, r); err != nil || replay.Binding != out.Binding || replay.Outcome != out.Outcome || committed != metadataState(t, f) {
		t.Fatal("original imported receipt retry repeated effects", err)
	}
	changed := r
	changed.ExpectedVersion++
	if _, err := owner.RevokeForUser(f.ctx, changed); !errors.Is(err, identity.ConflictError{}) {
		t.Fatal("original imported intent accepted changed CAS", err)
	}
	assertAttemptAudit(t, f.ctx, f.pool, out.Binding.CommandID, "identity.api_key.delete", audit.OutcomeSucceeded)
	if got, _ := read(neighbor.ID); !bytes.Equal(got, neighborBefore) {
		t.Fatal("neighbor imported key changed")
	}
	if got, _ := read(modern.ID); !bytes.Equal(got, modernBefore) {
		t.Fatal("unselected modern key changed")
	}
	verify(neighbor, true)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='active',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, baselineTenant, string(targetID)); err != nil {
		t.Fatal(err)
	}
	verify(record, false)
	policy.deny.Store(true)
	if replay, err := owner.RevokeForUser(f.ctx, r); !errors.Is(err, apikey.ErrDenied) || replay.Binding.CommandID != "" {
		t.Fatal("withdrawn administrator disclosed imported receipt", err)
	}
}
