//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// Only external application policy is selected. Every human, session, stored
// key, target owner and native command is produced by genuine native owners.
type administrativeRevocationPolicy struct {
	admin, target identity.UserID
	deny          atomic.Bool
}

func (p *administrativeRevocationPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	d, err := (&baselineEvaluator{}).Evaluate(ctx, r)
	if err == nil && r.Action == "identity.apikey.delete" && (r.Resource.Type == "api-key-user" || r.Resource.Type == "identity.user") {
		if r.Resource.Type == "api-key-user" || string(r.Subject.ID) != string(r.Resource.ID) {
			d.Outcome = authorization.Deny
			if !p.deny.Load() && r.Tenant == baselineTenant && r.Subject.Kind == authorization.SubjectUser && string(r.Subject.ID) == string(p.admin) && string(r.Resource.ID) == string(p.target) {
				d.Outcome = authorization.Allow
			}
		}
	}
	return d, err
}

func TestGenuineAdministrativeRevocationOfSuspendedOwnerIsAtomicAndKeyed(t *testing.T) {
	f := setupNativeConsumer(t)
	target, targetID := f.register()
	other, _ := f.register()
	policy := &administrativeRevocationPolicy{admin: f.user, target: targetID}
	config := metadataPolicy(t, f.config, metadataConsumerPolicy{base: policy})
	query := *config.Coordinator.QueryPolicy
	query.Authorization = config.Authorization
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &query, &query
	config.RequestKeys.Policy.Authorization = config.Authorization
	service, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	record := metadataIssue(t, f, service, target, "administrative-revoke-suspended-owner")
	foreign := metadataIssue(t, f, service, f.caller, "administrative-revoke-other-owner")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, baselineTenant, string(targetID)); err != nil {
		t.Fatal(err)
	}
	before := metadataState(t, f)
	key, err := identity.NewIdempotencyKey([]byte("administrative-revoke-exact-original"))
	if err != nil {
		t.Fatal(err)
	}
	r := apikey.AdministrativeRevocation{Authentication: f.caller, UserID: targetID, KeyID: record.ID, ExpectedVersion: record.Version, IdempotencyKey: key, Network: "192.0.2.44"}
	denied := r
	denied.Authentication = other
	if out, err := service.RevokeForUser(f.ctx, denied); !errors.Is(err, apikey.ErrDenied) || out.Binding.CommandID != "" {
		t.Fatal("ordinary human acquired administrative target permission", err)
	}
	denied = r
	denied.KeyID = foreign.ID
	denied.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("administrative-revoke-foreign-key"))
	if out, err := service.RevokeForUser(f.ctx, denied); !errors.Is(err, apikey.ErrDenied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("explicit target admitted another owner's key", err)
	}
	stale := r
	stale.ExpectedVersion++
	stale.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("administrative-revoke-stale-version"))
	if out, err := service.RevokeForUser(f.ctx, stale); !errors.Is(err, identity.ConflictError{}) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("stale key CAS did not conflict before mutation", err)
	}
	if before != metadataState(t, f) {
		t.Fatal("denied administrator revocation mutated native key state")
	}
	out, err := service.RevokeForUser(f.ctx, r)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Binding.UserID != targetID || out.Binding.ActorID != identity.ActorID(f.user) {
		t.Fatal("real administrator could not revoke suspended owner's exact key", err)
	}
	var terminal struct {
		Version, AuthorityVersion, RootVersion uint64
		Status                                 apikey.KeyStatus
		Grant                                  []string
	}
	if json.Unmarshal(expiryStored(t, f, record.ID), &terminal) != nil || terminal.Status != apikey.KeyRevoked || len(terminal.Grant) != 0 || terminal.Version != record.Version+1 || terminal.AuthorityVersion != record.AuthorityVersion+1 || terminal.RootVersion != record.RootVersion+1 {
		t.Fatal("administrator revoke did not retain the exact terminal credential state")
	}
	assertAttemptAudit(t, f.ctx, f.pool, out.Binding.CommandID, "identity.api_key.delete", audit.OutcomeSucceeded)
	committed := metadataState(t, f)
	again, err := service.RevokeForUser(f.ctx, r)
	if err != nil || again.Binding != out.Binding || again.Outcome != identity.CommitOutcomeCommitted || committed != metadataState(t, f) {
		t.Fatal("exact administrator retry repeated or lost original effects", err)
	}
	changed := r
	changed.ExpectedVersion++
	if _, err := service.RevokeForUser(f.ctx, changed); !errors.Is(err, identity.ConflictError{}) {
		t.Fatal("same keyed intent accepted changed expected version", err)
	}
	policy.deny.Store(true)
	if got, err := service.RevokeForUser(f.ctx, r); !errors.Is(err, apikey.ErrDenied) || got.Binding.CommandID != "" {
		t.Fatal("withdrawn administrator disclosed original result", err)
	}
	policy.deny.Store(false)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, baselineTenant, string(f.user)); err != nil {
		t.Fatal(err)
	}
	if got, err := service.RevokeForUser(f.ctx, r); !errors.Is(err, apikey.ErrDenied) || got.Binding.CommandID != "" {
		t.Fatal("suspended administrator recovered authority", err)
	}
	if committed != metadataState(t, f) {
		t.Fatal("replay/denial changed original terminal credential state")
	}
}
