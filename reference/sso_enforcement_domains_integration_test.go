//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// recordedEnforcementDomains returns the recorded domain set of each required
// revision of the fixture organization.
func (f *referenceEnforcementAdminFixture) recordedEnforcementDomains(t *testing.T, ctx context.Context, stores liveStores) map[string][]string {
	t.Helper()
	rows, err := stores.pool.Raw().Query(ctx, `SELECT policy_version::text,domain FROM sso_providers.enforcement_policy_domains
 WHERE tenant_id=$1 AND organization_id=$2 ORDER BY policy_version,domain`, otpTenant, string(f.organization))
	if err != nil {
		t.Fatal("read recorded enforcement domains", err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var version, domain string
		if err := rows.Scan(&version, &domain); err != nil {
			t.Fatal(err)
		}
		out[version] = append(out[version], domain)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *referenceEnforcementAdminFixture) execEnforcementFixture(t *testing.T, ctx context.Context, stores liveStores, sql string, args ...any) {
	t.Helper()
	if _, err := stores.pool.Raw().Exec(ctx, sql, args...); err != nil {
		t.Fatal("adjust recorded enforcement domains", err)
	}
}

// proveDeclaredDomainConflicts drives ordinary deactivation of the current
// required revision with every wrong declared set, and with no recorded set,
// and requires one identical conflict that leaves the policy unchanged.
func (f *referenceEnforcementAdminFixture) proveDeclaredDomainConflicts(t *testing.T, ctx context.Context, stores liveStores,
	service *ssopg.EnforcementDeactivationService, request ssopg.EnforcementDeactivationRequest, revision string, unchanged func(*testing.T, identity.CommandID),
) {
	t.Helper()
	domain := f.activation.domain
	var first error
	for _, c := range []struct {
		name     string
		declared []string
		setup    string
		cleanup  string
	}{
		{name: "other domain", declared: []string{"other-enforcement.example.invalid"}},
		{name: "extra domain", declared: []string{domain, "extra-enforcement.example.invalid"}},
		{name: "missing domain", declared: []string{domain},
			setup:   `INSERT INTO sso_providers.enforcement_policy_domains(tenant_id,organization_id,policy_version,domain) VALUES($1,$2,$3::numeric,'second-enforcement.example.invalid')`,
			cleanup: `DELETE FROM sso_providers.enforcement_policy_domains WHERE tenant_id=$1 AND organization_id=$2 AND policy_version=$3::numeric AND domain='second-enforcement.example.invalid'`},
		{name: "no recorded set", declared: []string{domain},
			setup:   `DELETE FROM sso_providers.enforcement_policy_domains WHERE tenant_id=$1 AND organization_id=$2 AND policy_version=$3::numeric`,
			cleanup: `INSERT INTO sso_providers.enforcement_policy_domains(tenant_id,organization_id,policy_version,domain) VALUES($1,$2,$3::numeric,$4)`},
	} {
		t.Run("declared "+c.name, func(t *testing.T) {
			if c.setup != "" {
				f.execEnforcementFixture(t, ctx, stores, c.setup, otpTenant, string(f.organization), revision)
			}
			if c.cleanup != "" {
				t.Cleanup(func() {
					args := []any{otpTenant, string(f.organization), revision}
					if c.name == "no recorded set" {
						args = append(args, domain)
					}
					f.execEnforcementFixture(t, context.Background(), stores, c.cleanup, args...)
				})
			}
			denied := request
			denied.CommandID = commandIDForReference(t)
			denied.VerifiedDomains = c.declared
			result, err := service.Deactivate(ctx, denied)
			if !errors.Is(err, sso.ErrConflict) || result.Policy != (sso.EnforcementPolicy{}) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("wrong declared domain set did not conflict", err)
			}
			if first == nil {
				first = err
			}
			if !reflect.DeepEqual(err, first) || err.Error() != first.Error() {
				t.Fatal("declared-set conflicts differ and could reveal which element differed", err, first)
			}
			unchanged(t, denied.CommandID)
		})
	}
}

// enforcementDeactivationForDomains composes ordinary deactivation exactly as
// the deactivation proof does, for flows that run after other transitions.
func (f *referenceEnforcementAdminFixture) enforcementDeactivationForDomains(t *testing.T, ctx context.Context, stores liveStores) *ssopg.EnforcementDeactivationService {
	t.Helper()
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	ordinary := f.admissionConfiguration(t, now.Add(time.Minute))
	coordinator := f.configuration.OTP.Coordinator
	coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Clock: ordinary.Session.Validation.Clock, PolicyVersion: 9,
		Authorization: referenceEnforcementUpdateReceiptPolicy{f.owner}}
	service, err := ssopg.NewEnforcementDeactivationService(stores.pool, ssopg.EnforcementDeactivationConfig{
		Administration: ordinary, Coordinator: coordinator, PolicyID: "reference-required-sso"})
	if err != nil {
		t.Fatal("compose ordinary deactivation", err)
	}
	return service
}

func (f *referenceEnforcementAdminFixture) assertEnforcementPolicy(t *testing.T, ctx context.Context, stores liveStores, version, mode string) {
	t.Helper()
	var actualVersion, actualMode string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT version::text,mode FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`,
		otpTenant, string(f.organization)).Scan(&actualVersion, &actualMode); err != nil || actualVersion != version || actualMode != mode {
		t.Fatalf("policy is %s/%s, want %s/%s: %v", actualVersion, actualMode, version, mode, err)
	}
}

// proveLegacyRequiredPolicyBlocksOrdinaryDisable simulates a required revision
// activated before EnforcementPolicyDomainsMigrationSource: with no recorded
// domain, ordinary disable fails closed with a conflict and changes nothing.
func (f *referenceEnforcementAdminFixture) proveLegacyRequiredPolicyBlocksOrdinaryDisable(t *testing.T, ctx context.Context, stores liveStores, admin ssopg.EnforcementAdminRequest) {
	t.Helper()
	f.assertEnforcementPolicy(t, ctx, stores, "2", "required")
	f.execEnforcementFixture(t, ctx, stores, `DELETE FROM sso_providers.enforcement_policy_domains WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(f.organization))
	service := f.enforcementDeactivationForDomains(t, ctx, stores)
	result, err := service.Deactivate(ctx, ssopg.EnforcementDeactivationRequest{Authentication: admin, CommandID: commandIDForReference(t),
		ExpectedVersion: 2, VerifiedDomains: []string{f.activation.domain}})
	if !errors.Is(err, sso.ErrConflict) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ordinary disable of a pre-migration policy did not fail closed", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "2", "required")
}

// proveLegacyRecoveryAfterEmergencyDisable completes the documented operator
// recovery: after the emergency disable, re-activation records the domain and
// ordinary disable works again.
func (f *referenceEnforcementAdminFixture) proveLegacyRecoveryAfterEmergencyDisable(t *testing.T, ctx context.Context, stores liveStores,
	activation *ssopg.EnforcementActivationService, request ssopg.EnforcementActivationRequest,
) {
	t.Helper()
	f.assertEnforcementPolicy(t, ctx, stores, "3", "disabled")
	reactivate := request
	reactivate.CommandID, reactivate.ExpectedVersion = commandIDForReference(t), 3
	if result, err := activation.Activate(ctx, reactivate); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("re-activation after the emergency disable failed", err)
	}
	if got := f.recordedEnforcementDomains(t, ctx, stores); !reflect.DeepEqual(got, map[string][]string{"4": {f.activation.domain}}) {
		t.Fatal("re-activation did not record exactly its routed domain", got)
	}
	service := f.enforcementDeactivationForDomains(t, ctx, stores)
	result, err := service.Deactivate(ctx, ssopg.EnforcementDeactivationRequest{Authentication: request.Authentication, CommandID: commandIDForReference(t),
		ExpectedVersion: 4, VerifiedDomains: []string{f.activation.domain}})
	if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary disable did not work after the recovery re-activation", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "5", "disabled")
}

// proveEnforcementUpdateV1 drives the v1 operation through the real native
// owners from the disabled policy at revision 3.
func (f *referenceEnforcementAdminFixture) proveEnforcementUpdateV1(t *testing.T, ctx context.Context, stores liveStores, activation, receiptDenying *ssopg.EnforcementActivationService,
	admin ssopg.EnforcementAdminRequest, factor session.MFAAuthenticationSpec, crypto *envelope.Service,
) {
	t.Helper()
	f.assertEnforcementPolicy(t, ctx, stores, "3", "disabled")
	requestKeys := f.configuration.OTP.RequestKeys
	requestKeys.Policy.PolicyVersion = 9
	service, err := ssopg.NewEnforcementUpdateKeyedService(activation, f.enforcementDeactivationForDomains(t, ctx, stores),
		ssopg.EnforcementUpdateKeyedConfig{RequestKeys: requestKeys, Envelope: crypto, KeyReference: "issue-envelope"})
	if err != nil {
		t.Fatal("compose the v1 enforcement update owner", err)
	}
	key := func(raw string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	exclusion, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: otpTenant, OrganizationID: f.organization, UserID: f.owner,
		PolicyVersion: 4, FactorID: identity.CommandID(factor.FactorID), EnrollmentVersion: factor.EnrollmentVersion, FactorAuthorityVersion: factor.FactorAuthorityVersion})
	if err != nil {
		t.Fatal(err)
	}
	required, _ := sso.ParseEnforcementMode("required")
	disabled, _ := sso.ParseEnforcementMode("disabled")
	activate := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 3,
		VerifiedDomains: []string{f.activation.domain}, Mode: required, RecoveryExclusions: []sso.RecoveryExclusion{exclusion}, IdempotencyKey: key("v1-activate")}

	wrong := activate
	wrong.CommandID = commandIDForReference(t)
	wrong.RecoveryExclusions = nil
	if _, err := service.EnforcementUpdate(ctx, admin, wrong); !errors.Is(err, sso.ConflictError{}) {
		t.Fatal("v1 required update without the derived exclusion did not conflict", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "3", "disabled")

	started := time.Now()
	first, err := service.EnforcementUpdate(ctx, admin, activate)
	t.Logf("one-domain v1 enforcement activation took %s (administration bound 4s)", time.Since(started))
	if err != nil || first.PolicyVersion != 4 || first.Mode != "required" || !reflect.DeepEqual(first.VerifiedDomains, []string{f.activation.domain}) ||
		first.Completion.Outcome != identity.CommitOutcomeCommitted || first.Completion.Binding.CommandID != activate.CommandID {
		t.Fatal("v1 required update did not commit revision 4", err)
	}
	if got := f.recordedEnforcementDomains(t, ctx, stores)["4"]; !reflect.DeepEqual(got, []string{f.activation.domain}) {
		t.Fatal("v1 activation did not record exactly its routed domain", got)
	}
	replay, err := service.EnforcementUpdate(ctx, admin, activate)
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatal("same CommandID and key did not return the original completion", err)
	}
	// Drift the routed provider's version between the attempts: recomputing the
	// intent would now differ, so only the journaled lookup returns the original.
	f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET metadata_version=metadata_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(f.activation.provider))
	drifted, err := service.EnforcementUpdate(ctx, admin, activate)
	f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET metadata_version=metadata_version-1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(f.activation.provider))
	if err != nil || !reflect.DeepEqual(drifted, first) {
		t.Fatal("a same-CommandID retry after provider version drift did not return the original completion", err)
	}
	// An owner whose receipt QueryPolicy denies enforcement receipts cannot
	// find the command, so the same drifted retry recomputes and fails closed:
	// no success, no disclosed completion and no new revision.
	denied, err := ssopg.NewEnforcementUpdateKeyedService(receiptDenying, f.enforcementDeactivationForDomains(t, ctx, stores),
		ssopg.EnforcementUpdateKeyedConfig{RequestKeys: requestKeys, Envelope: crypto, KeyReference: "issue-envelope"})
	if err != nil {
		t.Fatal("compose the receipt-denying v1 owner", err)
	}
	f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET metadata_version=metadata_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(f.activation.provider))
	blind, blindErr := denied.EnforcementUpdate(ctx, admin, activate)
	f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET metadata_version=metadata_version-1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(f.activation.provider))
	if blindErr == nil || blind.PolicyVersion != 0 || blind.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a receipt-denying owner disclosed or reapplied the drifted retry", blindErr)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "4", "required")
	otherKey := activate
	otherKey.IdempotencyKey = key("v1-activate-other")
	if result, err := service.EnforcementUpdate(ctx, admin, otherKey); !errors.Is(err, sso.ConflictError{}) || result.PolicyVersion != 0 {
		t.Fatal("same CommandID with another key did not conflict", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "4", "required")

	disable := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 4,
		VerifiedDomains: []string{f.activation.domain}, Mode: disabled, IdempotencyKey: key("v1-disable")}
	declared := disable
	declared.CommandID = commandIDForReference(t)
	declared.VerifiedDomains = []string{"other-enforcement.example.invalid"}
	if _, err := service.EnforcementUpdate(ctx, admin, declared); !errors.Is(err, sso.ConflictError{}) {
		t.Fatal("v1 disable with a wrong declared domain did not conflict", err)
	}
	off, err := service.EnforcementUpdate(ctx, admin, disable)
	if err != nil || off.PolicyVersion != 5 || off.Mode != "disabled" || off.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("v1 disabled update did not commit revision 5", err)
	}
	if again, err := service.EnforcementUpdate(ctx, admin, disable); err != nil || !reflect.DeepEqual(again, off) {
		t.Fatal("v1 disable replay did not return the original completion", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "5", "disabled")
	f.proveMultiDomainEnforcementUpdateV1(t, ctx, stores, service, admin, factor, key)
}

// proveMultiDomainEnforcementUpdateV1 uses the second enabled OIDC provider
// and its own verified domain to require SSO for both domains in one v1
// update from revision 5: each domain routes to its own provider, the whole
// set is recorded, and only the exact set disables it again.
func (f *referenceEnforcementAdminFixture) proveMultiDomainEnforcementUpdateV1(t *testing.T, ctx context.Context, stores liveStores,
	service *ssopg.EnforcementUpdateKeyedService, admin ssopg.EnforcementAdminRequest, factor session.MFAAuthenticationSpec, key func(string) identity.IdempotencyKey,
) {
	t.Helper()
	if f.activation.second == nil {
		t.Fatal("the multi-domain proof needs the second provider registered before MFA enrollment")
	}
	first, second := f.activation.domain, f.activation.second.domain
	exclusionAt := func(version uint64) sso.RecoveryExclusion {
		t.Helper()
		exclusion, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: otpTenant, OrganizationID: f.organization, UserID: f.owner,
			PolicyVersion: version, FactorID: identity.CommandID(factor.FactorID), EnrollmentVersion: factor.EnrollmentVersion, FactorAuthorityVersion: factor.FactorAuthorityVersion})
		if err != nil {
			t.Fatal(err)
		}
		return exclusion
	}
	exclusion := exclusionAt(6)
	required, _ := sso.ParseEnforcementMode("required")
	disabled, _ := sso.ParseEnforcementMode("disabled")
	both := []string{first, second}
	slices.Sort(both)

	// One domain without a route refuses the whole activation before Work.
	unrouted := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 5,
		VerifiedDomains: []string{second, "unrouted-enforcement.example.invalid", first}, Mode: required,
		RecoveryExclusions: []sso.RecoveryExclusion{exclusion}, IdempotencyKey: key("v1-activate-unrouted")}
	if result, err := service.EnforcementUpdate(ctx, admin, unrouted); err == nil || result.PolicyVersion != 0 || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("v1 activation with an unrouted domain was not refused", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "5", "disabled")
	if got := f.recordedEnforcementDomains(t, ctx, stores)["6"]; got != nil {
		t.Fatal("a refused multi-domain activation recorded domains", got)
	}

	// Lockout safety per route: while either domain's provider has no current
	// credential, so no working sign-in path, activating both is refused and
	// changes nothing.
	for _, provider := range []sso.ProviderID{f.activation.provider, f.activation.second.provider} {
		f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET enablement_credential_generation=enablement_credential_generation+100
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(provider))
		blocked := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 5,
			VerifiedDomains: []string{first, second}, Mode: required, RecoveryExclusions: []sso.RecoveryExclusion{exclusion}, IdempotencyKey: key("v1-activate-blocked-" + string(provider))}
		result, err := service.EnforcementUpdate(ctx, admin, blocked)
		f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET enablement_credential_generation=enablement_credential_generation-100
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(provider))
		if err == nil || result.PolicyVersion != 0 || result.Completion.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("v1 activation left a declared domain without a working sign-in path", provider, err)
		}
		f.assertEnforcementPolicy(t, ctx, stores, "5", "disabled")
		if got := f.recordedEnforcementDomains(t, ctx, stores)["6"]; got != nil {
			t.Fatal("a lockout-unsafe activation recorded domains", got)
		}
	}

	f.proveLaterRouteFailsInsideWork(t, ctx, stores, service, admin, []string{first, second}, exclusion, key)

	activate := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 5,
		VerifiedDomains: []string{second, first}, Mode: required, RecoveryExclusions: []sso.RecoveryExclusion{exclusion}, IdempotencyKey: key("v1-activate-both")}
	started := time.Now()
	on, err := service.EnforcementUpdate(ctx, admin, activate)
	t.Logf("two-domain v1 enforcement activation on two providers took %s (administration bound 4s)", time.Since(started))
	if err != nil || on.PolicyVersion != 6 || on.Mode != "required" || !reflect.DeepEqual(on.VerifiedDomains, both) ||
		on.Completion.Outcome != identity.CommitOutcomeCommitted || on.Completion.Binding.CommandID != activate.CommandID {
		t.Fatal("v1 required update for two domains on two providers did not commit revision 6", err)
	}
	if got := f.recordedEnforcementDomains(t, ctx, stores)["6"]; !reflect.DeepEqual(got, both) {
		t.Fatal("v1 activation did not record both routed domains", got)
	}
	if replay, err := service.EnforcementUpdate(ctx, admin, activate); err != nil || !reflect.DeepEqual(replay, on) {
		t.Fatal("same CommandID and key for two domains did not return the original completion", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "6", "required")

	disable := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 6,
		VerifiedDomains: both, Mode: disabled, IdempotencyKey: key("v1-disable-both")}
	for name, declared := range map[string][]string{"subset": {first}, "superset": {first, second, "extra-enforcement.example.invalid"}} {
		wrong := disable
		wrong.CommandID = commandIDForReference(t)
		wrong.VerifiedDomains = declared
		if _, err := service.EnforcementUpdate(ctx, admin, wrong); !errors.Is(err, sso.ConflictError{}) {
			t.Fatalf("v1 disable with the %s of the recorded domains did not conflict: %v", name, err)
		}
		f.assertEnforcementPolicy(t, ctx, stores, "6", "required")
	}
	off, err := service.EnforcementUpdate(ctx, admin, disable)
	if err != nil || off.PolicyVersion != 7 || off.Mode != "disabled" || !reflect.DeepEqual(off.VerifiedDomains, both) || off.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("v1 disable with both recorded domains did not commit revision 7", err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "7", "disabled")
}

// proveLaterRouteFailsInsideWork makes the later route's provider lose its
// sign-in path while the activation transaction waits for that provider's
// row: a concurrent writer holds the row, the activation's per-route check
// blocks on it, and the writer then moves the provider off its credential
// and commits. Every route was usable when observed, so only the in-Work
// check refuses; nothing commits and nothing is recorded.
func (f *referenceEnforcementAdminFixture) proveLaterRouteFailsInsideWork(t *testing.T, ctx context.Context, stores liveStores,
	service *ssopg.EnforcementUpdateKeyedService, admin ssopg.EnforcementAdminRequest, domains []string, exclusion sso.RecoveryExclusion, key func(string) identity.IdempotencyKey,
) {
	t.Helper()
	required, _ := sso.ParseEnforcementMode("required")
	sorted := slices.Sorted(slices.Values(domains))
	later := f.activation.provider
	if sorted[1] != f.activation.domain {
		later = f.activation.second.provider
	}
	holder, err := stores.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 FOR UPDATE`,
		otpTenant, string(f.organization), string(later)); err != nil {
		t.Fatal("hold the later route's provider row", err)
	}
	request := sso.EnforcementUpdateRequest{CommandID: commandIDForReference(t), OrganizationID: f.organization, ExpectedVersion: 5,
		VerifiedDomains: domains, Mode: required, RecoveryExclusions: []sso.RecoveryExclusion{exclusion}, IdempotencyKey: key("v1-activate-later-route")}
	type outcome struct {
		result sso.EnforcementUpdateResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := service.EnforcementUpdate(ctx, admin, request)
		done <- outcome{result, err}
	}()
	waiting := false
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%current_provider%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
	}
	if !waiting {
		t.Fatal("the activation never waited on the later route's provider row")
	}
	if _, err := holder.Exec(ctx, `UPDATE sso_providers.providers SET enablement_credential_generation=enablement_credential_generation+100
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(later)); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-done
	f.execEnforcementFixture(t, ctx, stores, `UPDATE sso_providers.providers SET enablement_credential_generation=enablement_credential_generation-100
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(f.organization), string(later))
	if !errors.Is(got.err, sso.EnforcementUpdateAuthorizationDeniedError{}) || errors.Is(got.err, sso.ErrConflict) || got.result.PolicyVersion != 0 ||
		got.result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a later route that lost its sign-in path inside Work was not refused as authorization denied", got.err)
	}
	f.assertEnforcementPolicy(t, ctx, stores, "5", "disabled")
	if recorded := f.recordedEnforcementDomains(t, ctx, stores)["6"]; recorded != nil {
		t.Fatal("an activation refused inside Work recorded domains", recorded)
	}
}
