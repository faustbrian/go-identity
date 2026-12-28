//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// An archived organization holds the finalized managed connection's live
// sibling, a bootstrap connection under an SSO provider and a bootstrap
// connection without one; the sibling's directory sync generation was left
// running at archive and the bootstrap's left canceling. Deleting the
// organization over HTTPS and reconciling closes both generations, deletes
// every connection through its cascade with SSO's retirement and absent
// source proofs, and closes the deletion as deleted.
func TestReferencePostgresOrganizationDeletionSCIMCascadeHTTPS(t *testing.T) {
	proveReferenceOrganizationDeletionSCIMCascadeGraph(t, referenceSCIMFinalizationOrganizationDeletion)
}

// SSO retirement storage installed outside the Reference history is
// unmanaged: the graph selecting the cascade refuses it instead of adopting
// it.
func TestReferencePostgresOrganizationDeletionSCIMCascadeRefusesUnmanagedRetirementHTTPS(t *testing.T) {
	proveReferenceOrganizationDeletionSCIMCascadeGraph(t, referenceSCIMFinalizationUnmanagedRetirement)
}

func proveReferenceOrganizationDeletionSCIMCascadeGraph(t *testing.T, followUp referenceSCIMFinalizationFollowUp) {
	t.Helper()
	journey := newReferenceSCIMFinalizationJourney(t, followUp)
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		scimManagedRead: true, scimManagedCreate: true, scimManagedConnectionDelete: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
		scimFinalization: journey,
	})
}

// referenceOrganizationDeletionSCIMHistory is the Reference history that
// owns SSO's retirement and absent source storage once the cascade is
// selected.
const referenceOrganizationDeletionSCIMHistory = "identity_sso_organization_deletion_scim"

// referenceSCIMCascadePolicy allows only the deletion reconciler service
// account the cascade's own actions on the deleted organization.
type referenceSCIMCascadePolicy struct{ organization organization.ID }

func (p referenceSCIMCascadePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	r := d.Request
	allowed := r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == referenceDeletionReconciler
	switch r.Action {
	case scimpg.OrganizationDeletionConnectionDeleteAction:
		allowed = allowed && r.Resource.Type == "organization" && r.Resource.ID == authorization.ResourceID(p.organization)
	case ssopg.OrganizationDeletionSCIMAcknowledgeAction:
		allowed = allowed && r.Resource.Type == kernel.SCIMConnectionResource
	case ssopg.OrganizationDeletionDirectoryCloseAction:
		got, present := r.Resource.Attributes["sso.organization"].String()
		allowed = allowed && r.Resource.Type == kernel.SSODirectorySyncGenerationResource && present && got == string(p.organization)
	default:
		allowed = false
	}
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

// referenceSCIMCascadeMaterialPolicy keeps the administrator's finalization
// policy and also allows the deletion reconciler the hold decision and
// every material disposition on the deleted organization's connections.
type referenceSCIMCascadeMaterialPolicy struct {
	base         authorization.Service
	organization organization.ID
}

func (p referenceSCIMCascadeMaterialPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	r := d.Request
	if r.Subject.Kind != authorization.SubjectServiceAccount {
		return p.base.Decide(ctx, d)
	}
	org, present := r.Resource.Attributes["scim.organization"].String()
	allowed := d.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.ID == referenceDeletionReconciler &&
		r.Resource.Type == "scim_connection" && present && org == string(p.organization) &&
		slices.Contains([]authorization.Action{scimpg.ConnectionDeletionPrivacyAdministrator, scimpg.ConnectionDeletionVerifierDispositionPermission,
			scimpg.ConnectionDeletionMappingDispositionPermission, scimpg.ConnectionDeletionExternalIDDispositionPermission,
			scimpg.ConnectionDeletionBulkPreparationDispositionPermission}, r.Action)
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

// referenceSCIMCascadeAdmissionPolicy keeps the finalization's native
// policy and also admits the deletion reconciler's own cascade commands,
// one request admission per step.
type referenceSCIMCascadeAdmissionPolicy struct{ base authorization.Service }

func (p referenceSCIMCascadeAdmissionPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	r := d.Request
	if r.Subject.Kind != authorization.SubjectServiceAccount {
		return p.base.Decide(ctx, d)
	}
	action := string(r.Action)
	allowed := d.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.ID == referenceDeletionReconciler &&
		strings.HasPrefix(action, string(scimpg.OrganizationDeletionConnectionDeleteAction)+".") &&
		r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(action)
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

// selectReferenceOrganizationDeletionSCIMCascade selects the cascade in the
// terminal configuration, the first one with the finalization it needs.
func selectReferenceOrganizationDeletionSCIMCascade(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource) {
	t.Helper()
	finalization := *c.SCIMConnectionDeletionFinalization
	if c.Organization == nil || c.Organization.Deletion == nil || len(finalization.SSOKeys) != 1 {
		t.Fatal("the cascade needs the organization deletion and the finalization's single SSO key")
	}
	org := source.config.Scope.OrganizationID
	finalization.Privacy = referenceSCIMCascadeMaterialPolicy{base: finalization.Privacy, organization: org}
	finalization.MaterialDisposition = referenceSCIMCascadeMaterialPolicy{base: finalization.MaterialDisposition, organization: org}
	finalization.Native.Authorization = referenceSCIMCascadeAdmissionPolicy{base: finalization.Native.Authorization}
	c.SCIMConnectionDeletionFinalization = &finalization
	execution := c.Session.Native.Execution
	policy := referenceSCIMCascadePolicy{organization: org}
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: execution.Clock, PolicyVersion: execution.PolicyVersion}
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	var current uint32
	for version := range finalization.SSOKeys {
		current = version
	}
	selected, deletion := *c.Organization, *c.Organization.Deletion
	deletion.Closure.SCIMCascade = &reference.OrganizationDeletionSCIMCascadeConfiguration{
		Authorization:       policy,
		SSOAcknowledgements: ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{CurrentKeyVersion: current, Keys: finalization.SSOKeys},
		Coordinator:         coordinator, PolicyID: "reference-organization-deletion-scim", PolicyVersion: execution.PolicyVersion,
		// One connection a page, so one reconcile must read every page.
		BatchLimit: 1,
	}
	selected.Deletion = &deletion
	c.Organization = &selected
}

// proveReferenceOrganizationDeletionSCIMCascadeRefusesUnmanagedRetirement
// checks the retirement table the journey installed under SSO's own ledger
// before the cascade was selected: the cascade's history finds it unmanaged,
// so Check reports it incompatible, Plan refuses, and Apply of the cutover's
// plan stops as incompatible before any step.
func proveReferenceOrganizationDeletionSCIMCascadeRefusesUnmanagedRetirement(t *testing.T, ctx context.Context, cutover, terminal reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	modules := []reference.ModuleID{"sso/postgres"}
	compose := func(c reference.StoreConfiguration) reference.StoreSet {
		t.Helper()
		stores, err := reference.ComposeStores(c, deps)
		if err != nil {
			failReferenceSCIMFinalizationStep(t, "compose the cascade refusal graph", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := stores.Close(bounded); err != nil {
				t.Error("close the cascade refusal graph", err)
			}
		})
		return stores
	}
	before := compose(cutover)
	planned, err := before.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(planned.Plan.Steps) != 0 {
		t.Fatal("the cutover graph has SSO steps left to plan", err)
	}
	stores := compose(terminal)
	result, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(result.Statuses) != 1 || result.Statuses[0].Compatibility != reference.MigrationIncompatible {
		t.Fatal("unmanaged SSO retirement storage was not reported incompatible", result, err)
	}
	var conflict identity.ConflictError
	if refused, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); !errors.As(err, &conflict) || len(refused.Plan.Modules) != 0 {
		t.Fatal("planning over unmanaged SSO retirement storage was not refused", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-scim-cascade-unmanaged-retirement"))
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	applied, err := stores.ReferenceMigrationApply(ctx, reference.ReferenceMigrationApplyRequest{CommandID: command, Plan: planned.Plan, IdempotencyKey: key})
	if !errors.As(err, &conflict) || applied.Result.State() != reference.MigrationApplyIncompatible || len(applied.Result.Receipts()) != 0 {
		t.Fatal("apply over unmanaged SSO retirement storage was not refused as incompatible", applied.Result.State(), err)
	}
	var recorded int
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*)::int FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid
 WHERE n.nspname='sso_providers' AND c.relname='directory_sync_absent_source_acknowledgements'`).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatal("the refused apply installed the absent source storage", recorded, err)
	}
}

// referenceSCIMCascadeConnection is one connection the organization holds at
// deletion.
type referenceSCIMCascadeConnection struct{ provider, connection string }

func proveReferenceOrganizationDeletionSCIMCascade(t *testing.T, ctx context.Context, journey *referenceSCIMFinalizationJourney,
	features reference.FeatureSet, source referenceDirectorySCIMSource, owner organizationTestHuman,
) {
	t.Helper()
	tr := journey.transport
	if tr.client == nil || tr.base == "" || tr.origin == "" || tr.messages == nil {
		t.Fatal("the cascade journey lost its TLS transport")
	}
	pool := source.pool.Raw()
	org := source.config.Scope.OrganizationID
	// The finalized original is deleted; its live sibling is the one managed
	// connection left.
	var target string
	var sibling referenceSCIMCascadeConnection
	if err := pool.QueryRow(ctx, `SELECT (SELECT provider_id FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND state='deleted'),
 c.provider_id,c.connection_id FROM scim.connections c JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.state='active'`, otpTenant, string(org)).Scan(&target, &sibling.provider, &sibling.connection); err != nil || target == "" {
		t.Fatal("the finalized journey must leave one deleted original and one live managed sibling", err)
	}
	newID := func() string {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return string(id)
	}
	digest := func(purpose, value string) []byte {
		sum := sha256.Sum256([]byte("reference-scim-cascade\x00" + purpose + "\x00" + value))
		return sum[:]
	}
	// Bootstrap connections, as the bootstrap provisioning path stores them:
	// one under the original's SSO provider, one under no SSO provider.
	directory := referenceSCIMCascadeConnection{provider: target, connection: newID()}
	absent := referenceSCIMCascadeConnection{provider: "reference-bootstrap-provider", connection: newID()}
	for _, bootstrap := range []referenceSCIMCascadeConnection{directory, absent} {
		if _, err := pool.Exec(ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES($1,$2,$3,$4,$5,$6,$7,1,'active',clock_timestamp()+interval '1 day',1,1,$8,$9)`,
			otpTenant, string(org), bootstrap.provider, bootstrap.connection, newID(), digest("credential", bootstrap.connection),
			digest("configuration", bootstrap.connection), newID(), digest("effect", bootstrap.connection)); err != nil {
			t.Fatal("seed a bootstrap SCIM connection", err)
		}
	}
	// Stand-ins for directory sync work no administrator finished: the
	// sibling's generation running at archive, and the bootstrap's left
	// canceling with its batch held, as an interrupted close leaves it.
	running, canceling := newID(), newID()
	for _, g := range []struct {
		connection referenceSCIMCascadeConnection
		id, state  string
	}{{sibling, running, "running"}, {directory, canceling, "canceling"}} {
		var batch []byte
		if g.state == "canceling" {
			batch = digest("held-batch", g.id)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sso_providers.directory_sync_generations(tenant_id,organization_id,provider_id,connection_id,generation,generation_id,
 provider_version,mapping_version,mode,state,checkpoint,initial_checkpoint,pending_batch)
 VALUES($1,$2,$3,$4,1,$5,1,1,'apply',$6,$7,$7,$8)`,
			otpTenant, string(org), g.connection.provider, g.connection.connection, g.id, g.state, digest("checkpoint", g.id), batch); err != nil {
			t.Fatal("seed an open directory sync generation", g.state, err)
		}
	}

	referenceDeletionNextUser.Lock()
	referenceDeletionNextUser.armed = true
	referenceDeletionNextUser.Unlock()
	admin := registerReferenceOrganizationHuman(t, ctx, tr.client, tr.base, tr.origin, features, tr.workers, tr.messages, "privacy-admin")
	if admin.user != referenceDeletionPrivacyAdmin {
		t.Fatal("the privacy administrator was not allocated", admin.user)
	}
	call := func(path string, body any, requestKey string, device []*http.Cookie) (int, []byte, []*http.Cookie) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, tr.base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if path == "/v1/session/preauth-issue" {
			r.Header.Set("Origin", tr.origin)
		} else {
			r.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
		}
		if requestKey != "" {
			r.Header.Set("Idempotency-Key", requestKey)
		}
		for _, cookie := range device {
			r.AddCookie(cookie)
		}
		res, err := tr.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(res.Body, 16385))
		if readErr != nil || res.Body.Close() != nil || len(out) > 16384 || res.Header.Get("Cache-Control") != "no-store" ||
			bytes.Contains(out, []byte(owner.auth.Bearer.Token())) {
			t.Fatal("cascade deletion HTTPS cleanup or custody", path)
		}
		return res.StatusCode, out, res.Cookies()
	}
	code, _, device := call("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", nil)
	if code != http.StatusOK {
		t.Fatal("cascade deletion device", code)
	}
	proof := func(op organization.Operation) string {
		t.Helper()
		code, wire, _ := call("/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(op), "audience": "reference-organization-lifecycle"}, "", device)
		var out passwordhttp.VerificationResponse
		if code != http.StatusOK || json.Unmarshal(wire, &out) != nil || !out.Verified || out.Proof == nil {
			t.Fatal("cascade deletion action proof", op, code, out.Error)
		}
		return string(out.Proof.ProofID)
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	read := func() organization.View {
		t.Helper()
		got, err := port.GetLifecycle(ctx, organization.ReadRequest{Authentication: owner.auth, OrganizationID: org, CorrelationID: "scim-cascade-version"})
		if err != nil {
			t.Fatal("read the organization lifecycle", err)
		}
		return got
	}
	if code, wire, _ := call("/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": read().Organization.Version, "reason": "operator-request", "proofID": proof(organization.Archive)}, "scim-cascade-archive", nil); code != http.StatusOK {
		t.Fatal("archive the SCIM organization", code, string(wire))
	}
	// Test-only backdating past the restoration window, before any plan.
	if _, err := pool.Exec(ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)); err != nil {
		t.Fatal("move the archive past the restoration window", err)
	}
	holds, err := features.OrganizationLegalHolds()
	if err != nil {
		t.Fatal(err)
	}
	hold, err := holds.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: admin.auth, OrganizationID: org, CorrelationID: "scim-cascade-hold"})
	if err != nil || hold.Record.State != organization.OrganizationHoldUnknown {
		t.Fatal("read the legal hold", err)
	}
	holdKey, err := identity.NewIdempotencyKey([]byte("scim-cascade-hold-initialize"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holds.Change(ctx, organizationpg.OrganizationHoldOperationRequest{Authentication: admin.auth, IdempotencyKey: holdKey, Expected: hold.Record,
		Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "scim-cascade-hold"}, "127.0.0.1"); err != nil {
		t.Fatal("initialize the legal hold", err)
	}
	archived := read()
	if archived.LifecycleState != organization.LifecycleArchived {
		t.Fatal("the organization is not archived")
	}
	code, wire, _ := call("/v1/organization/deletion-plan", map[string]any{"organizationID": org, "organizationVersion": archived.Organization.Version, "proofID": proof(organization.Delete)}, "scim-cascade-plan", nil)
	var plan organizationhttp.DeletionPlanResponse
	if code != http.StatusOK || json.Unmarshal(wire, &plan) != nil || plan.OrganizationID != org || plan.Generation != 1 {
		t.Fatal("HTTPS deletion plan", code, string(wire))
	}
	code, wire, _ = call("/v1/organization/delete", map[string]any{"organizationID": org, "organizationVersion": plan.OrganizationVersion, "planDigest": plan.PlanDigest,
		"reason": "operator-request", "proofID": proof(organization.Delete)}, "scim-cascade-delete", nil)
	var admitted organizationhttp.MutationResponse
	if code != http.StatusOK || json.Unmarshal(wire, &admitted) != nil || !admitted.Committed || admitted.Cascade == nil ||
		admitted.Cascade.CascadeID != plan.CascadeID || admitted.Cascade.Status != "deletion-pending" {
		t.Fatal("HTTPS deletion admission", code, string(wire))
	}

	composed, err := features.OrganizationDeletionComposedConsumers()
	if err != nil || !slices.Contains(composed, "scim") || !slices.Contains(composed, "scim/organization") {
		t.Fatal("the deletion does not compose the SCIM consumers", composed, err)
	}
	reconciled, err := features.OrganizationDeletionReconciledConsumers()
	if err != nil || !slices.Contains(reconciled, "scim") || !slices.Contains(reconciled, "scim/organization") {
		t.Fatal("the reconciler does not run the SCIM consumers", reconciled, err)
	}
	request := reference.OrganizationDeletionReconcileRequest{OrganizationID: org, CascadeID: plan.CascadeID, Generation: plan.Generation, CorrelationID: "scim-cascade-close"}
	unwired := slices.DeleteFunc(slices.Clone(composed), func(consumer string) bool { return slices.Contains(reconciled, consumer) })
	// One reconcile drives every page of connections, closes both
	// generations and settles both SCIM consumers; only consumers no
	// reconciler runs keep it pending.
	want := organization.CascadeDeleted
	if len(unwired) != 0 {
		want = organization.CascadeDeletionPending
	}
	if got, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || got != want {
		t.Fatal("reconcile the SCIM cascade", got, want, unwired, err)
	}
	var acks []string
	if err := pool.QueryRow(ctx, `SELECT coalesce(array_agg(consumer_id||':'||status ORDER BY consumer_id),'{}') FROM organization.deletion_acknowledgements
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id IN ('scim','scim/organization')`, otpTenant, string(plan.CascadeID)).Scan(&acks); err != nil ||
		!slices.Equal(acks, []string{"scim:applied", "scim/organization:applied"}) {
		t.Fatal("the SCIM consumers did not acknowledge the cascaded deletion", acks, err)
	}
	closer, err := features.OrganizationDeletionClosure()
	if err != nil {
		t.Fatal(err)
	}
	// Test-only stand-ins for the composed consumers no reconciler runs.
	profile, event, err := closer.AdmissionEvent(ctx, otpTenant, org, plan.CascadeID, plan.Generation)
	if err != nil {
		t.Fatal(err)
	}
	for _, consumer := range unwired {
		ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(plan.CascadeID), Generation: plan.Generation, ConsumerID: consumer, ContractVersion: 1,
			EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: 3, MutationVersion: 3,
			Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: time.Now().UnixMicro()}, referenceExternalConsumerKey(consumer))
		if err != nil {
			t.Fatal(err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = closer.Acknowledge(ctx, tx, otpTenant, org, ack); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("stand-in", consumer, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	closed, err := features.ReconcileOrganizationDeletion(ctx, request)
	if err != nil || closed != organization.CascadeDeleted {
		t.Fatal("the reconciler did not close the deletion as deleted", closed, err)
	}
	if again, err := features.ReconcileOrganizationDeletion(ctx, request); err != nil || again != closed {
		t.Fatal("a closed deletion did not answer its closure", again, err)
	}

	var live, deleted int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state<>'deleted')::int,count(*) FILTER (WHERE state='deleted')::int FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2`,
		otpTenant, string(org)).Scan(&live, &deleted); err != nil || live != 0 || deleted != 4 {
		t.Fatal("the cascade did not delete every connection", live, deleted, err)
	}
	proved := func(table string) []string {
		t.Helper()
		var connections []string
		if err := pool.QueryRow(ctx, `SELECT coalesce(array_agg(connection_id ORDER BY connection_id),'{}') FROM sso_providers.`+table+` WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id IS NOT NULL`,
			otpTenant, string(org)).Scan(&connections); err != nil {
			t.Fatal("read SSO's proofs", table, err)
		}
		return connections
	}
	retired := proved("directory_sync_source_retirements")
	for _, want := range []string{sibling.connection, directory.connection} {
		if !slices.Contains(retired, want) {
			t.Fatal("SSO did not retire a directory source", retired)
		}
	}
	if slices.Contains(retired, absent.connection) || !slices.Equal(proved("directory_sync_absent_source_acknowledgements"), []string{absent.connection}) {
		t.Fatal("SSO did not prove exactly the providerless bootstrap's source absent")
	}
	var generations []string
	if err := pool.QueryRow(ctx, `SELECT coalesce(array_agg(state ORDER BY generation_id),'{}') FROM sso_providers.directory_sync_generations WHERE generation_id IN ($1,$2)`,
		running, canceling).Scan(&generations); err != nil || !slices.Equal(generations, []string{"canceled", "canceled"}) {
		t.Fatal("the cascade did not close both open generations", generations, err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)).Scan(&state); err != nil || state != "deleted" {
		t.Fatal("the closed organization is not deleted", state, err)
	}
	journey.organizationDeleted = true
	t.Log("organization deletion SCIM cascade proof complete")
}
