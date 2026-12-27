//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

// referenceOrganizationFixtureDeleter is the Reference graph's
// identitytest.OrganizationFixtureDeleter. It drives the real lifecycle
// through the graph's own owners: archive and deletion-plan and admission over
// HTTPS with fresh password action proofs, the privacy administrator's legal
// hold in Go, then the deployment reconciler's closure. Test consumers seal
// applied stand-ins only for composed consumers the reconciler does not produce.
//
// Fixture SQL does only two things: it reads the fixture organization's
// lifecycle row to resume a repeat, and it moves the archive time past the
// fixed thirty-day restoration window, as the deletion proof does.
type referenceOrganizationFixtureDeleter struct {
	t        *testing.T
	f        liveStores
	features reference.FeatureSet
	owner    organizationTestHuman
	admin    organizationTestHuman
	call     func(h organizationTestHuman, path string, body any, requestKey string, device []*http.Cookie) (int, []byte, []*http.Cookie)
	device   []*http.Cookie
}

// errReferenceFixtureDeletionRefused reports a native owner's refusal of a
// fixture deletion step, returned to the caller rather than ending the test.
type errReferenceFixtureDeletionRefused struct {
	step   string
	status int
	body   string
}

func (e errReferenceFixtureDeletionRefused) Error() string {
	return "reference fixture deletion refused at " + e.step + ": " + strconv.Itoa(e.status) + " " + e.body
}

var errReferenceFixtureDeletionPending = errors.New("reference fixture deletion still pending")

// actionProof obtains a fresh native password action proof for op.
func (d referenceOrganizationFixtureDeleter) actionProof(op organization.Operation) (string, error) {
	code, wire, _ := d.call(d.owner, "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(op), "audience": "reference-organization-lifecycle"}, "", d.device)
	var out passwordhttp.VerificationResponse
	if code != http.StatusOK || json.Unmarshal(wire, &out) != nil || !out.Verified || out.Proof == nil {
		return "", errReferenceFixtureDeletionRefused{step: "action proof " + string(op), status: code, body: string(wire)}
	}
	return string(out.Proof.ProofID), nil
}

func (d referenceOrganizationFixtureDeleter) DeleteOrganizationFixture(ctx context.Context, request identitytest.OrganizationDeleteRequest) (identitytest.OrganizationDeleteResult, error) {
	d.t.Helper()
	org := organization.ID(request.OrganizationID)
	var state string
	var version uint64
	var cascade *string
	var generation *uint64
	err := d.f.pool.Raw().QueryRow(ctx, `SELECT o.state,o.version::bigint,c.cascade_id,c.generation::bigint FROM organization.organizations o LEFT JOIN organization.deletion_cascades c USING(tenant_id,organization_id) WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, string(org)).Scan(&state, &version, &cascade, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return identitytest.OrganizationDeleteResult{Outcome: identitytest.OrganizationDeleteAbsent}, nil
	}
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	switch {
	case state == "deleted":
		return identitytest.OrganizationDeleteResult{Outcome: identitytest.OrganizationDeleteCompleted}, nil
	case cascade != nil && generation != nil:
		return d.close(ctx, org, organization.CascadeID(*cascade), *generation)
	}
	key := "fixture-delete-" + string(org)
	if state == "active" {
		proof, err := d.actionProof(organization.Archive)
		if err != nil {
			return identitytest.OrganizationDeleteResult{}, err
		}
		code, wire, _ := d.call(d.owner, "/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": version, "reason": "operator-request", "proofID": proof}, key+"-archive", nil)
		if code != http.StatusOK {
			return identitytest.OrganizationDeleteResult{}, errReferenceFixtureDeletionRefused{step: "archive", status: code, body: string(wire)}
		}
	}
	if _, err := d.f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2 AND state='archived'`, otpTenant, string(org)); err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	holds, err := d.features.OrganizationLegalHolds()
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	current, err := holds.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: d.admin.auth, OrganizationID: org, CorrelationID: "fixture-delete-hold-read"})
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	if current.Record.State == organization.OrganizationHoldUnknown {
		holdKey, err := identity.NewIdempotencyKey([]byte(key + "-hold"))
		if err != nil {
			return identitytest.OrganizationDeleteResult{}, err
		}
		if _, err := holds.Change(ctx, organizationpg.OrganizationHoldOperationRequest{Authentication: d.admin.auth, IdempotencyKey: holdKey, Expected: current.Record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "fixture-delete-hold"}, "127.0.0.1"); err != nil {
			return identitytest.OrganizationDeleteResult{}, err
		}
	}
	port, err := d.features.Organizations()
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	view, err := port.GetLifecycle(ctx, organization.ReadRequest{Authentication: d.owner.auth, OrganizationID: org, CorrelationID: "fixture-delete-version"})
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	if view.LifecycleState != organization.LifecycleArchived {
		return identitytest.OrganizationDeleteResult{}, errReferenceFixtureDeletionRefused{step: "archived read"}
	}
	planProof, err := d.actionProof(organization.Delete)
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	code, wire, _ := d.call(d.owner, "/v1/organization/deletion-plan", map[string]any{"organizationID": org, "organizationVersion": view.Organization.Version, "proofID": planProof}, key+"-plan", nil)
	var plan organizationhttp.DeletionPlanResponse
	if code != http.StatusOK || json.Unmarshal(wire, &plan) != nil || plan.OrganizationID != org {
		return identitytest.OrganizationDeleteResult{}, errReferenceFixtureDeletionRefused{step: "deletion plan", status: code, body: string(wire)}
	}
	deleteProof, err := d.actionProof(organization.Delete)
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	code, wire, _ = d.call(d.owner, "/v1/organization/delete", map[string]any{"organizationID": org, "organizationVersion": plan.OrganizationVersion, "planDigest": plan.PlanDigest, "reason": "operator-request", "proofID": deleteProof}, key+"-delete", nil)
	var admitted organizationhttp.MutationResponse
	if code != http.StatusOK || json.Unmarshal(wire, &admitted) != nil || !admitted.Committed || admitted.Cascade == nil || admitted.Cascade.CascadeID != plan.CascadeID {
		return identitytest.OrganizationDeleteResult{}, errReferenceFixtureDeletionRefused{step: "deletion admission", status: code, body: string(wire)}
	}
	return d.close(ctx, org, plan.CascadeID, plan.Generation)
}

// close seals a test-only applied stand-in for every composed consumer the
// deployment reconciler does not produce yet, then runs the reconciler: the
// reconciled consumers, the organization's own acknowledgement and closure.
func (d referenceOrganizationFixtureDeleter) close(ctx context.Context, org organization.ID, cascade organization.CascadeID, generation uint64) (identitytest.OrganizationDeleteResult, error) {
	closer, err := d.features.OrganizationDeletionClosure()
	if err != nil || closer == nil {
		return identitytest.OrganizationDeleteResult{}, errors.Join(identity.UnavailableError{}, err)
	}
	composed, err := d.features.OrganizationDeletionComposedConsumers()
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	reconciled, err := d.features.OrganizationDeletionReconciledConsumers()
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	profile, event, err := closer.AdmissionEvent(ctx, otpTenant, org, cascade, generation)
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	for _, consumer := range composed {
		if slices.Contains(reconciled, consumer) {
			continue
		}
		ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(cascade), Generation: generation, ConsumerID: consumer, ContractVersion: 1,
			EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: 3, MutationVersion: 3,
			Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: time.Now().UnixMicro()}, referenceExternalConsumerKey(consumer))
		if err != nil {
			return identitytest.OrganizationDeleteResult{}, err
		}
		tx, err := d.f.pool.Raw().Begin(ctx)
		if err != nil {
			return identitytest.OrganizationDeleteResult{}, err
		}
		if err = closer.Acknowledge(ctx, tx, otpTenant, org, ack); err != nil {
			_ = tx.Rollback(ctx)
			return identitytest.OrganizationDeleteResult{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return identitytest.OrganizationDeleteResult{}, err
		}
	}
	status, err := d.features.ReconcileOrganizationDeletion(ctx, reference.OrganizationDeletionReconcileRequest{OrganizationID: org, CascadeID: cascade, Generation: generation, CorrelationID: "fixture-delete-close"})
	if err != nil {
		return identitytest.OrganizationDeleteResult{}, err
	}
	if status != organization.CascadeDeleted {
		return identitytest.OrganizationDeleteResult{}, errReferenceFixtureDeletionPending
	}
	return identitytest.OrganizationDeleteResult{Outcome: identitytest.OrganizationDeleteCompleted}, nil
}

// proveReferenceOrganizationFixtureDelete deletes a second, isolated
// organization through identitytest and the Reference deleter: Completed,
// then Completed again on repeat, Absent for an unknown organization, and the
// journey's own organization untouched.
func proveReferenceOrganizationFixtureDelete(t *testing.T, ctx context.Context, d referenceOrganizationFixtureDeleter, untouched organization.ID) {
	t.Helper()
	port, err := d.features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("fixture-delete-create"))
	if err != nil {
		t.Fatal(err)
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: d.owner.auth, IdempotencyKey: key, Name: "Fixture deletion organization", Slug: "reference-fixture-deletion", CorrelationID: "fixture-delete-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("fixture organization setup", err)
	}
	snapshot := func(org organization.ID) []byte {
		t.Helper()
		var row []byte
		if err := d.f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(o)::text FROM organization.organizations o WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := snapshot(untouched)
	request := identitytest.OrganizationDeleteRequest{OrganizationID: string(created.OrganizationID)}
	got, err := identitytest.IdentitytestOrganizationDelete(t, ctx, d, request)
	if err != nil || got.Outcome != identitytest.OrganizationDeleteCompleted {
		t.Fatal("fixture organization deletion did not complete", got, err)
	}
	var state, name string
	if err := d.f.pool.Raw().QueryRow(ctx, `SELECT state,name FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(created.OrganizationID)).Scan(&state, &name); err != nil || state != "deleted" || name != "deleted" {
		t.Fatal("fixture organization is not a tombstone", state, name, err)
	}
	if again, err := identitytest.IdentitytestOrganizationDelete(t, ctx, d, request); err != nil || again.Outcome != identitytest.OrganizationDeleteCompleted {
		t.Fatal("repeating a completed fixture deletion was not repeat-safe", again, err)
	}
	if absent, err := identitytest.IdentitytestOrganizationDelete(t, ctx, d, identitytest.OrganizationDeleteRequest{OrganizationID: "reference-absent-fixture"}); err != nil || absent.Outcome != identitytest.OrganizationDeleteAbsent {
		t.Fatal("an unknown fixture organization was not absent", absent, err)
	}
	if !bytes.Equal(before, snapshot(untouched)) {
		t.Fatal("fixture deletion changed another organization")
	}
	t.Log("identitytest organization fixture deletion proof complete")
}
