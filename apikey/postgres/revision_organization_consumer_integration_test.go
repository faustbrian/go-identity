//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	organization "github.com/faustbrian/go-organization"
)

// An organization-owned key issued before a configuration revision migration
// keeps verifying at its retained revision through the organization service
// while the retained lease holds, and only then. An archived organization
// denies it definitely; a disabled retained row and the cutoff answer exactly
// as a withdrawn configuration does; a current-revision organization key
// keeps verifying after the cutoff.
func TestGenuineOrganizationKeyVerifiesAtRetainedRevision(t *testing.T) {
	x := setupOrganizationArchive(t)
	ctx, pool := x.native.ctx, x.native.pool
	record, request := x.issueUsable(t, "retained-org")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := x.primary.VerifyAndConsume(ctx, request); err != nil || out.Result == nil {
		t.Fatal("organization key did not verify before migration", err)
	}
	other := x.createOrganization(t, "retained-archived")
	archived := organizationKeyRequest(t, x, other, "retained-archived-org")

	installRevisionMigration(t, x.native)
	var epochWire string
	if err := pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID).Scan(&epochWire); err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseUint(epochWire, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	config := x.config
	currentSpec := config.Configuration.Spec()
	currentSpec.Revision++
	if config.Configuration, err = apikey.NewConfiguration(currentSpec); err != nil {
		t.Fatal(err)
	}
	retainedSpec := currentSpec
	retainedSpec.Revision, retainedSpec.State = request.ConfigurationRevision, apikey.ConfigurationVerifyOnly
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(8 * time.Second).Truncate(time.Microsecond)
	config.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}
	selected, err := apikeypg.NewOrganizationService(pool, config, x.credentials)
	if err != nil {
		t.Fatal("organization service refused a compatible current plus retained composition", err)
	}
	if err := selected.MigrateConfigurationRevision(ctx, baselineTenant, epoch); err != nil {
		t.Fatal("active-to-retained migration refused", err)
	}

	verify := func(s *apikeypg.Service, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
		r.AttemptID = apikey.VerificationAttemptID(commandID(t))
		return s.VerifyAndConsume(ctx, r)
	}
	out, err := verify(selected, request)
	if err != nil || out.Result == nil || out.Result.Record.ID != record.ID || out.Result.Record.ConfigurationRevision != request.ConfigurationRevision || out.Result.Owner.Spec().Kind != apikey.OwnerOrganization || out.Result.ValidUntil.After(until) {
		t.Fatal("retained organization key did not verify within the lease, or outlived the cutoff", err)
	}
	out, err = verify(x.primary, request)
	assertRetainedUndisclosed(t, "unmigrated organization service", out, err)

	if out, err := verify(selected, archived); err != nil || out.Result == nil {
		t.Fatal("second organization's retained key did not verify before archive", err)
	}
	x.setStateFor(t, other, "archived")
	out, err = verify(selected, archived)
	assertRetainedDenied(t, "archived organization's retained key", out, err)

	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	out, err = verify(selected, request)
	disabledRow, disabledRowReconciled := shapeOf(out, err), reconcileShape(t, ctx, selected, out)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_api_keys.retained_revision SET enabled=true WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	if out, err := verify(selected, request); err != nil || out.Result == nil || out.Result.Record.ID != record.ID {
		t.Fatal("re-enabled retained row did not verify the organization key within the lease", err)
	}

	current := x
	current.primary = selected
	currentRecord, currentRequest := current.issueUsable(t, "current-org")
	if currentRecord.ConfigurationRevision != currentSpec.Revision || currentRecord.Owner.Spec().Kind != apikey.OwnerOrganization {
		t.Fatal("organization issuance used the retained revision")
	}
	if out, err := verify(selected, currentRequest); err != nil || out.Result == nil {
		t.Fatal("current-revision organization key did not verify", err)
	}
	// The withdrawn-configuration answer is the undisclosed reference: a
	// disabled retained row and a revision past its cutoff must be
	// indistinguishable from it on this profile.
	withdrawn, withdrawnReconciled := withdrawnConfigurationShape(t, x, selected, currentRequest)
	if disabledRow != withdrawn || disabledRowReconciled != withdrawnReconciled {
		t.Fatalf("disabled retained row %+v / reconcile %+v is distinguishable from a withdrawn configuration %+v / reconcile %+v", disabledRow, disabledRowReconciled, withdrawn, withdrawnReconciled)
	}

	timer := time.NewTimer(time.Until(until) + 10*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	out, err = verify(selected, request)
	// The primary answer is indistinguishable. Reconciliation keeps one
	// accepted difference: the past-cutoff attempt was never claimed, so it
	// reconciles as a plain denial, while the claimed withdrawn attempt
	// reconciles as its undisclosed answer.
	cutoff, reconciled := shapeOf(out, err), reconcileShape(t, ctx, selected, out)
	if cutoff != withdrawn {
		t.Fatalf("retained key past the cutoff %+v is distinguishable from a withdrawn configuration %+v", cutoff, withdrawn)
	}
	neverClaimed := verificationShape{errType: fmt.Sprintf("%T", apikey.ErrDenied), denied: true}
	if reconciled != neverClaimed || withdrawnReconciled != withdrawn {
		t.Fatalf("reconcile differs beyond the never-claimed limit: past cutoff %+v, withdrawn %+v", reconciled, withdrawnReconciled)
	}
	if out, err := verify(selected, currentRequest); err != nil || out.Result == nil || !out.Result.ValidUntil.After(until) {
		t.Fatal("retained cutoff denied or shortened the current organization key", err)
	}
}

// verificationShape is everything a verification answer discloses: its
// error class, attempt state, outcome and whether it carries a principal,
// quota, claim fingerprint or original scope.
type verificationShape struct {
	errType                    string
	denied, unknown            bool
	state                      apikey.VerificationAttemptState
	outcome                    identity.CommitOutcome
	principal, hasQuota        bool
	fingerprinted, hasOriginal bool
}

func shapeOf(out apikey.AtomicVerificationResult, err error) verificationShape {
	var unknown identity.UnknownCommitError
	var debit apikey.ErrDebitOutcomeUnknown
	return verificationShape{errType: fmt.Sprintf("%T", err), denied: errors.Is(err, apikey.ErrDenied), unknown: errors.As(err, &unknown) || errors.As(err, &debit), state: out.State, outcome: out.Outcome, principal: out.Result != nil, hasQuota: out.Quota != nil, fingerprinted: out.Fingerprint != ([32]byte{}), hasOriginal: out.Original != (identity.RecoveryQuery{})}
}

// reconcileShape reconciles an answered attempt by the scope its answer
// carries; an answer without a fingerprint has nothing to reconcile.
func reconcileShape(t *testing.T, ctx context.Context, s *apikeypg.Service, out apikey.AtomicVerificationResult) verificationShape {
	t.Helper()
	if out.Fingerprint == ([32]byte{}) {
		return verificationShape{errType: "unreconcilable"}
	}
	got, err := s.ReconcileVerifyAndConsume(ctx, apikey.VerificationReconcileQuery{AttemptID: out.AttemptID, TenantID: out.Original.TenantID, Fingerprint: out.Fingerprint, Original: out.Original})
	return shapeOf(got, err)
}

// withdrawnConfigurationShape answers a fresh attempt while the tenant's
// configuration row is disabled, then re-enables it.
func withdrawnConfigurationShape(t *testing.T, x archiveFixture, s *apikeypg.Service, r apikey.AtomicVerificationRequest) (verificationShape, verificationShape) {
	t.Helper()
	ctx, pool := x.native.ctx, x.native.pool
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_api_keys.configurations SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, r.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	r.AttemptID = apikey.VerificationAttemptID(commandID(t))
	out, err := s.VerifyAndConsume(ctx, r)
	reconciled := reconcileShape(t, ctx, s, out)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_api_keys.configurations SET enabled=true WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, r.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	if out.Result != nil || err == nil {
		t.Fatal("a withdrawn configuration verified a key")
	}
	return shapeOf(out, err), reconciled
}

// assertRetainedDenied requires the definite native denial: no principal and
// apikey.ErrDenied, so an unavailable or unknown outcome cannot pass.
func assertRetainedDenied(t *testing.T, name string, out apikey.AtomicVerificationResult, err error) {
	t.Helper()
	if !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatalf("%s: got %T %v, want apikey.ErrDenied without a principal", name, err, err)
	}
}

// assertRetainedUndisclosed requires the undisclosed shape of a withdrawn or
// changed configuration on an unlimited profile: no principal, NotDebited and
// UnknownCommitError for the attempt itself.
func assertRetainedUndisclosed(t *testing.T, name string, out apikey.AtomicVerificationResult, err error) {
	t.Helper()
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID != identity.CommandID(out.AttemptID) || out.Result != nil || out.State != apikey.VerificationAttemptNotDebited || out.Outcome != identity.CommitOutcomeUnknown {
		t.Fatalf("%s: got %T %v state %v, want the undisclosed UnknownCommitError shape", name, err, err, out.State)
	}
}

// organizationKeyRequest issues a usable key owned by org through x.primary.
func organizationKeyRequest(t *testing.T, x archiveFixture, org organization.ID, label string) apikey.AtomicVerificationRequest {
	t.Helper()
	key, _ := identity.NewIdempotencyKey([]byte("org-retained-" + label))
	issued, err := x.primary.CreateOrganization(x.native.ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: x.native.caller, IdempotencyKey: key, Name: label, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.21"}, OrganizationID: apikey.OrganizationID(org)})
	if err != nil {
		t.Fatal("organization key issuance", label, err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("issued organization key metadata absent")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	return apikey.AtomicVerificationRequest{TenantID: baselineTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
}
