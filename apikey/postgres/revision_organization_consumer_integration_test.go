//go:build integration

package postgres_test

import (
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
// while the retained lease holds, and only then. A disabled retained row, an
// archived organization and the cutoff each deny it; a current-revision
// organization key keeps verifying after the cutoff.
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
	if out, err := verify(x.primary, request); err == nil || out.Result != nil {
		t.Fatal("unmigrated organization service still verified after migration")
	}

	if out, err := verify(selected, archived); err != nil || out.Result == nil {
		t.Fatal("second organization's retained key did not verify before archive", err)
	}
	x.setStateFor(t, other, "archived")
	if out, err := verify(selected, archived); err == nil || out.Result != nil {
		t.Fatal("archived organization's retained key verified")
	}

	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	if out, err := verify(selected, request); err == nil || out.Result != nil {
		t.Fatal("disabled retained row verified an organization key")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_api_keys.retained_revision SET enabled=true WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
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

	timer := time.NewTimer(time.Until(until) + 10*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	if out, err := verify(selected, request); err == nil || out.Result != nil {
		t.Fatal("retained organization key verified after the cutoff")
	}
	if out, err := verify(selected, currentRequest); err != nil || out.Result == nil || !out.Result.ValidUntil.After(until) {
		t.Fatal("retained cutoff denied or shortened the current organization key", err)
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
