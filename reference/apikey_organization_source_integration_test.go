//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

// Reuse the genuine organization journey's still-current independent manager;
// the creator has already lost membership. Only the existing legacy profile is
// additionally selected; no source-specific policy, store or credential exists.
func proveReferenceLegacyOrganizationSource(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, orgID organization.ID, manager apikey.Authentication, owner apikey.Owner) {
	t.Helper()
	const keyID apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAZ"
	spec := c.APIKey.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State, spec.AllowLegacyNoExpiry = "reference-legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly, true
	legacy, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	selected := *c.APIKey
	selected.LegacyConfiguration = legacy
	selected.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != keyID {
			return apikey.ErrInvalid
		}
		return nil
	}
	c.APIKey, c.HTTPAPIKey = &selected, nil
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	request.CommandID = "migration_legacy_org_source_0001"
	request.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("reference-legacy-organization-source-migration"))
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("legacy organization source selected migration", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if owner.Spec().OrganizationID != apikey.OrganizationID(orgID) {
		t.Fatal("verified owner differs from selected organization")
	}
	bare := "reference-existing-org-" + string(commandIDForReference(t))
	digest, _ := apikey.NewLegacyDigest(sha256.Sum256([]byte(bare)))
	key, _ := identity.NewIdempotencyKey([]byte("reference-legacy-organization-source-import"))
	imported := apikey.ImportRequest{Authentication: manager, IdempotencyKey: key, Record: apikey.Record{ID: keyID, Owner: owner, Version: 3, AuthorityVersion: 2, RootID: keyID, RootVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond), Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}, Digest: digest, SourceID: "reference-import-source", SourceVersion: 7, Network: "127.0.0.1"}
	if out, err := keys.Import(ctx, imported); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("Reference digest-only organization import", err)
	}
	secret, _ := apikey.ParseLegacySecret(bare)
	verified, err := keys.VerifyAndConsume(ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: manager.TenantID, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, LegacySecret: secret, RequiredPermissions: []string{"invoice.read"}})
	if err != nil || verified.Result == nil {
		t.Fatal("Reference unchanged legacy organization verifier", err)
	}
	binding, err := apikey.NewOrganizationSourceAuthorityBinding(*verified.Result, legacy, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	observed, err := keys.ObserveOrganizationSourceAuthority(ctx, binding)
	if err != nil || observed.Validate(binding, legacy, time.Now().UTC()) != nil || observed.Owner != owner || !observed.Record.ExpiresAt.IsZero() || observed.Owner.Spec().UserID != "" {
		t.Fatal("Reference source lost independent organization owner", err)
	}
	revoke, _ := identity.NewIdempotencyKey([]byte("reference-legacy-organization-source-revoke"))
	if out, err := keys.Revoke(ctx, apikey.Revocation{Authentication: manager, KeyID: keyID, ExpectedVersion: 3, IdempotencyKey: revoke, Network: "127.0.0.1"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("Reference source revoke", err)
	}
	if out, err := keys.ObserveOrganizationSourceAuthority(ctx, binding); err == nil || out.Record.ID != "" {
		t.Fatal("Reference revoked root remained current")
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := keys.ObserveOrganizationSourceAuthority(ctx, binding); err == nil || out.Record.ID != "" {
		t.Fatal("closed Reference graph retained source access")
	}
}
