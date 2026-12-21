//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	organization "github.com/faustbrian/go-organization"
)

func TestNativeLegacyOrganizationSourceUsesImportedRootInActualWork(t *testing.T) {
	for _, noExpiry := range []bool{false, true} {
		t.Run(map[bool]string{false: "finite", true: "no-expiry"}[noExpiry], func(t *testing.T) {
			f := authenticatedOrganizationSource(t)
			_, repository, config := organizationKeyOwners(t, f.native, f.id)
			spec := config.LegacyConfiguration.Spec()
			spec.AllowLegacyNoExpiry = noExpiry
			legacy, err := apikey.NewConfiguration(spec)
			if err != nil {
				t.Fatal(err)
			}
			config.LegacyConfiguration = legacy
			service, err := apikeypg.NewOrganizationService(f.native.pool, config, repository.CredentialAuthority())
			if err != nil {
				t.Fatal(err)
			}
			if err := service.InitializeLegacyConfiguration(f.native.ctx, baselineTenant); err != nil {
				t.Fatal(err)
			}
			const keyID apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAZ"
			bare := "unchanged-organization-legacy-" + string(commandID(t))
			digest, _ := apikey.NewLegacyDigest(sha256.Sum256([]byte(bare)))
			expires := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
			if noExpiry {
				expires = time.Time{}
			}
			key, _ := identity.NewIdempotencyKey([]byte("legacy-organization-source-import"))
			r := apikey.ImportRequest{Authentication: f.native.caller, IdempotencyKey: key, Record: apikey.Record{ID: keyID, Owner: f.binding.Owner, Version: 3, AuthorityVersion: 2, RootID: keyID, RootVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond), ExpiresAt: expires, Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}, Digest: digest, SourceID: "authenticated-source", SourceVersion: 7, Network: "192.0.2.21"}
			for range 2 {
				if out, err := service.Import(f.native.ctx, r); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("actual digest-only import/retry", err)
				}
			}
			secret, _ := apikey.ParseLegacySecret(bare)
			verified, err := service.VerifyAndConsume(f.native.ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, LegacySecret: secret, RequiredPermissions: []string{"invoice.read"}})
			if err != nil || verified.Result == nil {
				t.Fatal("actual legacy organization verification", err)
			}
			b, err := apikey.NewOrganizationSourceAuthorityBinding(*verified.Result, legacy, time.Now().UTC())
			if err != nil {
				t.Fatal("verified legacy organization source binding", err)
			}
			observed, err := service.ObserveOrganizationSourceAuthority(f.native.ctx, b)
			if err != nil || observed.Owner != r.Record.Owner || !observed.Record.ExpiresAt.Equal(expires) || !slices.Equal(observed.Grant, r.Record.Grant) {
				t.Fatal("legacy organization source lost root or restrictions", err)
			}
			scope := identity.CommandBinding{TenantID: baselineTenant, ActorKind: authorization.SubjectAPIKey, ActorID: identity.ActorID(keyID)}
			participant := &sourceFenceConsumer{service: service, organization: &observed}
			coordinator, work, command, _ := prepareSourceFenceParticipant(t, f.native, participant, scope, sourceFenceScopeProbePolicy{}, b.KeyID, b.AuthorityVersion, observed.ValidUntil)
			result, err := coordinator.ApplyFeature(f.native.ctx, work, command)
			if err != nil {
				t.Fatal("legacy organization source cannot fence actual Work", err)
			}
			if out, err := coordinator.Commit(work, result); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("legacy source final commit", err)
			}
			wrongRevision := b
			wrongRevision.ConfigurationRevision++
			if out, err := service.ObserveOrganizationSourceAuthority(f.native.ctx, wrongRevision); err == nil || out.Owner.Validate() == nil {
				t.Fatal("unselected legacy configuration revision was admitted")
			}
			remove, err := f.owner.PrepareRemoveMember(f.native.ctx, organization.MemberRequest{Authentication: organization.Authentication{TenantID: f.manager.TenantID, Bearer: f.manager.Bearer}, CommandID: commandID(t), OrganizationID: f.id, UserID: f.native.user, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "legacy-source-remove-creator"}, "192.0.2.22")
			if err != nil {
				t.Fatal("prepare actual creator removal", err)
			}
			if out, err := f.owner.Execute(f.native.ctx, remove); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("actual creator removal", err)
			}
			if out, err := service.ObserveOrganizationSourceAuthority(f.native.ctx, b); err != nil || out.Owner != b.Owner {
				t.Fatal("creator removal revoked independent legacy organization source", err)
			}
			revokeID, _ := identity.NewIdempotencyKey([]byte("legacy-organization-source-revoke"))
			revocation := apikey.Revocation{Authentication: f.native.caller, KeyID: keyID, ExpectedVersion: r.Record.Version, IdempotencyKey: revokeID, Network: "192.0.2.21"}
			if out, err := service.Revoke(f.native.ctx, revocation); err == nil || out.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("removed creator retained legacy management")
			}
			revocation.Authentication = f.manager
			if out, err := service.Revoke(f.native.ctx, revocation); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("actual legacy source revocation", err)
			}
			if out, err := service.ObserveOrganizationSourceAuthority(f.native.ctx, b); err == nil || out.Owner.Validate() == nil {
				t.Fatal("revoked legacy root remained observable")
			}
		})
	}
}
