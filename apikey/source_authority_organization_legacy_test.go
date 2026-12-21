package apikey_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

func TestLegacyOrganizationSourcePreservesExpiryAndCurrentAuthority(t *testing.T) {
	for _, noExpiry := range []bool{false, true} {
		t.Run(map[bool]string{false: "finite", true: "no-expiry"}[noExpiry], func(t *testing.T) {
			spec := configuration(t).Spec()
			spec.ID, spec.Algorithm, spec.State = "legacy-organization", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
			spec.AllowLegacyNoExpiry = noExpiry
			c, err := apikey.NewConfiguration(spec)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
			owner, _ := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerOrganization, OrganizationID: "organization-a", Version: 2})
			expires := now.Add(time.Hour)
			if noExpiry {
				expires = time.Time{}
			}
			r := apikey.Record{ID: "historical-key", Owner: owner, Version: 3, AuthorityVersion: 2, RootID: "historical-key", RootVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: now.Add(-time.Hour), ExpiresAt: expires, Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
			verified := apikey.VerificationResult{Record: r, Owner: owner, Grant: []string{"invoice.read"}, PolicyVersion: 4, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: "tenant-a", ConfigurationID: spec.ID, Version: 7}, ReadStartedAt: now, VerifiedAt: now.Add(time.Millisecond), ValidUntil: now.Add(10 * time.Second)}
			b, err := apikey.NewOrganizationSourceAuthorityBinding(verified, c, now.Add(time.Second))
			if err != nil {
				t.Fatal("verified legacy organization key cannot supply source binding", err)
			}
			if b.Owner != owner || b.KeyID != r.ID || !b.ExpiresAt.Equal(expires) || c.AllowsIssuance() {
				t.Fatal("source profile changed historical ownership, expiry or issuance")
			}
			current := apikey.OrganizationSourceAuthorityObservation{Binding: b, Record: r, Owner: owner, Grant: []string{"invoice.read"}, PolicyVersion: 4, ConfigurationAuthority: b.ConfigurationAuthority, GlobalVersion: 1, TenantVersion: 1, OrganizationVersion: 3, OrganizationCredentialVersion: 2, ReadStartedAt: now, VerifiedAt: now.Add(time.Millisecond), ValidUntil: now.Add(10 * time.Second), OrganizationReadStartedAt: now, OrganizationVerifiedAt: now.Add(time.Millisecond), OrganizationValidUntil: now.Add(10 * time.Second)}
			if err := current.Validate(b, c, now.Add(time.Second)); err != nil {
				t.Fatal("current legacy organization source denied", err)
			}
			for _, change := range []func(*apikey.OrganizationSourceAuthorityObservation){
				func(o *apikey.OrganizationSourceAuthorityObservation) { o.OrganizationCredentialVersion++ },
				func(o *apikey.OrganizationSourceAuthorityObservation) { o.Grant = []string{"invoice.write"} },
				func(o *apikey.OrganizationSourceAuthorityObservation) { o.Record.Status = apikey.KeyRevoked },
				func(o *apikey.OrganizationSourceAuthorityObservation) { o.ValidUntil = now.Add(21 * time.Second) },
			} {
				invalid := current
				change(&invalid)
				if invalid.Validate(b, c, now.Add(time.Second)) == nil {
					t.Fatal("withdrawn or expanded source authority admitted")
				}
			}
			if current.Validate(b, c, current.ValidUntil) == nil {
				t.Fatal("source copy renewed freshness")
			}
			if _, err := apikey.NewSourceAuthorityBinding(verified, c, now.Add(time.Second)); err == nil {
				t.Fatal("organization source became a USER")
			}
			if noExpiry {
				spec.AllowLegacyNoExpiry = false
				finite, _ := apikey.NewConfiguration(spec)
				if b.Validate(finite) == nil {
					t.Fatal("unselected absent-expiry profile admitted")
				}
			}
		})
	}
}
