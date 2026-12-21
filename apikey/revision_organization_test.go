package apikey_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

func TestRetainedRevisionBoundsOrganizationSourceObservation(t *testing.T) {
	for _, state := range []apikey.ConfigurationState{apikey.ConfigurationVerifyOnly, apikey.ConfigurationDeprecated} {
		t.Run(map[apikey.ConfigurationState]string{apikey.ConfigurationVerifyOnly: "verify-only", apikey.ConfigurationDeprecated: "deprecated"}[state], func(t *testing.T) {
			policy, _, _, record, authority, deadline := selectedRevision(t, state)
			selected, err := policy.ResolveVerification(record.ConfigurationID, record.ConfigurationRevision, authority.VerifiedAt)
			if err != nil {
				t.Fatal(err)
			}
			owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerOrganization, OrganizationID: "organization-a", Version: 2})
			if err != nil {
				t.Fatal(err)
			}
			record.Owner = owner
			verified := apikey.VerificationResult{Record: record, Owner: owner, Grant: slices.Clone(record.Grant), PolicyVersion: authority.PolicyVersion, ConfigurationAuthority: authority.ConfigurationAuthority, ReadStartedAt: authority.ReadStartedAt, VerifiedAt: authority.VerifiedAt, ValidUntil: deadline}
			binding, err := apikey.NewOrganizationSourceAuthorityBinding(verified, selected, authority.VerifiedAt)
			if err != nil {
				t.Fatal("bounded retained organization source could not bind", err)
			}
			observed := apikey.OrganizationSourceAuthorityObservation{
				Binding: binding, Record: record, Owner: owner, Grant: slices.Clone(record.Grant), PolicyVersion: authority.PolicyVersion,
				ConfigurationAuthority: authority.ConfigurationAuthority, GlobalVersion: 1, TenantVersion: 1,
				OrganizationVersion: 3, OrganizationCredentialVersion: 2,
				ReadStartedAt: authority.ReadStartedAt, VerifiedAt: authority.VerifiedAt, ValidUntil: deadline,
				OrganizationReadStartedAt: authority.ReadStartedAt, OrganizationVerifiedAt: authority.VerifiedAt, OrganizationValidUntil: authority.ValidUntil,
			}
			if err := observed.Validate(binding, selected, authority.VerifiedAt); err != nil {
				t.Fatal("clipped organization source rejected before cutoff", err)
			}
			overlong := observed
			overlong.ValidUntil = authority.ValidUntil
			if err := overlong.Validate(binding, selected, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
				t.Error("organization source claimed validity beyond original migration cutoff", err)
			}
			// These are genuinely later primary and organization observations, not
			// a replay with expired source timestamps. Neither can renew the private
			// absolute configuration deadline carried by the resolved revision.
			fresh := observed
			fresh.ReadStartedAt = deadline.Add(time.Second)
			fresh.VerifiedAt, fresh.ValidUntil = fresh.ReadStartedAt.Add(time.Millisecond), fresh.ReadStartedAt.Add(10*time.Second)
			fresh.OrganizationReadStartedAt = fresh.ReadStartedAt
			fresh.OrganizationVerifiedAt, fresh.OrganizationValidUntil = fresh.VerifiedAt, fresh.ValidUntil
			if err := fresh.Validate(binding, selected, fresh.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
				t.Error("fresh organization observation bridged expired retained revision", err)
			}
		})
	}
}
