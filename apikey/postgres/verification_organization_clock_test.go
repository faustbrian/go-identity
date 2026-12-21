package postgres

import (
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
)

func TestOrganizationVerificationOwnerPreservesAheadOriginalClock(t *testing.T) {
	_, c, record := organizationVerificationFixture(t)
	dbNow := record.CreatedAt.Add(time.Second)
	// Like ObserveCredentialAuthority, this owner supplies application-clock
	// timestamps, not the enclosing verification's primary-database clock.
	observed := organization.CredentialAuthorityObservation{TenantID: record.Owner.Spec().TenantID, OrganizationID: organization.ID(record.Owner.Spec().OrganizationID), Version: 11, CredentialVersion: record.Owner.Version(), ReadStartedAt: dbNow, VerifiedAt: dbNow.Add(500 * time.Microsecond), ValidUntil: dbNow.Add(19 * time.Second)}
	query := organization.CredentialAuthorityQuery{TenantID: observed.TenantID, OrganizationID: observed.OrganizationID}
	if err := observed.Validate(query, observed.VerifiedAt); err != nil {
		t.Fatal("actual owner clock projection invalid", err)
	}
	x := verificationSnapshot{Started: dbNow, Verified: dbNow, Until: dbNow.Add(18 * time.Second), Organization: &observed}
	if _, err := x.owner(record, c); err != nil {
		t.Fatal("valid owner snapshot rejected solely by application clock ahead of DB clock", err)
	}
	if *x.Organization != observed {
		t.Fatal("owner projection timestamps changed")
	}
	for _, test := range []struct {
		name   string
		change func(*organization.CredentialAuthorityObservation)
	}{
		{"beyond-budget", func(o *organization.CredentialAuthorityObservation) {
			o.VerifiedAt = dbNow.Add(c.Spec().ClockUncertainty + time.Nanosecond)
		}},
		{"expired", func(o *organization.CredentialAuthorityObservation) {
			o.ReadStartedAt = dbNow.Add(-time.Second)
			o.VerifiedAt = o.ReadStartedAt
			o.ValidUntil = dbNow
		}},
		{"lost-deadline", func(o *organization.CredentialAuthorityObservation) { o.ValidUntil = x.Until.Add(-time.Microsecond) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := observed
			test.change(&invalid)
			bad := x
			bad.Organization = &invalid
			if _, err := bad.owner(record, c); err == nil {
				t.Fatal("invalid original owner freshness admitted")
			}
		})
	}
}
