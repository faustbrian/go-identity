//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// oauthClockSkews are the application clock offsets from PostgreSQL that
// every skew test runs. Two seconds is far beyond any loopback offset or
// runner delay while staying well inside identity.MaximumStampLead, so a
// reverted site fails.
var oauthClockSkews = []struct {
	name   string
	offset time.Duration
}{
	{"database trails the application by 2s", 2 * time.Second},
	{"database leads the application by 2s", -2 * time.Second},
	{"database trails the application by 100ms", 100 * time.Millisecond},
	{"database leads the application by 100ms", -100 * time.Millisecond},
}

// TestOAuthReauthenticationConsumptionAcrossClocks consumes a proof whose
// IssuedAt, the provider's authentication time admitted on the application
// clock, leads or trails database time. Within identity.MaximumStampLead it
// is consumed; beyond it the consumption is refused.
func TestOAuthReauthenticationConsumptionAcrossClocks(t *testing.T) {
	cases := []struct {
		name     string
		lead     time.Duration
		consumed bool
	}{
		{"beyond the maximum stamp lead", identity.MaximumStampLead + 3*time.Second, false},
	}
	for _, skew := range oauthClockSkews {
		cases = append(cases, struct {
			name     string
			lead     time.Duration
			consumed bool
		}{skew.name, skew.offset, true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db, record, binding := oauthConsumptionDatabaseIssued(t, true, oauthConsumptionOrigin(), tc.lead)
			tx := oauthConsumptionBegin(t, ctx, db)
			defer func() { _ = tx.Rollback(ctx) }()
			err := consumeOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", binding, record, time.Minute)
			if tc.consumed && err != nil {
				t.Fatal("a proof within the maximum stamp lead was refused", tc.lead, err)
			}
			if !tc.consumed && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("a proof beyond the maximum stamp lead was consumed", tc.lead, err)
			}
		})
	}
}
