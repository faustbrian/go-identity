//go:build integration

package magiclinkpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// testMagicLinkFlowAcrossClocks stamps the browser flow as an application
// clock ahead of or behind PostgreSQL would, and admits it on database time
// through the configured request service. Within identity.MaximumStampLead
// both directions are admitted; beyond it the flow is refused, and the flow's
// expiry is still decided on database time.
func testMagicLinkFlowAcrossClocks(t *testing.T, ctx context.Context, pool *database.Pool, service *RequestService, r magiclink.RequestRequest, flowKey session.DigestKey, original session.PreAuthBinding, token session.Token) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		ahead    time.Duration
		admitted bool
	}{
		{"application 2s ahead", 2 * time.Second, true},
		{"application 100ms behind", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var now time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			binding := original
			binding.IssuedAt = now.Add(tc.ahead).UTC().Truncate(time.Microsecond)
			binding.ExpiresAt = binding.IssuedAt.Add(5 * time.Minute)
			digest, err := token.PreAuthDigest(flowKey, binding)
			if err != nil {
				t.Fatal(err)
			}
			flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
			if err != nil {
				t.Fatal(err)
			}
			err = service.admitFlowAcross(r, flow, now)
			if tc.admitted && err != nil {
				t.Fatal("flow within the maximum stamp lead was refused", tc.ahead, err)
			}
			if !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("flow beyond the maximum stamp lead was not refused", tc.ahead, err)
			}
			if service.admitFlowAcross(r, flow, binding.ExpiresAt) == nil {
				t.Fatal("expired flow admitted on database time")
			}
		})
	}
}
