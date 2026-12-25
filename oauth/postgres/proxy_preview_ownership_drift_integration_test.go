//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// proxyPreviewDriftComment keeps a binding comment's marker and replaces its
// expression digest, as a PostgreSQL major upgrade that prints the expression
// differently would make it stale.
func proxyPreviewDriftComment(t *testing.T, ctx context.Context, db *pgx.Conn, name, marker string) {
	t.Helper()
	if _, err := db.Exec(ctx, `COMMENT ON CONSTRAINT `+name+` ON oauth_rp.proxy_preview_bindings IS '`+marker+`0123456789abcdef0123456789abcdef'`); err != nil {
		t.Fatal(err)
	}
}

// TestProxyPreviewClockLeadOwnershipSurvivesPrintingDrift interrupts the
// clock lead after expand, makes the binding's digest stale, and requires
// every stage to rerun and finish.
func TestProxyPreviewClockLeadOwnershipSurvivesPrintingDrift(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ctx, db := proxyPreviewLeadRetirementBase(t, issued)
	lead := proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102})
	proxyPreviewApply(t, ctx, db, lead[:1])
	proxyPreviewDriftComment(t, ctx, db, proxyPreviewClockLeadShape, proxyPreviewClockLeadMarker)
	for _, stage := range lead {
		proxyPreviewApply(t, ctx, db, []migrations.Migration{stage, stage})
	}
	checks := proxyPreviewChecks(t, ctx, db)
	if _, base := checks[proxyPreviewBaseShape]; base || !strings.HasPrefix(checks[proxyPreviewClockLeadShape], "true ") {
		t.Fatal("clock lead did not finish after the digest went stale", checks)
	}
}

// TestProxyPreviewLeadRetirementOwnershipSurvivesPrintingDrift makes the
// accepted clock-lead predecessor's digest stale, then the lead retirement's
// own temporary check's digest after expand, and requires every stage to run.
func TestProxyPreviewLeadRetirementOwnershipSurvivesPrintingDrift(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ctx, db := proxyPreviewLeadRetirementBase(t, issued)
	proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102}))
	proxyPreviewDriftComment(t, ctx, db, proxyPreviewClockLeadShape, proxyPreviewClockLeadMarker)
	retirement := proxyPreviewLoad(t, ctx, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 105})
	proxyPreviewApply(t, ctx, db, retirement[:1])
	proxyPreviewDriftComment(t, ctx, db, proxyPreviewLeadRetirementShape, proxyPreviewLeadRetirementMarker)
	for _, stage := range retirement {
		proxyPreviewApply(t, ctx, db, []migrations.Migration{stage, stage})
	}
	proxyPreviewAssertLeadRetirement(t, ctx, db, issued)
}
