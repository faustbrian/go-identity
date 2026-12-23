package postgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestRiskGlobalConsumerSQLSelectsOnlyIdentityRisk(t *testing.T) {
	// The standalone lock must keep the proxy lock's source predicates.
	for _, predicate := range []string{"c.generation=1", "c.state='pending'", "g.version>=c.after_version", "j.state='committed'", "FOR UPDATE OF m FOR SHARE OF g"} {
		if !strings.Contains(lockRiskGlobalConsumerSQL, predicate) || !strings.Contains(lockOAuthProxyGlobalConsumerSQL, predicate) {
			t.Fatal("risk global consumer lock diverged from the proxy source predicates", predicate)
		}
	}
	if !strings.Contains(lockRiskGlobalConsumerSQL, "m.consumer_id='identity/risk'") || strings.Contains(lockRiskGlobalConsumerSQL, "identity/oauth/proxy") ||
		strings.Contains(lockRiskGlobalConsumerSQL, "drain_after") || !strings.Contains(lockRiskGlobalConsumerSQL, "authority.global_compromised.v1") {
		t.Fatal("risk global consumer lock does not select exactly the identity/risk consumer of a compromise")
	}
}

func TestRiskGlobalConsumerMigrationReplacesShapeThenValidates(t *testing.T) {
	h, err := (RiskGlobalConsumerMigrationSource{Version: 17}).Load(context.Background())
	if err != nil || len(h) != 2 || h[0].Version() != 17 || h[1].Version() != 18 ||
		!strings.Contains(h[0].UpSQL(), "DROP CONSTRAINT global_consumer_ack_shape,") || !strings.Contains(h[0].UpSQL(), "NOT VALID") ||
		!strings.Contains(h[1].UpSQL(), "VALIDATE CONSTRAINT global_consumer_ack_shape_v2") || h[0].DownSQL() != "" {
		t.Fatal("risk global consumer migration is not a NOT VALID replacement followed by validation", err)
	}
	for _, version := range []migrations.Version{0, ^migrations.Version(0)} {
		if h, err := (RiskGlobalConsumerMigrationSource{Version: version}).Load(context.Background()); err == nil || h != nil {
			t.Fatal("invalid allocation accepted", version)
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if h, err := (RiskGlobalConsumerMigrationSource{Version: 17}).Load(nil); err == nil || h != nil {
		t.Fatal("nil context accepted")
	}
}

func TestRiskGlobalLogoutConsumerSQLDiffersOnlyInEvent(t *testing.T) {
	if strings.Replace(lockRiskGlobalLogoutConsumerSQL, "authority.global_logged_out.v1", "authority.global_compromised.v1", 1) != lockRiskGlobalConsumerSQL {
		t.Fatal("logout consumer lock diverged from the compromise lock beyond its event")
	}
}
