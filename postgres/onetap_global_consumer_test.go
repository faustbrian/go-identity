package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestOneTapGlobalConsumerSQLSelectsOnlyItsConsumerAndEvent(t *testing.T) {
	for _, query := range []string{lockOneTapGlobalConsumerSQL, lockOneTapGlobalLogoutConsumerSQL} {
		if !strings.Contains(query, "m.consumer_id='identity/oauth/onetap'") || strings.Contains(query, "identity/risk") {
			t.Fatal("One Tap consumer lock does not select exactly identity/oauth/onetap")
		}
	}
	if strings.Replace(lockOneTapGlobalConsumerSQL, "identity/oauth/onetap", "identity/risk", 1) != lockRiskGlobalConsumerSQL ||
		strings.Replace(lockOneTapGlobalLogoutConsumerSQL, "identity/oauth/onetap", "identity/risk", 1) != lockRiskGlobalLogoutConsumerSQL {
		t.Fatal("One Tap consumer lock diverged from the risk consumer beyond its consumer")
	}
}

func TestOneTapGlobalConsumerMigrationKeepsEarlierArms(t *testing.T) {
	h, err := (OneTapGlobalConsumerMigrationSource{Version: 19}).Load(context.Background())
	if err != nil || len(h) != 2 || h[0].Version() != 19 || h[1].Version() != 20 || h[0].DownSQL() != "" ||
		!strings.Contains(h[0].UpSQL(), "DROP CONSTRAINT global_consumer_ack_shape_v2,") || !strings.Contains(h[0].UpSQL(), "NOT VALID") ||
		!strings.Contains(h[1].UpSQL(), "VALIDATE CONSTRAINT global_consumer_ack_shape_v3") {
		t.Fatal("One Tap consumer migration is not a NOT VALID replacement followed by validation", err)
	}
	risk, err := (RiskGlobalConsumerMigrationSource{Version: 17}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Every arm of the risk shape survives verbatim in the new shape.
	riskShape := risk[0].UpSQL()[strings.Index(risk[0].UpSQL(), "CHECK(")+len("CHECK(") : strings.LastIndex(risk[0].UpSQL(), ") NOT VALID")]
	if !strings.Contains(h[0].UpSQL(), riskShape) {
		t.Fatal("the One Tap shape changed an earlier consumer's arm")
	}
	if h, err := (OneTapGlobalConsumerMigrationSource{}).Load(context.Background()); err == nil || h != nil {
		t.Fatal("a zero version was accepted")
	}
}
