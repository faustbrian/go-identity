package postgres

import (
	"context"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestCaptchaSiteProvisioningIsExplicitAndForwardOnly(t *testing.T) {
	for _, source := range []migrations.Source{CaptchaSiteAuthorityMigrationSource{Schema: "risk_store", Version: 90}, CaptchaSiteProvisioningSource{Config: siteAuthorityConfig(), Version: 91}} {
		ms, err := source.Load(context.Background())
		if err != nil || len(ms) != 1 || ms[0].DownSQL() != "" {
			t.Fatal("explicit forward source missing", err)
		}
	}
	bad := siteAuthorityConfig()
	bad.SiteID = "not-canonical"
	if _, err := (CaptchaSiteProvisioningSource{Config: bad, Version: 91}).Load(context.Background()); err == nil {
		t.Fatal("fabricated site provisioned")
	}
}
