package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestProxyPreviewAnonymizationMigrationIsGuardedAndForwardOnly(t *testing.T) {
	for _, bad := range []ProxyPreviewAnonymizationMigrationSource{{}, {Schema: "oauth_rp"}, {Schema: "identity", Version: 1}, {Schema: "Bad", Version: 1}} {
		if _, err := bad.Load(t.Context()); err == nil {
			t.Fatal("invalid source loaded", bad)
		}
	}
	steps, err := ProxyPreviewAnonymizationMigrationSource{Schema: "oauth_rp", Version: 7}.Load(t.Context())
	if err != nil || len(steps) != 1 || steps[0].Version() != migrations.Version(7) || steps[0].DownSQL() != "" {
		t.Fatal("unexpected history", err)
	}
	if strings.Contains(steps[0].UpSQL(), "proxy_preview_account_associations") {
		t.Fatal("the acknowledgement table must not require association retention")
	}
	for _, want := range []string{`"oauth_rp".proxy_preview_bindings`, "identity.user_anonymize_consumers",
		`"oauth_rp".proxy_user_anonymize_acknowledgements`, "consumer_id='identity/oauth/proxy'", "BEFORE UPDATE OR DELETE"} {
		if !strings.Contains(steps[0].UpSQL(), want) {
			t.Fatal("migration lacks", want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (ProxyPreviewAnonymizationMigrationSource{Schema: "oauth_rp", Version: 7}).Load(ctx); err == nil {
		t.Fatal("a cancelled load succeeded")
	}
}

func TestProxyPreviewAnonymizationRefusesUnconfiguredUse(t *testing.T) {
	if got, err := NewProxyPreviewAnonymization(nil, UserAnonymizationConfig{}); err == nil || got != nil {
		t.Fatal("missing configuration must fail before IO")
	}
	if got, err := NewProxyPreviewAnonymizationNotApplicable(nil, UserAnonymizationConfig{}); err == nil || got != nil {
		t.Fatal("missing not-applicable configuration must fail before IO")
	}
	var s *ProxyPreviewAnonymization
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: cascade, Generation: 1}
	if _, err := s.Complete(t.Context(), scope); err == nil {
		t.Fatal("a nil consumer completed")
	}
	if _, err := s.Status(t.Context(), scope); err == nil {
		t.Fatal("a nil consumer reported status")
	}
	if got := fmt.Sprint(&ProxyPreviewAnonymization{}); got != "oauth.postgres.ProxyPreviewAnonymization(redacted)" {
		t.Fatal("formatting exposed the consumer", got)
	}
}
