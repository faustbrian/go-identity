package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestProxyPreviewExpiryMigrationIsGuardedAndForwardOnly(t *testing.T) {
	for name, source := range map[string]ProxyPreviewExpiryMigrationSource{
		"schema":   {Schema: "bad schema", Version: 1},
		"version":  {Schema: "oauth_rp"},
		"overflow": {Schema: "oauth_rp", Version: migrations.Version(math.MaxInt64) - 1},
	} {
		if history, err := source.Load(context.Background()); !errors.As(err, new(identity.InvalidInputError)) || history != nil {
			t.Fatal(name, "invalid allocation returned history", err)
		}
	}
	history, err := (ProxyPreviewExpiryMigrationSource{Schema: "oauth_rp", Version: 7}).Load(context.Background())
	if err != nil || len(history) != 3 {
		t.Fatal("expiry is not three stages", err)
	}
	for i, m := range history {
		sql := m.UpSQL()
		if m.Version() != migrations.Version(7+i) || m.DownSQL() != "" || !strings.Contains(sql, "lock_timeout") || !strings.Contains(sql, "55000") {
			t.Fatal("stage is not a guarded forward-only step", m.Name())
		}
	}
	if !strings.Contains(history[0].UpSQL(), "NOT VALID") || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(history[2].UpSQL(), ProxyPreviewExpiryMarker) {
		t.Fatal("stages are not expand NOT VALID, validate, then cutover with the expiry marker")
	}
}

func TestProxyPreviewExpiryCursorRoundTripsOnlyItsOwnEncoding(t *testing.T) {
	position := proxyPreviewExpiryPosition{expires: time.Date(2026, 11, 27, 12, 3, 0, 0, time.UTC), tenant: "tenant-a", flow: "AgICAgICAgICAgICAgICAg"}
	got, err := parseProxyPreviewExpiryCursor(position.cursor())
	if err != nil || got != position {
		t.Fatal("cursor did not round-trip", err)
	}
	if start, err := parseProxyPreviewExpiryCursor(""); err != nil || !start.expires.Equal(time.Unix(0, 0)) {
		t.Fatal("empty cursor is not the start", err)
	}
	for _, cursor := range []string{"expires=x&flow=y&tenant=z", position.cursor() + "&extra=1", strings.Repeat("a", 1025), "tenant=tenant-a&flow=AgICAgICAgICAgICAgICAg&expires=2026-11-27T12%3A03%3A00Z"} {
		if _, err := parseProxyPreviewExpiryCursor(cursor); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("a foreign cursor was accepted", cursor)
		}
	}
	var none *ProxyPreviewService
	if _, _, err := none.EraseExpiredBindings(context.Background(), 1, ""); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("an unconfigured sweep ran", err)
	}
}
