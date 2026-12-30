package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Each migration source loads only with a context, a valid schema and a
// version from 1 to its maximum, refusing each missing input on its own.
func TestMigrationSourceGuards(t *testing.T) {
	limit := migrations.Version(math.MaxInt64)
	for name, tc := range map[string]struct {
		source  func(schema string, version migrations.Version) migrations.Source
		maximum migrations.Version
	}{
		"captcha secret": {func(s string, v migrations.Version) migrations.Source {
			return CaptchaSiteSecretMigrationSource{Schema: s, Version: v}
		}, limit},
		"captcha scope": {func(s string, v migrations.Version) migrations.Source {
			return CaptchaScopeMigrationSource{Schema: s, Version: v}
		}, limit},
		"email change counter": {func(s string, v migrations.Version) migrations.Source {
			return EmailChangeCounterMigrationSource{Schema: s, Version: v}
		}, limit},
		"HIBP configuration": {func(s string, v migrations.Version) migrations.Source {
			return HIBPConfigurationMigrationSource{Schema: s, Version: v}
		}, limit - 3},
		"HIBP cache reset": {func(s string, v migrations.Version) migrations.Source {
			return HIBPCacheResetMigrationSource{Schema: s, Version: v}
		}, limit},
		"captcha site authority": {func(s string, v migrations.Version) migrations.Source {
			return CaptchaSiteAuthorityMigrationSource{Schema: s, Version: v}
		}, limit},
		"captcha site configuration": {func(s string, v migrations.Version) migrations.Source {
			return CaptchaSiteConfigurationMigrationSource{Schema: s, Version: v}
		}, limit},
		"durable counter": {func(s string, v migrations.Version) migrations.Source {
			return DurableCounterMigrationSource{Schema: s, Version: v}
		}, limit},
		"counter key version": {func(s string, v migrations.Version) migrations.Source {
			return CounterKeyVersionMigrationSource{Schema: s, Version: v}
		}, limit},
		"global compromise checkpoint": {func(s string, v migrations.Version) migrations.Source {
			return GlobalCompromiseCheckpointMigrationSource{Schema: s, Version: v}
		}, limit - 1},
		"captcha": {func(s string, v migrations.Version) migrations.Source {
			return CaptchaMigrationSource{Schema: s, Version: v}
		}, limit},
		"captcha use": {func(s string, v migrations.Version) migrations.Source {
			return CaptchaUseMigrationSource{Schema: s, Version: v}
		}, limit},
	} {
		var missing context.Context
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := tc.source("risk_store", 1).Load(canceled); !errors.Is(err, context.Canceled) {
			t.Fatal("a canceled load lost its cancellation", name, err)
		}
		for row, call := range map[string]struct {
			ctx     context.Context
			schema  string
			version migrations.Version
			ok      bool
		}{
			"version 1":           {context.Background(), "risk_store", 1, true},
			"the maximum version": {context.Background(), "risk_store", tc.maximum, true},
			"past the maximum":    {context.Background(), "risk_store", tc.maximum + 1, false},
			"version 0":           {context.Background(), "risk_store", 0, false},
			"an invalid schema":   {context.Background(), "public", 1, false},
			"no context":          {missing, "risk_store", 1, false},
		} {
			ms, err := tc.source(call.schema, call.version).Load(call.ctx)
			var invalid identity.InvalidInputError
			if call.ok != (err == nil && len(ms) > 0) || !call.ok && !errors.As(err, &invalid) {
				t.Fatal("a migration source guard moved", name, row, err)
			}
		}
	}
}

// The captcha scope source accepts up to 32 custodies and projects its
// retained keys only when there are any.
func TestCaptchaScopeMigrationSourceCustody(t *testing.T) {
	_, _, profile := captchaConfiguredFixture(t, captchaFlowFixture(), time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC))
	custody, err := risk.NewCaptchaEvidenceCustody(profile)
	if err != nil {
		t.Fatal(err)
	}
	load := func(custodies []risk.CaptchaEvidenceCustody) (string, error) {
		ms, err := CaptchaScopeMigrationSource{Schema: "risk_store", Version: 1, Custody: custodies}.Load(context.Background())
		if err != nil {
			return "", err
		}
		return ms[0].UpSQL(), nil
	}
	empty, err := load(nil)
	if err != nil || !strings.Contains(empty, "WHERE false") || strings.Contains(empty, "VALUES (") {
		t.Fatal("no custody projected keys", err)
	}
	full, err := load(slices.Repeat([]risk.CaptchaEvidenceCustody{custody}, 32))
	if err != nil || !strings.Contains(full, "VALUES (") || strings.Contains(full, "WHERE false") {
		t.Fatal("32 custodies did not project their keys", err)
	}
	if _, err := load(slices.Repeat([]risk.CaptchaEvidenceCustody{custody}, 33)); err == nil {
		t.Fatal("33 custodies were accepted")
	}
}
