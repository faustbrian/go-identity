package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func ssoOAuth2JITFactorBase() SSOOIDCJITFactorMigrationSource {
	return SSOOIDCJITFactorMigrationSource{Base: MigrationSource{Version: 1}, Version: 2, ValidationVersion: 3, IndexVersion: 4}
}

func TestSSOOAuth2JITFactorMigrationPreservesInstalledProvenance(t *testing.T) {
	base := ssoOAuth2JITFactorBase()
	for name, selected := range map[string]migrations.Source{
		"shared provenance": base,
		"magic link":        MagicLinkSignupMigrationSource{Base: base, Version: 5},
		"username":          UsernameSignupMigrationSource{Base: base, Version: 5},
		"passkey":           PasskeySignupMigrationSource{Base: base, Version: 5},
		"oauth signup":      OAuthSignupMigrationSource{Base: base, Version: 5, ValidationVersion: 6},
		"one tap signup":    OneTapSignupMigrationSource{Base: base, Version: 5, ValidationVersion: 6},
	} {
		t.Run(name, func(t *testing.T) {
			before, err := selected.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			source := SSOOAuth2JITFactorMigrationSource{Base: selected, Version: 20, ValidationVersion: 21, IndexVersion: 22}
			after, err := source.Load(t.Context())
			if err != nil || len(after) != len(before)+3 {
				t.Fatal("OAuth2 provenance did not append separate expand/validate/index history", err)
			}
			for i, old := range before {
				if after[i] != old {
					t.Fatal("installed native factor history changed")
				}
			}
			for i, version := range []migrations.Version{20, 21, 22} {
				step := after[len(before)+i]
				mode := migrations.TransactionModeDefault
				if i == 2 {
					mode = migrations.TransactionModeNone
				}
				if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != mode {
					t.Fatal("OAuth2 provenance history is not forward-only and lock-separated")
				}
			}
			after[0] = migrations.Migration{}
			reloaded, err := source.Load(t.Context())
			if err != nil || reloaded[0] != before[0] {
				t.Fatal("caller mutated installed native factor history", err)
			}
		})
	}
}

func TestSSOOAuth2JITFactorMigrationRejectsInvalidHistory(t *testing.T) {
	valid := SSOOAuth2JITFactorMigrationSource{Base: ssoOAuth2JITFactorBase(), Version: 5, ValidationVersion: 6, IndexVersion: 7}
	for name, change := range map[string]func(*SSOOAuth2JITFactorMigrationSource){
		"missing base":           func(s *SSOOAuth2JITFactorMigrationSource) { s.Base = nil },
		"typed nil base":         func(s *SSOOAuth2JITFactorMigrationSource) { s.Base = (*MigrationSource)(nil) },
		"missing expansion":      func(s *SSOOAuth2JITFactorMigrationSource) { s.Version = 0 },
		"overlapping expansion":  func(s *SSOOAuth2JITFactorMigrationSource) { s.Version = 4 },
		"missing validation":     func(s *SSOOAuth2JITFactorMigrationSource) { s.ValidationVersion = 0 },
		"overlapping validation": func(s *SSOOAuth2JITFactorMigrationSource) { s.ValidationVersion = 5 },
		"missing index":          func(s *SSOOAuth2JITFactorMigrationSource) { s.IndexVersion = 0 },
		"overlapping index":      func(s *SSOOAuth2JITFactorMigrationSource) { s.IndexVersion = 6 },
		"overflow index":         func(s *SSOOAuth2JITFactorMigrationSource) { s.IndexVersion = migrations.Version(math.MaxUint64) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			change(&bad)
			for _, load := range []func(context.Context) ([]migrations.Migration, error){bad.Load, bad.LoadOffline} {
				if history, err := load(t.Context()); err == nil || history != nil {
					t.Fatal("invalid OAuth2 provenance history was admitted")
				}
			}
		})
	}
	for _, load := range []func(context.Context) ([]migrations.Migration, error){valid.Load, valid.LoadOffline} {
		//glippy:ignore nil-context -- this test proves a nil context is rejected.
		if history, err := load(nil); err == nil || history != nil {
			t.Fatal("nil migration context admitted")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if history, err := load(ctx); !errors.Is(err, context.Canceled) || history != nil {
			t.Fatal("migration lost cancellation", err)
		}
	}
}

func TestSSOOAuth2JITFactorOfflineMigrationIsDistinctAndStable(t *testing.T) {
	source := SSOOAuth2JITFactorMigrationSource{Base: ssoOAuth2JITFactorBase(), Version: 5, ValidationVersion: 6, IndexVersion: 7}
	concurrent, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	offline, err := source.LoadOffline(t.Context())
	if err != nil || len(offline) != len(concurrent) {
		t.Fatal("offline provenance history unavailable", err)
	}
	last := len(concurrent) - 1
	for i := 0; i < last; i++ {
		if offline[i] != concurrent[i] {
			t.Fatal("offline selection rewrote installed history or metadata steps")
		}
	}
	const onlineSQL = `CREATE UNIQUE INDEX CONCURRENTLY factor_authorities_sso_oauth2_command_unique ON identity_mfa.factor_authorities(tenant_id,initialized_command_id) WHERE sso_oauth2_initialized_purpose IS NOT NULL;`
	const offlineSQL = `SET LOCAL lock_timeout = '5s';
CREATE UNIQUE INDEX factor_authorities_sso_oauth2_command_unique ON identity_mfa.factor_authorities(tenant_id,initialized_command_id) WHERE sso_oauth2_initialized_purpose IS NOT NULL;`
	if concurrent[last].UpSQL() != onlineSQL || offline[last].UpSQL() != offlineSQL || offline[last].TransactionMode() != migrations.TransactionModeDefault || offline[last].Checksum() == concurrent[last].Checksum() {
		t.Fatal("offline index lost its distinct explicit installation identity")
	}
	reloaded, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := range concurrent {
		if concurrent[i] != reloaded[i] {
			t.Fatal("offline selection mutated later concurrent history")
		}
	}
}

func TestSSOOAuth2JITInitializationRequiresActualProtectedCreation(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := InitializeSSOOAuth2JIT(ctx, kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("OAuth2 initial factors obtained authority without the actual kernel receipt")
		}
	}
}
