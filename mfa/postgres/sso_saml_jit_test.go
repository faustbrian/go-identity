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

func ssoSAMLJITFactorBase() SSOOAuth2JITFactorMigrationSource {
	return SSOOAuth2JITFactorMigrationSource{Base: ssoOAuth2JITFactorBase(), Version: 5, ValidationVersion: 6, IndexVersion: 7}
}

func TestSSOSAMLJITFactorMigrationPreservesInstalledProvenance(t *testing.T) {
	base := ssoSAMLJITFactorBase()
	for name, selected := range map[string]migrations.Source{
		"shared provenance": base,
		"magic link":        MagicLinkSignupMigrationSource{Base: base, Version: 8},
		"username":          UsernameSignupMigrationSource{Base: base, Version: 8},
		"passkey":           PasskeySignupMigrationSource{Base: base, Version: 8},
		"oauth signup":      OAuthSignupMigrationSource{Base: base, Version: 8, ValidationVersion: 9},
		"one tap signup":    OneTapSignupMigrationSource{Base: base, Version: 8, ValidationVersion: 9},
	} {
		t.Run(name, func(t *testing.T) {
			before, err := selected.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			source := SSOSAMLJITFactorMigrationSource{Base: selected, Version: 20, ValidationVersion: 21, IndexVersion: 22}
			after, err := source.Load(t.Context())
			if err != nil || len(after) != len(before)+3 {
				t.Fatal("SAML provenance did not append separate expand/validate/index history", err)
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
					t.Fatal("SAML provenance history is not forward-only and lock-separated")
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

func TestSSOSAMLJITFactorMigrationRejectsInvalidHistory(t *testing.T) {
	valid := SSOSAMLJITFactorMigrationSource{Base: ssoSAMLJITFactorBase(), Version: 8, ValidationVersion: 9, IndexVersion: 10}
	for name, change := range map[string]func(*SSOSAMLJITFactorMigrationSource){
		"missing base":           func(s *SSOSAMLJITFactorMigrationSource) { s.Base = nil },
		"typed nil base":         func(s *SSOSAMLJITFactorMigrationSource) { s.Base = (*MigrationSource)(nil) },
		"missing expansion":      func(s *SSOSAMLJITFactorMigrationSource) { s.Version = 0 },
		"overlapping expansion":  func(s *SSOSAMLJITFactorMigrationSource) { s.Version = 7 },
		"missing validation":     func(s *SSOSAMLJITFactorMigrationSource) { s.ValidationVersion = 0 },
		"overlapping validation": func(s *SSOSAMLJITFactorMigrationSource) { s.ValidationVersion = 8 },
		"missing index":          func(s *SSOSAMLJITFactorMigrationSource) { s.IndexVersion = 0 },
		"overlapping index":      func(s *SSOSAMLJITFactorMigrationSource) { s.IndexVersion = 9 },
		"overflow index":         func(s *SSOSAMLJITFactorMigrationSource) { s.IndexVersion = migrations.Version(math.MaxUint64) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			change(&bad)
			for _, load := range []func(context.Context) ([]migrations.Migration, error){bad.Load, bad.LoadOffline} {
				if history, err := load(t.Context()); err == nil || history != nil {
					t.Fatal("invalid SAML provenance history was admitted")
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

func TestSSOSAMLJITFactorOfflineMigrationIsDistinctAndStable(t *testing.T) {
	source := SSOSAMLJITFactorMigrationSource{Base: ssoSAMLJITFactorBase(), Version: 8, ValidationVersion: 9, IndexVersion: 10}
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
	const onlineSQL = `CREATE UNIQUE INDEX CONCURRENTLY factor_authorities_sso_saml_command_unique ON identity_mfa.factor_authorities(tenant_id,initialized_command_id) WHERE sso_saml_initialized_purpose IS NOT NULL;`
	const offlineSQL = `SET LOCAL lock_timeout = '5s';
CREATE UNIQUE INDEX factor_authorities_sso_saml_command_unique ON identity_mfa.factor_authorities(tenant_id,initialized_command_id) WHERE sso_saml_initialized_purpose IS NOT NULL;`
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

func TestSSOSAMLJITInitializationRequiresActualProtectedCreation(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := InitializeSSOSAMLJIT(ctx, kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("SAML initial factors obtained authority without the actual kernel receipt")
		}
	}
}
