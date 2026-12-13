package mfapostgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeTrustedDevicePageRejectsUnboundAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}
	for _, page := range []UserAnonymizeTrustedDevicePage{{}, {Limit: 65}, {After: "invalid", Limit: 1}, {Limit: 1}} {
		for _, current := range []context.Context{nil, context.Background(), ctx} {
			result, err := EraseUserAnonymizeTrustedDevicePage(current, nil, kernel.UserAnonymizeCascadeScope{}, selection, page)
			if err == nil || result != (UserAnonymizeTrustedDevicePageResult{}) {
				t.Fatal("unbound page acquired disposal authority", err)
			}
		}
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	_, err := EraseUserAnonymizeTrustedDevicePage(canceled, nil, kernel.UserAnonymizeCascadeScope{}, selection, UserAnonymizeTrustedDevicePage{Limit: 1})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was not preserved", err)
	}
	if got := fmt.Sprint(UserAnonymizeTrustedDevicePage{After: "private-device", Limit: 1}); got != "mfapostgres.UserAnonymizeTrustedDevicePage(redacted)" {
		t.Fatal("page formatting exposed correlated device metadata")
	}
}

func TestUserAnonymizeTrustedDeviceMigrationRetainsExactOptionalHistory(t *testing.T) {
	for _, withRevoke := range []bool{false, true} {
		base := userAnonymizeTrustedDeviceBaseHistory(t, withRevoke)
		prior, err := base.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizeTrustedDeviceMigrationSource{Base: base, Version: 20, ValidationVersion: 21, IndexVersion: 22, WithRevocationHistory: withRevoke}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != len(prior)+3 {
			t.Fatal("optional native expansion was not appended", err)
		}
		for i := range prior {
			if prior[i].Checksum() != history[i].Checksum() || prior[i].UpSQL() != history[i].UpSQL() {
				t.Fatal("installed native migration identity changed")
			}
		}
		for i, suffix := range []string{"expand", "validate", "index"} {
			step := history[len(prior)+i]
			mode := migrations.TransactionModeDefault
			if i == 2 {
				mode = migrations.TransactionModeNone
			}
			if step.Name() != "identity_mfa_trusted_device_erasure_"+suffix || step.Version() != migrations.Version(20+i) || step.TransactionMode() != mode || step.DownSQL() != "" {
				t.Fatal("unsafe or destructive migration stage")
			}
		}
		wrong := source
		wrong.WithRevocationHistory = !withRevoke
		if got, err := wrong.Load(t.Context()); err == nil || got != nil {
			t.Fatal("implicit revocation installation choice admitted")
		}
	}
}

func TestUserAnonymizeTrustedDeviceMigrationRejectsInvalidHistory(t *testing.T) {
	valid := UserAnonymizeTrustedDeviceMigrationSource{Base: userAnonymizeTrustedDeviceBaseHistory(t, false), Version: 20, ValidationVersion: 21, IndexVersion: 22}
	for _, change := range []func(*UserAnonymizeTrustedDeviceMigrationSource){
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.Base = nil },
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.Base = (*TrustedDeviceIssueMigrationSource)(nil) },
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.Version = 0 },
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.Version = 10 },
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.ValidationVersion = 20 },
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.IndexVersion = 21 },
		func(s *UserAnonymizeTrustedDeviceMigrationSource) {
			s.IndexVersion = migrations.Version(math.MaxUint64)
		},
		func(s *UserAnonymizeTrustedDeviceMigrationSource) { s.Base = MigrationSource{Version: 1} },
	} {
		bad := valid
		change(&bad)
		if got, err := bad.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid erasure history admitted")
		}
	}
	for _, sql := range []string{"SELECT 1;", trustedDeviceIssueSQL + "\nSELECT 1;"} {
		step, err := migrations.NewMigration(10, "identity_mfa_trusted_device_issuance", migrations.TransactionModeDefault, sql, "")
		if err != nil {
			t.Fatal(err)
		}
		bad := valid
		bad.Base = userAnonymizeTrustedDeviceHistory{step}
		if got, err := bad.Load(t.Context()); err == nil || got != nil {
			t.Fatal("substituted native issuance admitted")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := valid.Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("migration lost cancellation", err)
	}
	if got, err := valid.Load(nil); err == nil || got != nil {
		t.Fatal("nil migration context admitted")
	}
}

type userAnonymizeTrustedDeviceHistory []migrations.Migration

func (s userAnonymizeTrustedDeviceHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), s...), nil
}

func userAnonymizeTrustedDeviceBaseHistory(t *testing.T, revoke bool) migrations.Source {
	t.Helper()
	base := migrations.Source(TrustedDeviceIssueMigrationSource{Version: 10})
	if revoke {
		base = TrustedDeviceRevokeStorageMigrationSource{Base: base, Version: 11, ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14}
	}
	return base
}
