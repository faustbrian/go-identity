package passwordpostgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestAdminPasswordSetRejectsMissingAuthorityAndForcedChange(t *testing.T) {
	if owner, err := NewAdminPasswordSetService(nil, AdminPasswordSetConfig{}); err == nil || owner != nil {
		t.Fatal("missing native authority admitted")
	}
	for _, owner := range []*AdminPasswordSetService{nil, {}} {
		for _, forced := range []bool{false, true} {
			out, err := owner.Set(context.Background(), AdminPasswordSetRequest{ForcedChange: forced})
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.CredentialVersion != 0 {
				t.Fatal("unconfigured admin mutation reported success")
			}
		}
	}
}

func TestAdminPasswordSetInputBoundsPrecedeOwners(t *testing.T) {
	secret, err := primitive.NewSecret([]byte("synthetic-candidate-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	id, _ := identity.NewCommandID()
	c := AdminPasswordSetConfig{Origin: "https://identity.test", Screening: password.HashPreparationConfig{MinimumBytes: 12, MaximumBytes: 128}}
	r := AdminPasswordSetRequest{TenantID: "tenant", UserID: "target", CommandID: id, Password: secret, ExpectedUserVersion: 1, ExpectedCredentialVersion: 1, ExpectedAuthorityVersion: 1, Origin: c.Origin, Network: "127.0.0.1"}
	if err := validateAdminPasswordSetInput(r, c); err != nil {
		t.Fatal("bounded structural input denied", err)
	}
	for _, mutate := range []func(*AdminPasswordSetRequest){
		func(r *AdminPasswordSetRequest) { r.TenantID = identity.TenantID(strings.Repeat("t", 129)) },
		func(r *AdminPasswordSetRequest) { r.UserID = identity.UserID(strings.Repeat("u", 129)) },
		func(r *AdminPasswordSetRequest) { r.Network = "not-an-address" },
		func(r *AdminPasswordSetRequest) { r.Network = "2001:0db8::1" },
		func(r *AdminPasswordSetRequest) { r.ForcedChange = true },
		func(r *AdminPasswordSetRequest) { r.ExpectedUserVersion = 0 },
		func(r *AdminPasswordSetRequest) { r.CommandID = "invalid" },
		func(r *AdminPasswordSetRequest) { r.Reason = strings.Repeat("r", 1025) },
		func(r *AdminPasswordSetRequest) { r.Reason = "\xff" },
	} {
		copy := r
		mutate(&copy)
		if err := validateAdminPasswordSetInput(copy, c); err == nil {
			t.Fatal("unbounded or unsupported admin input admitted")
		}
	}
}

func TestAdminPasswordSetCompositionDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{AdminPasswordSetConfig{}, &AdminPasswordSetService{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%x"} {
			if got := fmt.Sprintf(verb, value); got != "passwordpostgres.AdminPasswordSet(redacted)" {
				t.Fatal("native composition diagnostics exposed internals")
			}
		}
	}
}

func TestAdminPasswordSetMigrationRejectsTypedNilBase(t *testing.T) {
	defer func() {
		if recover() != nil {
			t.Fatal("typed nil migration source panicked")
		}
	}()
	rows, err := (AdminPasswordSetMigrationSource{Base: (*MigrationSource)(nil), Version: 100}).Load(context.Background())
	if err == nil || rows != nil {
		t.Fatal("typed nil migration base admitted")
	}
}
