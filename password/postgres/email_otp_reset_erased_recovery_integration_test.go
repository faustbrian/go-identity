//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"strings"
	"sync/atomic"
	"testing"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Delegate actual envelope custody while observing only whether native source
// or hidden-proof restoration was attempted. No credential bytes are retained.
type emailOTPResetRestoreProbe struct {
	envelope.KeyProvider
	reads atomic.Int64
}

func (p *emailOTPResetRestoreProbe) DecryptDataKey(ctx context.Context, reference string, wrapped []byte, aad envelope.Context) ([]byte, error) {
	profile := aad.Values()["profile"]
	if profile == "identity-email-otp-reset-source-v1" || profile == "identity-email-otp-reset-hidden-proof-v1" {
		p.reads.Add(1)
	}
	return p.KeyProvider.DecryptDataKey(ctx, reference, wrapped, aad)
}

func testNativeEmailOTPResetErasedRecovery(t *testing.T, f *nativeEmailOTPResetFixture, original identity.CommandID, recovery otp.PasswordResetRecoveryRequest) {
	t.Helper()
	command, err := base64.RawURLEncoding.DecodeString(string(original))
	if err != nil {
		t.Fatal(err)
	}
	// Reuse the established admitted-cascade fixture and published output
	// disposition owners. This test adds no privacy API, schema or cleaner.
	scope, pin := userAnonymizeMaterialPendingFixture(t, f.ctx, f.pool, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user}, command)
	for _, files := range []fs.FS{issuerpg.PasswordResetDeliveryIndexMigrations(), issuerpg.PhoneResetDeliveryIndexMigrations(), issuerpg.EmailOTPResetOriginIndexMigrations()} {
		entries, err := fs.ReadDir(files, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			body, err := fs.ReadFile(files, entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, strings.Split(string(body), "-- +migrations Down")[0]); err != nil {
				t.Fatal("existing output-origin index", err)
			}
		}
	}
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 700, ValidationVersion: 701},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 702, ValidationVersion: 703},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 704, ValidationVersion: 705},
		kernel.UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 706, ValidationVersion: 707},
		kernel.UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 708, ValidationVersion: 709},
		kernel.UserAnonymizeEmailOTPResetOutputMigrationSource{Version: 710, ValidationVersion: 711},
	} {
		history, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("existing output disposition history", step.Name(), err)
			}
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, f.user); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	staged, err := kernel.StageUserAnonymizeEmailOTPResetRequestOutputErasure(f.ctx, tx, scope, original, kernel.UserAnonymizePasswordResetRequestOutputSelection(pin))
	if err != nil || staged.Status != kernel.UserAnonymizePasswordResetRequestOutputStaged {
		t.Fatal("exact native selected output disposition", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var erased bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_reset_request_output_erased_cascade_id=$3 AND password_reset_request_output_erased_generation=1
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.otp.send' AND command_id=$2`, signinTestTenant, command, string(scope.CascadeID)).Scan(&erased); err != nil || !erased {
		t.Fatal("selected original output was not exactly erased", err)
	}
	probe := &emailOTPResetRestoreProbe{KeyProvider: f.keys}
	crypto, err := envelope.NewService(probe)
	if err != nil {
		t.Fatal(err)
	}
	f.service.base.crypto = crypto
	screens := *f.screens
	for range 2 {
		result, err := f.service.RecoverPasswordReset(f.ctx, recovery)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || result.SessionsRevoked || result.CredentialVersion != 0 || probe.reads.Load() != 0 || *f.screens != screens {
			t.Fatal("erased-output recovery restored hidden custody, reran password work or disclosed success", err)
		}
	}
}
