package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminPasswordSetMigrationSource appends exact administrative material effects
// to the canonical native replacement owner without changing earlier checksums.
// Install after all selected password histories, in identity_password.
type AdminPasswordSetMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s AdminPasswordSetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	base := reflect.ValueOf(s.Base)
	if kind := base.Kind(); (kind == reflect.Pointer || kind == reflect.Map || kind == reflect.Func || kind == reflect.Slice || kind == reflect.Chan || kind == reflect.Interface) && base.IsNil() {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) < len(canonical) {
		return nil, password.ErrPasswordWork
	}
	for i, expected := range canonical {
		if history[i] != expected {
			return nil, password.ErrPasswordWork
		}
	}
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, password.ErrPasswordWork
		}
	}
	m, err := migrations.NewMigration(s.Version, "identity_admin_password_set_material", migrations.TransactionModeDefault, adminPasswordSetMaterialSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

const adminPasswordSetMaterialSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE identity_password.replacements
 DROP CONSTRAINT replacements_purpose_check,
 ADD CONSTRAINT replacements_purpose_check CHECK(purpose IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete','identity.admin.user-password-set')) NOT VALID;
`
