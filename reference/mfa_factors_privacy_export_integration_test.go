//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// referenceMFAFactorsPrivacyExportFixture exports the signed-in account's
// MFA factors through the factors profile after a genuine enrollment
// journey, and checks the staged fragment holds exactly the factor rows the
// native writers retained for that account.
type referenceMFAFactorsPrivacyExportFixture struct {
	// rows is how many factors the journey must leave to export.
	rows      int
	completed bool
}

// configure freezes every participating coordinator's lifecycle tracking
// before composition and signup; a later positive frontier does not qualify
// earlier history.
func (p *referenceMFAFactorsPrivacyExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OTP == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.Session == nil {
		t.Fatal("the MFA factors export requires the original signup, password and session owners")
	}
	c.OTP.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordVerification.Native.Coordinator.TrackLifecyclePositions = true
	c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
	if c.MFAEnrollment != nil {
		c.MFAEnrollment.Native.Coordinator.TrackLifecyclePositions = true
	}
	if c.MFAOTPEnrollment != nil {
		c.MFAOTPEnrollment.Native.Coordinator.TrackLifecyclePositions = true
	}
	// Security-key enrollment holds its own copy of a coordinator, taken
	// when it was configured.
	if c.SecurityKeys != nil && c.SecurityKeys.Enrollment != nil {
		c.SecurityKeys.Enrollment.Native.Coordinator.TrackLifecyclePositions = true
	}
}

// lifecyclePosition reads the account's tracked lifecycle position.
func (p *referenceMFAFactorsPrivacyExportFixture) lifecyclePosition(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) uint64 {
	t.Helper()
	var position uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT position FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&position); err != nil || position == 0 {
		t.Fatal("the account has no tracked lifecycle position", err)
	}
	return position
}

// install adds the kernel privacy export histories before any genuine
// writer runs.
func (p *referenceMFAFactorsPrivacyExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	const first = 4800
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load tracked MFA factors privacy histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install tracked privacy histories before genuine signup", migration.Name(), err)
			}
		}
	}
}

type referenceMFAFactorPortableRow struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	CreatedAt string `json:"created_at"`
	Label     string `json:"label"`
}

// expected reads, as an independent oracle, the portable fields of every
// factor the native writers retained for the account: TOTP and OTP rows and
// security-key enrollments with their confirmed factor's label.
func (p *referenceMFAFactorsPrivacyExportFixture) expected(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) ([]byte, []referenceMFAFactorPortableRow) {
	t.Helper()
	var otp, keys bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.otp_factors') IS NOT NULL,to_regclass('identity_mfa.security_key_enrollments') IS NOT NULL`).Scan(&otp, &keys); err != nil {
		t.Fatal(err)
	}
	query := `SELECT factor_id,'totp',created_at,COALESCE(to_jsonb(t)->>'label','') FROM identity_mfa.totp_factors t WHERE tenant_id=$1 AND user_id=$2`
	if otp {
		query += ` UNION ALL SELECT factor_id,'otp',created_at,COALESCE(to_jsonb(o)->>'label','') FROM identity_mfa.otp_factors o WHERE tenant_id=$1 AND user_id=$2`
	}
	if keys {
		query += ` UNION ALL SELECT e.factor_id,'security-key',e.created_at,COALESCE(to_jsonb(k)->>'label','') FROM identity_mfa.security_key_enrollments e
 LEFT JOIN identity_mfa.security_key_factors k ON k.tenant_id=e.tenant_id AND k.factor_id=e.factor_id WHERE e.tenant_id=$1 AND e.user_id=$2`
	}
	rows, err := f.pool.Raw().Query(ctx, `SELECT * FROM (`+query+`) portable(id,kind,created_at,label) ORDER BY id COLLATE "C" LIMIT 101`, otpTenant, string(user))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var selected []referenceMFAFactorPortableRow
	for rows.Next() {
		var row referenceMFAFactorPortableRow
		var at time.Time
		if err := rows.Scan(&row.ID, &row.Kind, &at, &row.Label); err != nil {
			t.Fatal(err)
		}
		if _, err := identity.ParseCommandID(row.ID); err != nil || at.IsZero() {
			t.Fatal("a retained factor lost its opaque ID or creation instant")
		}
		row.CreatedAt = at.UTC().Format(time.RFC3339Nano)
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil || len(selected) != p.rows {
		t.Fatal("the journey did not leave the expected factors", len(selected), p.rows, err)
	}
	wire, err := json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	return wire, selected
}

// prove runs a real staged export for the signed-in actor through the
// factors profile and checks its identity/mfa fragment holds exactly the
// oracle's rows, with only the portable fields.
func (p *referenceMFAFactorsPrivacyExportFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, actor organizationTestHuman) []referenceMFAFactorPortableRow {
	t.Helper()
	expected, rows := p.expected(t, ctx, f, actor.user)
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xed})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{mfapg.NewMFAFactorsPrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/mfa" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, actor, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("the factors cut has no original worker custody")
	}
	cut, selected := lease.Snapshot.Contributor("identity/mfa")
	if !selected || lease.Job.UserID != actor.user || lease.Job.TenantID != otpTenant || cut.Checkpoint.Position == 0 || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		t.Fatal("the factors cut lost its same-subject worker custody")
	}
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/mfa", uint64(len(expected)), &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentLength != uint64(len(expected)) || fragment.ContentDigest != sha256.Sum256(expected) || !bytes.Equal(content.Bytes(), expected) {
		t.Fatal("the factors fragment does not hold exactly the account's retained factors", err, content.String(), string(expected))
	}
	if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("the factors fragment lost its authenticated snapshot metadata", err)
	}
	var portable []map[string]json.RawMessage
	if json.Unmarshal(content.Bytes(), &portable) != nil || len(portable) != p.rows {
		t.Fatal("the factors fragment lost its rows")
	}
	for _, row := range portable {
		if len(row) != 4 || row["id"] == nil || row["kind"] == nil || row["created_at"] == nil || row["label"] == nil {
			t.Fatal("the factors fragment exposed a nonportable field or lost a portable one", row)
		}
	}
	p.completed = true
	return rows
}
