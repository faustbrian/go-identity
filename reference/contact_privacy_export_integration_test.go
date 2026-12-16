//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-migrations/v3"
)

// Only the two actual contact owners are qualified. The remaining explicit
// test-only absent projections do not establish a complete native export or
// enable a public privacy request route.
func TestReferencePostgresVerifiedContactPrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, contactPrivacyExport: &referenceContactPrivacyExportFixture{},
	}, true)
}

type referenceContactPrivacyExportFixture struct{}

func (*referenceContactPrivacyExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.Phone == nil || c.Session == nil || c.OTP == nil {
		t.Fatal("contact capture requires genuine signup, confirmation, password and phone enrollment owners")
	}
	// Signup/registration confirmation share the signup coordinator. Native
	// phone send/verify borrow the password verification coordinator. Tracking
	// precedes every identifier writer, rather than qualifying rows afterward.
	c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordVerification.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
	c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
	c.OTP.Coordinator.TrackLifecyclePositions = true
}

func (*referenceContactPrivacyExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	const first = 4700
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load native tracked contact capture histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native contact capture history before signup", migration.Name(), err)
			}
		}
	}
}

type referenceContactPortableRow struct {
	ID         string `json:"identifier_id"`
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	Verified   bool   `json:"verified"`
	Primary    bool   `json:"primary"`
	VerifiedAt string `json:"verified_at"`
}

func captureReferenceVerifiedContacts(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) map[string][]byte {
	t.Helper()
	// Independent oracle: read only the persisted portable allowlist from the
	// two genuine writers, not their proof, credentials or normalization keys.
	rows, err := f.pool.Raw().Query(ctx, `SELECT identifier_id,kind,canonical_value,display_value,verified,is_primary,verified_at
 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind IN ('email','phone')
 ORDER BY kind,identifier_id LIMIT 3`, otpTenant, string(user))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	expected := make(map[string][]byte, 2)
	ids := make(map[string]bool, 2)
	for rows.Next() {
		var row referenceContactPortableRow
		var canonical, display string
		var verifiedAt *time.Time
		if err := rows.Scan(&row.ID, &row.Kind, &canonical, &display, &row.Verified, &row.Primary, &verifiedAt); err != nil {
			t.Fatal("read the real verified contact allowlist", err)
		}
		if _, err := identity.ParseIdentifierID(row.ID); err != nil || ids[row.ID] || expected[row.Kind] != nil || (row.Kind != "email" && row.Kind != "phone") || !row.Verified || verifiedAt == nil || verifiedAt.IsZero() {
			t.Fatal("positive contact witness requires exactly one distinct genuinely verified email and phone")
		}
		if verifiedAt.Nanosecond()%1000 != 0 {
			t.Fatal("verified contact time is not the native persisted microsecond instant")
		}
		row.Value = display
		if row.Value == "" {
			row.Value = canonical
		}
		if row.Value == "" || row.Kind == "phone" && canonical != "+12025550123" {
			t.Fatal("contact writer lost its actual confirmed value")
		}
		row.VerifiedAt = verifiedAt.UTC().Format(time.RFC3339Nano)
		wire, err := json.Marshal([]referenceContactPortableRow{row})
		if err != nil {
			t.Fatal(err)
		}
		expected[row.Kind], ids[row.ID] = wire, true
	}
	if err := rows.Err(); err != nil || len(expected) != 2 || expected["email"] == nil || expected["phone"] == nil {
		t.Fatal("no positive same-subject verified email and verified phone pair", err)
	}
	return expected
}

func (*referenceContactPrivacyExportFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	expected := captureReferenceVerifiedContacts(t, ctx, f, user)
	// Enrollment deliberately invalidates its initiating cookie. Borrow only a
	// real new password signin for the same subject, never revive old authority.
	cookies, csrf := fresh()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if target.user != user {
		t.Fatal("post-phone password signin changed the original verified contact subject")
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xed})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{kernel.NewEmailPrivacyExportContributor(), kernel.NewPhonePrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/email" && owner != "identity/phone" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid || lease.Job.UserID != user || lease.Job.TenantID != otpTenant {
		t.Fatal("contact snapshot lost its original same-subject worker custody")
	}
	email, selectedEmail := lease.Snapshot.Contributor("identity/email")
	phone, selectedPhone := lease.Snapshot.Contributor("identity/phone")
	if !selectedEmail || !selectedPhone || email.Checkpoint.Position == 0 || email.Checkpoint != phone.Checkpoint || email.ProjectionID != identity.PrivacyExportStagedSubjectV1 || phone.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		t.Fatal("actual email and phone were not captured at the same positive tracked cut")
	}
	// A later genuine signin advances the live tracked subject. It does not
	// claim another worker or rewrite the admitted contact projection vector.
	laterCookies, laterCSRF := fresh()
	later := organizationHumanFromSession(t, ctx, sessions, laterCookies, laterCSRF)
	if later.user != user || later.sessionID == target.sessionID {
		t.Fatal("later native signin did not retain the original subject with new session custody")
	}
	var frontier uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT position FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&frontier); err != nil || frontier <= email.Checkpoint.Position {
		t.Fatal("later actual native write did not advance beyond the original contact cut", err)
	}
	for _, kind := range []string{"email", "phone"} {
		owner := "identity/" + kind
		var content bytes.Buffer
		fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, owner, uint64(len(expected[kind])), &content)
		if err != nil || fragment.ContributorID != owner || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != email.Checkpoint || fragment.ObservedCheckpoint != email.Checkpoint || fragment.ContentLength != uint64(len(expected[kind])) || fragment.ContentDigest != sha256.Sum256(expected[kind]) || !bytes.Equal(content.Bytes(), expected[kind]) {
			t.Fatal("encrypted retained contact did not reopen its exact original verified portable row", kind, err)
		}
		if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected[kind]))); err != nil {
			t.Fatal("contact fragment lost original authenticated snapshot metadata", kind, err)
		}
		var portable []map[string]json.RawMessage
		if json.Unmarshal(content.Bytes(), &portable) != nil || len(portable) != 1 || len(portable[0]) != 6 {
			t.Fatal("verified contact was duplicated or exposed a nonportable field", kind)
		}
	}
}
