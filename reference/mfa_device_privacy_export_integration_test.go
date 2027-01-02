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

	bearerauth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// Only the combined native identity/mfa projection is selected here. The other
// 22 existing test-only absence sentinels do not qualify their native owners or
// a complete export, and this adds no public privacy admission route.
func TestReferencePostgresTOTPTrustedDevicePrivacyExport(t *testing.T) {
	fixture := &referenceMFADevicePrivacyExportFixture{revocation: referenceTrustedDeviceRevokeFixture{http: true}}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		mfaDevicePrivacyExport:    fixture,
	}, true)
	if !fixture.completed {
		t.Fatal("selected genuine TOTP/device export witness did not run")
	}
}

// The factors-and-devices profile exports the same genuine TOTP factor with
// its label (empty: this graph selects no TOTP management) beside the
// label-less trusted device, exactly those two rows.
func TestReferencePostgresTOTPTrustedDeviceFactorsPrivacyExport(t *testing.T) {
	fixture := &referenceMFADevicePrivacyExportFixture{revocation: referenceTrustedDeviceRevokeFixture{http: true}, factors: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		mfaDevicePrivacyExport:    fixture,
	}, true)
	if !fixture.completed {
		t.Fatal("selected genuine TOTP/device factors export witness did not run")
	}
}

type referenceMFADevicePrivacyExportFixture struct {
	revocation  referenceTrustedDeviceRevokeFixture
	exportActor organizationTestHuman
	completed   bool
	// factors selects the factors-and-devices profile, whose factor rows
	// carry labels, instead of the TOTP-and-device one.
	factors bool
}

func (p *referenceMFADevicePrivacyExportFixture) configure(t *testing.T, c *reference.StoreConfiguration, dependencies reference.ReferenceDependencies, worker deliverypg.WorkerConfig, origin string) {
	t.Helper()
	if c.OTP == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.Session == nil || c.MFAEnrollment == nil || c.PasswordSignin.TrustedDevice == nil {
		t.Fatal("MFA/device export requires the original real signup, password, TOTP and device owners")
	}
	// Freeze every participating coordinator before composition and signup;
	// neither a later positive frontier nor an imported row qualifies history.
	c.OTP.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordVerification.Native.Coordinator.TrackLifecyclePositions = true
	c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
	c.MFAEnrollment.Native.Coordinator.TrackLifecyclePositions = true
	configureReferenceActiveStepUp(t, c, origin)
	c.MFAEnrollment.ActiveStepUp.TrustedDeviceRevoke = true
	p.revocation.configure(t, c, dependencies, worker)
}

func (p *referenceMFADevicePrivacyExportFixture) install(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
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
		t.Fatal("load original tracked MFA/device privacy histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install tracked privacy histories before genuine signup", migration.Name(), err)
			}
		}
	}
	p.revocation.installIndexes(t, ctx, stores, features, f.pool)
	// Reference already installed the exact native issuance stage at version 1
	// and revocation stages 2-5. Only the optional all-state index runs here.
	indexHistory, err := (mfapg.PrivacyExportTrustedDeviceSubjectMigrationSource{
		Base: mfapg.TrustedDeviceRevokeStorageMigrationSource{
			Base: mfapg.TrustedDeviceIssueMigrationSource{Version: 1}, Version: 2,
			ValidationVersion: 3, ActiveIndexVersion: 4, TombstoneIndexVersion: 5,
		}, Version: 6,
	}).Load(ctx)
	if err != nil || len(indexHistory) != 6 || indexHistory[5].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("load exact native nonpartial trusted-device index stage", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// Match the selected enrollment/password/step-up/revoke prefix exactly.
	// Install the native reference trigger before the first genuine writer;
	// this empty cohort needs no historical identity backfill.
	var factors migrations.Source = mfapg.MigrationSource{Version: 1}
	factors = mfapg.ContinuationMigrationSource{Base: factors, Version: 2}
	factors = mfapg.TOTPFactorMigrationSource{Base: factors, Version: 3}
	factors = mfapg.RecoveryMigrationSource{Base: factors, Version: 4}
	factors = mfapg.URIRevealMigrationSource{Base: factors, Version: 5}
	factors = mfapg.TOTPActivationMigrationSource{Base: factors, Version: 6}
	factors = mfapg.PasswordContinuationMigrationSource{Base: factors, Version: 7}
	factors = mfapg.FactorVerificationMigrationSource{Base: factors, Version: 8}
	factors = mfapg.EmailChangeFactorMigrationSource{Base: factors, Version: 13}
	factors = mfapg.TrustedDeviceRevokeFactorMigrationSource{Base: factors, Version: 14, ValidationVersion: 15, CutoverVersion: 16}
	factorHistory, err := (mfapg.FactorReferenceMigrationSource{Base: factors, Version: 17}).Load(ctx)
	if err != nil || len(factorHistory) != 13 || factorHistory[12].Name() != "identity_mfa_factor_references" {
		t.Fatal("load native factor references after the exact selected MFA prefix", err)
	}
	var existing int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users)+(SELECT count(*) FROM identity_mfa.totp_factors)+(SELECT count(*) FROM identity_mfa.trusted_devices)`).Scan(&existing); err != nil || existing != 0 {
		t.Fatal("factor-reference history must precede every genuine writer", err)
	}
	references, err := backend.ForNamespace("reference_mfa_privacy_factor_references")
	if err != nil {
		t.Fatal(err)
	}
	referenceRunner, err := migrations.NewRunner(migrationCheckPrefix(factorHistory[12:]), references)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := referenceRunner.Up(ctx); err != nil || len(applied.Records()) != 1 {
		t.Fatal("native runner did not install original factor-reference integrity", err)
	}
	backend, err = backend.ForNamespace("reference_mfa_privacy_subject_index")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationCheckPrefix(indexHistory[5:]), backend)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := runner.Up(ctx)
	if err != nil || len(installed.Records()) != 1 {
		t.Fatal("native runner did not install the optional all-state device index", err)
	}
}

type referenceMFADevicePortableRow struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	CreatedAt string  `json:"created_at"`
	Label     *string `json:"label,omitempty"`
}

func captureReferenceMFADeviceMetadata(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, factor mfa.FactorID, labels bool) ([]byte, mfa.TrustedDeviceID) {
	t.Helper()
	var referenced bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.factor_references WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND method='totp')`, otpTenant, string(user), string(factor)).Scan(&referenced); err != nil || !referenced {
		t.Fatal("genuine native enrollment did not register its original factor identity", err)
	}
	// The independent oracle reads only the portable allowlist from the actual
	// two writers. No secret, digest, session payload or expected ID is seeded.
	rows, err := f.pool.Raw().Query(ctx, `SELECT id,kind,created_at,label FROM (
 SELECT t.factor_id AS id,'totp' AS kind,t.created_at,COALESCE(to_jsonb(t)->>'label','') AS label FROM identity_mfa.totp_factors t WHERE t.tenant_id=$1 AND t.user_id=$2
 UNION ALL
 SELECT device_id AS id,'trusted-device' AS kind,issued_at AS created_at,'' FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2
) portable ORDER BY id COLLATE "C" LIMIT 3`, otpTenant, string(user))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var selected []referenceMFADevicePortableRow
	var device mfa.TrustedDeviceID
	for rows.Next() {
		var row referenceMFADevicePortableRow
		var at time.Time
		var label string
		if err := rows.Scan(&row.ID, &row.Kind, &at, &label); err != nil {
			t.Fatal(err)
		}
		if labels && row.Kind == "totp" {
			row.Label = &label
		}
		if _, err := identity.ParseCommandID(row.ID); err != nil || at.IsZero() || at.Nanosecond()%1000 != 0 {
			t.Fatal("actual factor/device lost its opaque ID or persisted creation instant")
		}
		switch row.Kind {
		case "totp":
			if row.ID != string(factor) {
				t.Fatal("portable factor differs from the original confirmed enrollment")
			}
		case "trusted-device":
			if device != "" {
				t.Fatal("positive witness requires exactly one original issued trusted device")
			}
			device = mfa.TrustedDeviceID(row.ID)
		default:
			t.Fatal("actual native metadata has an unsupported kind")
		}
		row.CreatedAt = at.UTC().Format(time.RFC3339Nano)
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil || len(selected) != 2 || device == "" || device == mfa.TrustedDeviceID(factor) || selected[0].ID == selected[1].ID {
		t.Fatal("no distinct same-subject genuine TOTP and trusted-device pair", err)
	}
	wire, err := json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	return wire, device
}

func (p *referenceMFADevicePrivacyExportFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrf string) {
	t.Helper()
	// Retain the actual session that issued the original device. A redundant
	// login would exhaust the shared five-attempt quota after enrollment and
	// the existing wrong-code, rollback and successful issuance checks.
	if len(cookies) != 1 || csrf == "" {
		t.Fatal("original device-issuing MFA session custody unavailable")
	}
	bearer := cookies[0].Value
	token, err := session.ParseToken(bearer)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("fresh native password/TOTP session is not current", err)
	}
	owner, err := current.Session.Bindings()
	factorBinding, factorErr := current.Session.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || owner.UserID != target.user || owner.Authentication.Proof.Method != "password" || factorBinding.FactorID != string(factor) || factorBinding.Method != "totp" {
		t.Fatal("fresh native session changed its original password subject", err)
	}
	// Export creation uses the published ordinary-password reauthentication
	// owner; revoke remains authorized by the distinct actual MFA-issued session.
	if p.exportActor.user != target.user || p.exportActor.sessionID == "" || p.exportActor.sessionID == owner.SessionID {
		t.Fatal("export and device revocation lost distinct genuine same-subject sessions")
	}
	expected, device := captureReferenceMFADeviceMetadata(t, ctx, f, target.user, factor, p.factors)
	// Obtain the real one-use revoke proof before claiming the worker. Waiting
	// for another TOTP period must not consume the original 30-second lease.
	proof := p.revocation.stepUp(t, ctx, f, features, client, base, origin, factor, secret, bearer, csrf, owner)
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xee})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{mfapg.NewMFADevicesPrivacyExportContributor()}
	if p.factors {
		projections = []kernel.Contributor{mfapg.NewMFAFactorsDevicesPrivacyExportContributor()}
	}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/mfa" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	ordinary, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{
		Repository: c.PasswordVerification.Native.Session, Profile: c.PasswordVerification.Native.Profile, Validation: validation,
	})
	if err != nil {
		t.Fatal("original ordinary-password export session reader unavailable", err)
	}
	exportToken, err := session.ParseToken(p.exportActor.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	exportCredential, err := session.NewCredential(session.CredentialCookie, exportToken)
	if err != nil {
		t.Fatal(err)
	}
	exportCurrent, err := ordinary.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: exportCredential})
	if err != nil || !exportCurrent.Authenticated || exportCurrent.ValidateAt(time.Now()) != nil {
		t.Fatal("original ordinary-password export session is not current after enrollment", err)
	}
	exportBinding, err := exportCurrent.Session.Bindings()
	if err != nil || exportBinding.UserID != target.user || exportBinding.SessionID != p.exportActor.sessionID {
		t.Fatal("ordinary-password export actor changed after enrollment or fresh MFA step-up")
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, p.exportActor, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("combined TOTP/device cut has no original worker custody")
	}
	cut, selected := lease.Snapshot.Contributor("identity/mfa")
	if !selected || lease.Job.UserID != target.user || lease.Job.TenantID != otpTenant || cut.Checkpoint.Position == 0 || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 || lease.Snapshot.Record().CommandID != staged.Intent.Binding.CommandID {
		t.Fatal("combined TOTP/device cut lost original same-subject worker custody")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	parsedCSRF, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	result, err := invokeReferenceTrustedDeviceRevokeHTTP(t, ctx, client, base, origin, bearer, csrf, cookies[0].Name,
		mfa.TrustedDeviceRevokeRequest{TenantID: otpTenant, CommandID: command, DeviceID: device, FactorProof: proof.Proof,
			Session: bearerauth.NewBearerCredential(bearer), CSRFToken: parsedCSRF,
			Caller: referenceTrustedDeviceRevokeCaller(target.user, "identity.mfa.trusted-device-revoke"), Origin: origin, Network: "127.0.0.1"})
	requireReferenceTrustedDeviceRevokeResult(t, result, err, command, 1, 1)
	requireReferenceTrustedDeviceRevokeTombstone(t, ctx, f, device, command, 1)
	var frontier uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT position FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&frontier); err != nil || frontier <= cut.Checkpoint.Position {
		t.Fatal("later actual device revocation did not advance beyond the captured combined cut", err)
	}
	after, retainedDevice := captureReferenceMFADeviceMetadata(t, ctx, f, target.user, factor, p.factors)
	if retainedDevice != device || !bytes.Equal(after, expected) {
		t.Fatal("real device revocation replaced retained opaque identity or original creation metadata")
	}
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/mfa", uint64(len(expected)), &content)
	if err != nil || fragment.ContributorID != "identity/mfa" || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != cut.Checkpoint || fragment.ObservedCheckpoint != cut.Checkpoint || fragment.ContentLength != uint64(len(expected)) || fragment.ContentDigest != sha256.Sum256(expected) || !bytes.Equal(content.Bytes(), expected) {
		t.Fatal("original encrypted fragment lost its exact original combined TOTP/device portable metadata", err)
	}
	if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("combined fragment lost original authenticated snapshot metadata", err)
	}
	var portable []map[string]json.RawMessage
	if json.Unmarshal(content.Bytes(), &portable) != nil || len(portable) != 2 {
		t.Fatal("combined fragment lost its distinct original TOTP and trusted-device rows")
	}
	for _, row := range portable {
		fields := 3
		if p.factors && string(row["kind"]) == `"totp"` {
			fields = 4
			if string(row["label"]) != `""` {
				t.Fatal("the factors profile lost the TOTP factor's label", string(row["label"]))
			}
		}
		if len(row) != fields || row["id"] == nil || row["kind"] == nil || row["created_at"] == nil {
			t.Fatal("combined portable metadata exposed a secret, digest or other nonportable field")
		}
	}
	p.completed = true
}
