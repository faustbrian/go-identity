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
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-migrations/v3"
)

const referenceUsernamePrivacyExportTest = "TestReferencePostgresUsernamePrivacyExport"

// This selects only the identity/profile plus current-username projection. The
// other 22 test-only absent owners do not qualify a full native export, contact
// projections, archive storage, erasure or a new public privacy admission path.
func TestReferencePostgresUsernamePrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true})
}

func configureReferenceUsernamePrivacyExport(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if t.Name() != referenceUsernamePrivacyExportTest {
		return
	}
	if c.OTP == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.Session == nil || c.Username == nil || c.Username.Rename == nil {
		t.Fatal("username export requires the actual signup, confirmation, signin, fresh proof and rename owners")
	}
	// Freeze tracking before construction and before the first genuine write.
	// Rename borrows its coordinator from this exact reauthentication owner.
	c.OTP.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordVerification.Native.Coordinator.TrackLifecyclePositions = true
	c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
}

func installReferenceUsernamePrivacyExportHistory(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	const first = 4700
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.CredentialMigrationSource{Base: source, Version: 11}
	source = kernel.AccountMigrationSource{Base: source, Version: 12}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load native username capture histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native username capture history before signup", migration.Name(), err)
			}
		}
	}
}

type referenceUsernamePrivacyCall func(method, path string, body any, key, csrf string, cookies []*http.Cookie) (*http.Response, []byte)

func referenceUsernamePrivacyPasswordSuccessor(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, origin string, expected identity.UserID, call referenceUsernamePrivacyCall) organizationTestHuman {
	t.Helper()
	r, data := call(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "", nil)
	var flow sessionhttp.PreAuthResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued || flow.FlowID == "" {
		t.Fatal("post-rename password signin requires a genuine new flow")
	}
	r, data = call(http.MethodPost, "/v1/password/signin", map[string]any{
		"flowID": flow.FlowID, "identifier": "username@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset",
	}, "", "", r.Cookies())
	var signed passwordhttp.SigninResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(data, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("genuine post-rename password signin did not commit its own session", r.StatusCode)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, r.Cookies(), r.Header.Get("X-CSRF-Token"))
	if target.user != expected || target.sessionID != signed.SessionID {
		t.Fatal("successor password signin changed the original username subject")
	}
	token, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
		t.Fatal("successor password cookie is not primary-current", err)
	}
	bound, err := observed.Session.Bindings()
	if err != nil || bound.UserID != expected || bound.Authentication.Proof.Method != "password" {
		t.Fatal("successor lacks its genuine password authentication")
	}
	authority, err := bound.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var userVersion, credentialVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version,credential_version FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(expected)).Scan(&userVersion, &credentialVersion); err != nil || authority.User.Version != userVersion || authority.Credential.Version != credentialVersion {
		t.Fatal("successor retained pre-rename user or credential authority", err)
	}
	return target
}

func proveReferenceUsernamePrivacyExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string, subject identity.UserID, identifier identity.IdentifierID, call referenceUsernamePrivacyCall) {
	t.Helper()
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	state, err := directory.GetIdentifierState(ctx, identity.IdentifierQuery{TenantID: otpTenant, UserID: subject, MaximumIdentifiers: 128})
	if err != nil {
		t.Fatal("read genuine post-rename public directory", err)
	}
	var current identity.Identifier
	for i, candidate := range state.Identifiers {
		if candidate.Kind == identity.IdentifierUsername {
			if current.ID != "" || candidate.ID != identifier || candidate.CanonicalValue != "renamed-name" || candidate.DisplayValue != "renamed-name" || candidate.Verified || candidate.Primary || state.Verifications[i].State != identity.VerificationPending {
				t.Fatal("actual rename lost its current username or fabricated verification")
			}
			current = candidate
		}
	}
	if current.ID == "" {
		t.Fatal("actual protected rename left no current username")
	}
	var frontier uint64
	var retirements int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT l.position,(SELECT count(*) FROM identity.identifier_retirements r WHERE r.tenant_id=l.tenant_id AND r.user_id=l.user_id)
 FROM identity.lifecycle_positions l WHERE l.tenant_id=$1 AND l.user_id=$2`, otpTenant, string(subject)).Scan(&frontier, &retirements); err != nil || frontier == 0 || retirements != 1 {
		t.Fatal("genuine tracked signup and rename did not retain the predecessor retirement", err)
	}
	target := referenceUsernamePrivacyPasswordSuccessor(t, ctx, f, features, origin, subject, call)
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xed})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{kernel.NewIdentityWithUsernamePrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, f.config, target, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("original username export returned no worker custody")
	}
	cut, selected := lease.Snapshot.Contributor("identity")
	if !selected || cut.Checkpoint.Position <= frontier || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 || lease.Job.UserID != subject {
		t.Fatal("original snapshot lost the tracked successor username cut")
	}
	usernameRow, err := json.Marshal(struct {
		ID       identity.IdentifierID `json:"identifier_id"`
		Kind     string                `json:"kind"`
		Value    string                `json:"value"`
		Verified bool                  `json:"verified"`
		Primary  bool                  `json:"primary"`
	}{current.ID, "username", "renamed-name", false, false})
	if err != nil {
		t.Fatal(err)
	}
	expected := append([]byte{'['}, staged.IdentityRow...)
	expected = append(expected, ',')
	expected = append(expected, usernameRow...)
	expected = append(expected, ']')
	// A later genuine native signin advances the live subject. Recover the
	// original encrypted bytes through this same lease, never current-state IO.
	later := referenceUsernamePrivacyPasswordSuccessor(t, ctx, f, features, origin, subject, call)
	if later.sessionID == target.sessionID {
		t.Fatal("later password signin reused the original successor session")
	}
	var latest uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT position FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(subject)).Scan(&latest); err != nil || latest <= cut.Checkpoint.Position {
		t.Fatal("later native signin did not advance beyond the fixed username cut", err)
	}
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity", uint64(len(expected)), &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != cut.Checkpoint || fragment.ObservedCheckpoint != cut.Checkpoint || fragment.ContentLength != uint64(len(expected)) || fragment.ContentDigest != sha256.Sum256(expected) || !bytes.Equal(content.Bytes(), expected) {
		t.Fatal("retained encrypted username fragment changed the original profile/current-username allowlist", err)
	}
	if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("username fragment did not authenticate against its original cut", err)
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(content.Bytes(), &rows) != nil || len(rows) != 2 || len(rows[1]) != 5 || rows[1]["verified_at"] != nil || string(rows[1]["verified"]) != "false" {
		t.Fatal("username export invented verification or leaked nonportable identifier metadata")
	}
	for _, excluded := range []string{"Straße", "strasse", "username@example.invalid", "normalization", "credential", "retirement"} {
		if bytes.Contains(content.Bytes(), []byte(excluded)) {
			t.Fatal("username export exposed predecessor, contact or internal data")
		}
	}
	proveRegistrationSessionLogout(t, ctx, client, base, origin, later.cookies, later.csrf, later.sessionID, f, features)
}
