//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-migrations/v3"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// Only the real standalone WebAuthn projection is qualified. The other 22
// historical projection probes remain explicitly test-only absences; this is
// neither full native-owner coverage nor a public privacy HTTP route test.
func TestReferencePostgresStandaloneWebAuthnProtectedPrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, webauthnDevicePrivacyExport: true,
	}, true)
}

func installReferenceWebAuthnDevicePrivacyHistory(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	// This fresh fixture installs the native histories before genuine signup;
	// no positive position or native credential is seeded or backfilled.
	const first = 4600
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
		t.Fatal("load original protected WebAuthn capture histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install original protected capture history", migration.Name(), err)
			}
		}
	}
	// Each concurrent suffix runs alone on one dedicated migration connection.
	conn, err := f.pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET lock_timeout='5s'"); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(context.WithoutCancel(ctx), "RESET lock_timeout")
	for _, native := range []migrations.Source{
		webauthnpg.MigrationSource{},
		webauthnpg.PrivacyDeviceRegistrationMigrationSource{Version: 7},
		webauthnpg.PrivacyDevicePasskeyProvenanceMigrationSource{Version: 8},
	} {
		steps, err := native.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := conn.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install original native WebAuthn history", step.Name(), err)
			}
		}
	}
}

// The standalone public Store uses a trusted service actor. This fixture grants
// only the two native enrollment operations after deriving its exact subject
// from a current genuine password cookie; it grants no privacy admission.
type referenceStandaloneDevicePolicy struct{ user identity.UserID }

func (p referenceStandaloneDevicePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	allowed := c.PolicyRevision == 9 && r.Tenant == otpTenant &&
		r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == authorization.SubjectID(p.user) &&
		(r.Action == "webauthn.begin-create" || r.Action == "webauthn.register")
	if allowed {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func registerReferenceStandaloneDevice(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, rawID []byte) time.Time {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil || len(target.cookies) != 1 || c.PasswordVerification == nil {
		t.Fatal("native standalone enrollment requires the genuine password owner and browser", err)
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
		t.Fatal("standalone enrollment requires the original current authenticated cookie", err)
	}
	bound, err := observed.Session.Bindings()
	if err != nil || bound.UserID != target.user || bound.SessionID != target.sessionID || bound.Authentication.Proof.Method != "password" {
		t.Fatal("standalone enrollment lost the actual browser's subject", err)
	}
	coordinator := c.PasswordVerification.Native.Coordinator
	coordinator.TrackLifecyclePositions = true
	query := *coordinator.QueryPolicy
	query.PolicyVersion = 9
	query.Authorization = referenceStandaloneDevicePolicy{user: bound.UserID}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	native, err := webauthnpg.New(f.pool, webauthnpg.Config{Coordinator: coordinator, PolicyID: "reference-standalone-device", PolicyVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{0xd7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const rp = "identity.example"
	const origin = "https://identity.example"
	service, err := webauthn.New(webauthn.Config{TenantID: otpTenant,
		RelyingParty: webauthn.RelyingParty{ID: rp, Name: "Synthetic standalone device", Origins: []string{origin}, Version: 1},
		ChallengeKey: key, MaximumDuration: 10 * time.Second}, webauthn.Dependencies{Store: native})
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() webauthn.CeremonyContext {
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return webauthn.CeremonyContext{CommandID: command, TenantID: otpTenant, UserID: bound.UserID,
			ActorID: identity.ActorID(bound.UserID), CorrelationID: "reference-standalone-device"}
	}
	options, err := service.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: fresh(),
		UserHandle: bytes.Repeat([]byte{0xd8}, 32), Origin: origin})
	if err != nil {
		t.Fatal("actual standalone BeginRegistration", err)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("standalone registration options lost native custody")
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	response := referencePasskeyRegistration(t, signer, rawID, referencePasskeyChallenge(t, ctx, options.TransferJSON))
	verifiedContext := fresh()
	verified, err := service.VerifyRegistration(ctx, webauthn.VerifyRegistrationRequest{Context: verifiedContext,
		CeremonyID: ceremony.ID, Origin: origin, Response: response, ExpectedVersion: 1})
	if err != nil {
		t.Fatal("actual standalone VerifyRegistration", err)
	}
	if _, ok := verified.Credential(); !ok {
		t.Fatal("standalone writer did not acknowledge a committed credential")
	}
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(verifiedContext.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var createdAt time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT terminal_at FROM identity.commands
 WHERE tenant_id=$1 AND purpose='webauthn.register' AND command_id=$2 AND state='committed'`,
		otpTenant, commandBytes).Scan(&createdAt); err != nil {
		t.Fatal("actual native registration has no exact committed terminal timestamp", err)
	}
	return createdAt.UTC()
}

func proveReferenceWebAuthnDevicePrivacyExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	target := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "standalone-device-privacy")
	rawID := []byte("synthetic-standalone-device-before-cut")
	createdAt := registerReferenceStandaloneDevice(t, ctx, f, features, c, target, rawID)
	digest := sha256.Sum256(rawID)
	framed := append([]byte("webauthn/privacy-device-id/v1\x00"), binary.BigEndian.AppendUint32(nil, uint32(len("identity.example")))...)
	framed = append(framed, "identity.example"...)
	framed = binary.BigEndian.AppendUint32(framed, uint32(len(digest)))
	framed = append(framed, digest[:]...)
	portableDigest := sha256.Sum256(framed)
	expected, err := json.Marshal([]struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		CreatedAt string `json:"created_at"`
	}{{base64.RawURLEncoding.EncodeToString(portableDigest[:]), "webauthn", createdAt.Format(time.RFC3339Nano)}})
	if err != nil {
		t.Fatal(err)
	}
	projection, err := webauthnpg.NewDevicePrivacyExportContributor(webauthnpg.DevicePrivacyExportConfig{MaximumDuration: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{projection}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "webauthn" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xec})
	if err != nil {
		t.Fatal(err)
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid || lease.Generation != 1 || lease.Job.UserID != target.user {
		t.Fatal("genuine protected admission lost original single-claim custody")
	}
	cut, selected := lease.Snapshot.Contributor("webauthn")
	if !selected || cut.Checkpoint.Position == 0 || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		t.Fatal("genuine protected request lost the tracked standalone WebAuthn cut")
	}
	// Mutate through the same actual public enrollment service after Stage,
	// without requesting a second export or obtaining another worker lease.
	registerReferenceStandaloneDevice(t, ctx, f, features, c, target, []byte("synthetic-standalone-device-after-cut"))
	var currentFrontier uint64
	var currentDevices int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT l.position,
 (SELECT count(*) FROM webauthn.credentials c WHERE c.tenant_id=l.tenant_id AND c.user_id=l.user_id)
 FROM identity.lifecycle_positions l WHERE l.tenant_id=$1 AND l.user_id=$2`, otpTenant, string(target.user)).Scan(&currentFrontier, &currentDevices); err != nil || currentFrontier <= cut.Checkpoint.Position || currentDevices != 2 {
		t.Fatal("later real standalone enrollment did not advance beyond the original cut", err)
	}
	reader, err := kernel.NewPrivacyExportWorkerFragmentReader(staged.Store, kernel.PrivacyExportWorkerFragmentReaderConfig{
		WrappingKeyReference: "reference-local-erasure-fragments", WrappingKeys: map[string][]byte{
			"reference-local-erasure-fragments": bytes.Repeat([]byte{0xe8}, 32),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var content bytes.Buffer
	fragment, err := reader.ReadStaged(ctx, staged.Lease, "webauthn", uint64(len(expected)), &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != cut.Checkpoint || fragment.ObservedCheckpoint != cut.Checkpoint || fragment.ContentLength != uint64(len(expected)) || fragment.ContentDigest != sha256.Sum256(expected) || !bytes.Equal(content.Bytes(), expected) {
		t.Fatal("reopened encrypted standalone fragment lost the exact original pre-mutation portable row", err)
	}
	if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("reopened standalone fragment did not authenticate against the original snapshot", err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(content.Bytes(), &rows); err != nil || len(rows) != 1 || len(rows[0]) != 3 || rows[0]["id"] == nil || rows[0]["kind"] == nil || rows[0]["created_at"] == nil {
		t.Fatal("standalone fragment emitted material outside the portable device allowlist", err)
	}
}
