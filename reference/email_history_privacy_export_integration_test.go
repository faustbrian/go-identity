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
)

func TestReferencePostgresEmailVerificationHistoryExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailManagementResend: true, emailChangeCase: "graph", emailHistoryPrivacyExport: &referenceEmailHistoryPrivacyExportFixture{}}, true)
}

type referenceEmailHistoryPrivacyExportFixture struct {
	staged      referenceStagedPrivacyExport
	fragment    identity.PrivacyExportFragmentV1
	content     []byte
	ciphertext  [32]byte
	projections func(*testing.T) []kernel.Contributor
}

func (*referenceEmailHistoryPrivacyExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	for _, owner := range []*kernel.CoordinatorConfig{&c.PasswordSignup.Native.Coordinator, &c.PasswordVerification.Native.Coordinator, &c.PasswordSignin.Native.Coordinator, &c.Session.Native.Execution.Coordinator, &c.OTP.Coordinator} {
		owner.TrackLifecyclePositions = true
		owner.TrackEmailVerificationHistory = true
	}
}

func (*referenceEmailHistoryPrivacyExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	(&referenceContactPrivacyExportFixture{}).install(t, ctx, f)
	steps, err := (kernel.EmailVerificationHistoryMigrationSource{Base: kernel.LifecyclePositionMigrationSource{Base: kernel.MigrationSource{}, Version: 4702}, Version: 4707}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, steps[len(steps)-1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

type referenceEmailHistoryProjection struct {
	Schema      string `json:"schema"`
	Identifiers []struct {
		ID    string `json:"identifier_id"`
		Value string `json:"canonical_value"`
	} `json:"identifiers"`
	History []struct {
		ID           string `json:"identifier_id"`
		Command      string `json:"command_id"`
		Version      uint64 `json:"identifier_version"`
		Verification uint64 `json:"verification_version"`
		State        string `json:"state"`
		Removed      bool   `json:"removed"`
		At           string `json:"recorded_at"`
		VerifiedAt   string `json:"verified_at"`
	} `json:"verification_history"`
}

func emailHistoryReferenceProjections() []kernel.Contributor {
	projections := []kernel.Contributor{kernel.NewEmailWithVerificationHistoryPrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/email" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	return projections
}

func (p *referenceEmailHistoryPrivacyExportFixture) capture(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, cookies []*http.Cookie, csrf string) (referenceStagedPrivacyExport, identity.PrivacyExportFragmentV1, []byte, referenceEmailHistoryProjection) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if target.user != user {
		t.Fatal("email history changed original subject")
	}
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xda})
	if err != nil {
		t.Fatal(err)
	}
	projections := emailHistoryReferenceProjections()
	if p.projections != nil {
		projections = p.projections(t)
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour, "synthetic-registration-password", []identity.PrivacyExportEvidenceKey{key}, projections)
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/email", 1<<20, &content)
	if err != nil || fragment.ContributorID != "identity/email" || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentLength != uint64(content.Len()) || fragment.ContentDigest != sha256.Sum256(content.Bytes()) {
		t.Fatal("actual email history did not reopen original encrypted fragment", err)
	}
	lease, valid := staged.Lease.Record()
	if !valid || lease.Job.UserID != user || lease.Job.TenantID != otpTenant || lease.Snapshot.ValidateFragment(fragment, content.Bytes(), 1<<20) != nil {
		t.Fatal("email history lost original snapshot/policy/digest binding")
	}
	var projection referenceEmailHistoryProjection
	if json.Unmarshal(content.Bytes(), &projection) != nil || projection.Schema != "identity.email.verification-history.v1" {
		t.Fatal("selected email history schema missing")
	}
	return staged, fragment, bytes.Clone(content.Bytes()), projection
}

func (p *referenceEmailHistoryPrivacyExportFixture) before(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	var transitions int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.email_verification_history WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&transitions); err != nil || transitions != 2 {
		t.Fatal("original signup confirmation must append its actual second transition", transitions, err)
	}
	var projection referenceEmailHistoryProjection
	p.staged, p.fragment, p.content, projection = p.capture(t, ctx, f, features, c, user, cookies, csrf)
	if len(projection.Identifiers) != 1 || projection.Identifiers[0].Value != "registered@example.invalid" || len(projection.History) != 2 || projection.History[0].State != "pending" || projection.History[0].Version != 1 || projection.History[0].Verification != 1 || projection.History[1].State != "verified" || projection.History[1].Version != 2 || projection.History[1].Verification != 2 || projection.History[0].Command == projection.History[1].Command {
		t.Fatal("real signup/confirmation did not retain exact original transitions")
	}
	p.ciphertext = emailHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged)
	for range 2 {
		var original bytes.Buffer
		fragment, err := p.staged.Reader.ReadStaged(ctx, p.staged.Lease, "identity/email", 1<<20, &original)
		if err != nil || fragment != p.fragment || !bytes.Equal(original.Bytes(), p.content) {
			t.Fatal("authorized original read changed retained email history", err)
		}
	}
}

func (p *referenceEmailHistoryPrivacyExportFixture) after(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if emailHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged) != p.ciphertext {
		t.Fatal("actual email mutation rewrote original encrypted fragment")
	}
	var denied bytes.Buffer
	if _, err := p.staged.Reader.ReadStaged(ctx, p.staged.Lease, "identity/email", 1<<20, &denied); err == nil || denied.Len() != 0 {
		t.Fatal("stale original snapshot renewed disclosure after managed mutations")
	}
	_, _, _, projection := p.capture(t, ctx, f, features, c, user, cookies, csrf)
	if len(projection.Identifiers) != 2 || len(projection.History) != 5 {
		t.Fatal("managed attachment/resend/confirmation history did not join original signup", len(projection.Identifiers), len(projection.History))
	}
	for _, row := range projection.History {
		if _, err := identity.ParseCommandID(row.Command); err != nil || row.Removed {
			t.Fatal("history lost original committed command")
		}
		at, err := time.Parse(time.RFC3339Nano, row.At)
		if err != nil || at.Nanosecond()%1000 != 0 {
			t.Fatal("history lost native timestamp")
		}
	}
	if emailHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged) != p.ciphertext {
		t.Fatal("later actual mutation rewrote original encrypted fragment")
	}
}
