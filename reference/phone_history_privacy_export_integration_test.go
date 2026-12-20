//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresPhoneHistoryExportAfterReplacement(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneChange: true, phoneHistoryPrivacyExport: &referencePhoneHistoryPrivacyExportFixture{}}, true)
}

func TestReferencePostgresPhoneHistoryExportAfterRemoval(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneOTP: "browser", phoneRemoval: "native", phoneHistoryPrivacyExport: &referencePhoneHistoryPrivacyExportFixture{removed: true}}, true)
}

type referencePhoneHistoryPrivacyExportFixture struct {
	removed   bool
	staged    referenceStagedPrivacyExport
	content   []byte
	fragment  identity.PrivacyExportFragmentV1
	envelopes [32]byte
}

func (*referencePhoneHistoryPrivacyExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	(&referenceContactPrivacyExportFixture{}).configure(t, c)
	for _, coordinator := range []*kernel.CoordinatorConfig{&c.PasswordSignup.Native.Coordinator, &c.PasswordVerification.Native.Coordinator, &c.PasswordSignin.Native.Coordinator, &c.Session.Native.Execution.Coordinator, &c.OTP.Coordinator} {
		coordinator.TrackPhoneVerificationHistory = true
	}
}

func (*referencePhoneHistoryPrivacyExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	(&referenceContactPrivacyExportFixture{}).install(t, ctx, f)
	history, err := (kernel.PhoneVerificationHistoryMigrationSource{Base: kernel.LifecyclePositionMigrationSource{Base: kernel.MigrationSource{}, Version: 4702}, Version: 4706}).Load(ctx)
	if err != nil {
		t.Fatal("load empty native phone verification history", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install phone history before actual selected signup", err)
	}
}

type referencePhoneHistoryProjection struct {
	Schema      string `json:"schema"`
	Identifiers []struct {
		ID     string `json:"identifier_id"`
		Number string `json:"canonical_value"`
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

func phoneHistoryReferenceProjections() []kernel.Contributor {
	projections := []kernel.Contributor{kernel.NewPhoneWithVerificationHistoryPrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/phone" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	return projections
}

func (p *referencePhoneHistoryPrivacyExportFixture) capture(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, fresh func(...string) ([]*http.Cookie, string)) (referenceStagedPrivacyExport, identity.PrivacyExportFragmentV1, []byte, referencePhoneHistoryProjection) {
	t.Helper()
	cookies, csrf := fresh()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if target.user != user {
		t.Fatal("phone export changed its actual authenticated subject")
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xdb})
	if err != nil {
		t.Fatal(err)
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour, "synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, phoneHistoryReferenceProjections())
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/phone", 1<<20, &content)
	if err != nil || fragment.ContributorID != "identity/phone" || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentLength != uint64(content.Len()) || fragment.ContentDigest != sha256.Sum256(content.Bytes()) {
		t.Fatal("actual history did not reopen its original encrypted fragment", err)
	}
	lease, valid := staged.Lease.Record()
	if !valid || lease.Job.UserID != user || lease.Job.TenantID != otpTenant || lease.Snapshot.ValidateFragment(fragment, content.Bytes(), 1<<20) != nil {
		t.Fatal("phone history lost exact snapshot, policy, contributor or digest custody")
	}
	var projection referencePhoneHistoryProjection
	if json.Unmarshal(content.Bytes(), &projection) != nil || projection.Schema != "identity.phone.verification-history.v1" {
		t.Fatal("selected phone history schema was not retained")
	}
	return staged, fragment, bytes.Clone(content.Bytes()), projection
}

func (p *referencePhoneHistoryPrivacyExportFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	var covered, transitions int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.phone_verification_tracking WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.phone_verification_history WHERE tenant_id=$1 AND user_id=$2)`, otpTenant, string(user)).Scan(&covered, &transitions); err != nil || covered != 1 || transitions != 2 {
		t.Fatal("actual signup coverage and genuine phone enrollment/verification did not retain two native transitions", covered, transitions, err)
	}
	var initial referencePhoneHistoryProjection
	p.staged, p.fragment, p.content, initial = p.capture(t, ctx, f, features, c, user, fresh)
	if len(initial.Identifiers) != 1 || initial.Identifiers[0].Number != "+12025550123" || len(initial.History) != 2 || initial.History[0].State != "pending" || initial.History[0].Version != 1 || initial.History[0].Verification != 1 || initial.History[1].State != "verified" || initial.History[1].Version != 2 || initial.History[1].Verification != 2 || initial.History[0].Command == initial.History[1].Command || initial.History[0].VerifiedAt != "" || initial.History[1].VerifiedAt == "" {
		t.Fatal("genuine enrollment and OTP verification did not retain their exact separate native history")
	}
	for _, row := range initial.History {
		if row.ID != initial.Identifiers[0].ID || row.Removed {
			t.Fatal("verified source lost exact native identifier binding")
		}
		if _, err := identity.ParseCommandID(row.Command); err != nil {
			t.Fatal("history command is not the native original")
		}
		at, err := time.Parse(time.RFC3339Nano, row.At)
		if err != nil || at.Nanosecond()%1000 != 0 {
			t.Fatal("phone history did not retain native microsecond time")
		}
	}
	p.envelopes = phoneHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged)
	for range 2 {
		var original bytes.Buffer
		fragment, err := p.staged.Reader.ReadStaged(ctx, p.staged.Lease, "identity/phone", 1<<20, &original)
		if err != nil || fragment != p.fragment || !bytes.Equal(original.Bytes(), p.content) {
			t.Fatal("original authorized worker changed its retained phone history", err)
		}
	}
}

func (p *referencePhoneHistoryPrivacyExportFixture) terminal(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	if phoneHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged) != p.envelopes {
		t.Fatal("later actual phone mutation rewrote original encrypted fragment bytes")
	}
	// The native worker compares current user/authority versions with the
	// admitted snapshot. Retained bytes cannot renew pre-mutation disclosure.
	var denied bytes.Buffer
	if _, err := p.staged.Reader.ReadStaged(ctx, p.staged.Lease, "identity/phone", 1<<20, &denied); err == nil || denied.Len() != 0 {
		t.Fatal("actual phone mutation renewed stale original snapshot disclosure")
	}
	_, _, _, projection := p.capture(t, ctx, f, features, c, user, fresh)
	if len(projection.History) != 3 || projection.History[2].Version != 3 || projection.History[2].Verification != 3 || projection.History[2].Removed != p.removed {
		t.Fatal("actual replacement/removal, rollback or exact retry changed native history cardinality")
	}
	if p.removed {
		if len(projection.Identifiers) != 0 || projection.History[2].State != "revoked" {
			t.Fatal("actual removal lost its retained verification history")
		}
	} else if len(projection.Identifiers) != 1 || projection.Identifiers[0].Number != "+12025550125" || projection.History[2].State != "verified" {
		t.Fatal("actual phone replacement did not retain canonical successor and verified history")
	}
	if phoneHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged) != p.envelopes {
		t.Fatal("new snapshot rewrote the frozen earlier phone fragment")
	}
}

func phoneHistoryRetainedEnvelopeDigest(t *testing.T, ctx context.Context, f liveStores, staged referenceStagedPrivacyExport) [32]byte {
	t.Helper()
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("missing original phone job custody")
	}
	rows, err := f.pool.Raw().Query(ctx, `SELECT ordinal,envelope FROM identity.privacy_export_fragments
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND contributor_id='identity/phone'
 ORDER BY ordinal LIMIT 3`, string(lease.Job.TenantID), string(lease.Job.UserID), string(lease.Job.ExportID))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	digest := sha256.New()
	count := 0
	for rows.Next() {
		var ordinal int32
		var envelope []byte
		if rows.Scan(&ordinal, &envelope) != nil || ordinal != int32(count) || count >= 2 || len(envelope) == 0 || len(envelope) > 1<<20 {
			clear(envelope)
			t.Fatal("original phone fragment lost its exact bounded header/chunk framing")
		}
		var frame [8]byte
		binary.BigEndian.PutUint32(frame[:4], uint32(ordinal))
		binary.BigEndian.PutUint32(frame[4:], uint32(len(envelope)))
		_, _ = digest.Write(frame[:])
		_, _ = digest.Write(envelope)
		clear(envelope)
		count++
	}
	if rows.Err() != nil || count != 2 {
		t.Fatal("original phone envelope was missing, partial or duplicated")
	}
	var result [32]byte
	_ = digest.Sum(result[:0])
	return result
}
