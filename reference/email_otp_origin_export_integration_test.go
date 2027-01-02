//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// referenceOTPOriginEmailExportFixture proves the email history export over
// the OTP store's delivery origins in the graph that composes the OTP
// anonymization completion: a genuine anonymous email OTP sign-in send to
// the anonymization target is exported through its origin, while the
// target's anonymous SMS sign-in send is not, and the completion then erases
// those origins.
type referenceOTPOriginEmailExportFixture struct{}

func (*referenceOTPOriginEmailExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	(&referenceEmailDeliveryMetadataExportFixture{}).configure(t, c)
	if c.HTTPEmailSignin == nil {
		c.HTTPEmailSignin = &reference.HTTPEmailSigninConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9, TargetID: "login", Address: c.PasswordSignin.Native.Address}
	}
}

// install adds the export histories the anonymization graph lacks. That graph
// already installs the privacy admission, and with settlement the export jobs
// and worker, so each step runs only when its own object is absent, as the
// local archive fixture does for its projections.
func (*referenceOTPOriginEmailExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	const first = 4700
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	source = kernel.EmailVerificationHistoryMigrationSource{Base: source, Version: first + 7}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load the export histories", err)
	}
	markers := map[string]string{
		"identity_privacy_admission":           `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity.users') AND attname='privacy_epoch' AND NOT attisdropped)`,
		"identity_privacy_export_jobs":         `SELECT pg_catalog.to_regclass('identity.privacy_export_jobs') IS NOT NULL`,
		"identity_lifecycle_positions":         `SELECT pg_catalog.to_regclass('identity.lifecycle_positions') IS NOT NULL`,
		"identity_privacy_export_fragments":    `SELECT pg_catalog.to_regclass('identity.privacy_export_fragments') IS NOT NULL`,
		"identity_privacy_export_worker_lease": `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity.privacy_export_jobs') AND attname='worker_generation' AND NOT attisdropped)`,
		"identity_email_verification_history":  `SELECT pg_catalog.to_regclass('identity.email_verification_tracking') IS NOT NULL`,
	}
	leased := false
	for _, migration := range history {
		if migration.Version() < first {
			continue
		}
		name := migration.Name()
		if name == "identity_privacy_export_worker_validate" {
			// Validation belongs to the lease step: an installed worker
			// history was validated with it.
			if !leased {
				continue
			}
		} else {
			marker, ok := markers[name]
			if !ok {
				t.Fatal("unexpected export history step", name)
			}
			var installed bool
			if err := f.pool.Raw().QueryRow(ctx, marker).Scan(&installed); err != nil {
				t.Fatal("inspect the export history", name, err)
			}
			if installed {
				continue
			}
			leased = leased || name == "identity_privacy_export_worker_lease"
		}
		if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the export history", name, err)
		}
	}
	base := deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 1250, WorkerVersion: 1251, PolicyVersion: 1252, KeyedVersion: 1253, StateVersion: 1254}
	subject, err := (deliverypg.EmailExportSubjectIndexMigrationSource{Base: base, Version: 4801}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, subject[len(subject)-1].UpSQL()); err != nil {
		t.Fatal("concurrent export subject index", err)
	}
}

// prove sends the target one genuine anonymous email OTP sign-in code and
// exports the target's email history with WithOTPDeliveryOrigins. The SMS
// sign-in seeded before it must already hold its origin.
func (*referenceOTPOriginEmailExportFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, client *http.Client, base, origin string, target organizationTestHuman, password string) {
	t.Helper()
	db := f.pool.Raw()
	var address string
	if err := db.QueryRow(ctx, `SELECT canonical_value FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email' AND verified`, otpTenant, string(target.user)).Scan(&address); err != nil {
		t.Fatal("the target's verified email is unavailable", err)
	}
	call := func(path string, body any, cookies []*http.Cookie, key string) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("anonymous email OTP request", err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closed := response.Body.Close(); err != nil || closed != nil || len(wire) > 16384 {
			t.Fatal("anonymous email OTP response bounds or cleanup")
		}
		return response, wire
	}
	r, wire := call("/v1/session/preauth-issue", map[string]any{"remember": false}, nil, "")
	var flow struct {
		Issued bool   `json:"issued"`
		FlowID string `json:"flowID"`
	}
	if r.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || len(r.Cookies()) != 2 {
		t.Fatal("anonymous email OTP initiation for the target failed", r.StatusCode)
	}
	r, wire = call("/v1/otp/send", map[string]any{"flowID": flow.FlowID, "email": address}, r.Cookies(), "anonymization-target-email-send")
	var sent struct {
		Accepted      bool   `json:"accepted"`
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
	}
	if r.StatusCode != http.StatusAccepted || json.Unmarshal(wire, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.CommandID == "" {
		t.Fatal("anonymous email OTP send to the target was not committed", r.StatusCode, string(wire))
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(sent.CommandID)
	if err != nil || len(command) != 16 {
		t.Fatal("email OTP send command ID", err)
	}
	// The real sends: the email sign-in's intent is bound to the target only
	// through its origin, and the earlier SMS sign-in has one too.
	var emailIntent, smsIntent string
	if err := db.QueryRow(ctx, `SELECT d.effect_id FROM identity.delivery_intents d
 JOIN otp_store.user_anonymize_delivery_origins o ON (o.tenant_id,o.command_id,o.command_purpose,o.effect_id)=(d.tenant_id,d.command_id,d.command_purpose,d.effect_id)
 WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.purpose='otp-signin' AND o.user_id=$3 AND d.subject_id<>o.user_id`, otpTenant, command, string(target.user)).Scan(&emailIntent); err != nil {
		t.Fatal("the email OTP sign-in recorded no origin for the target", err)
	}
	if err := db.QueryRow(ctx, `SELECT d.effect_id FROM identity.delivery_intents d
 JOIN otp_store.user_anonymize_delivery_origins o ON (o.tenant_id,o.command_id,o.command_purpose,o.effect_id)=(d.tenant_id,d.command_id,d.command_purpose,d.effect_id)
 WHERE d.tenant_id=$1 AND d.command_id<>$2 AND d.purpose='otp-signin' AND o.user_id=$3`, otpTenant, command, string(target.user)).Scan(&smsIntent); err != nil {
		t.Fatal("the SMS OTP sign-in recorded no origin for the target", err)
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour, password, otpOriginExportEvidence(t), otpOriginExportProjections(t, c))
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/email", 8<<20, &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentDigest != sha256.Sum256(content.Bytes()) {
		t.Fatal("genuine email fragment unavailable", err)
	}
	var projection referenceEmailDeliveryProjection
	if json.Unmarshal(content.Bytes(), &projection) != nil || projection.Schema != "identity.email.lifecycle-export.v1" {
		t.Fatal("email export schema absent")
	}
	exported := map[string]string{}
	for _, intent := range projection.Delivery {
		if _, seen := exported[intent.IntentID]; seen {
			t.Fatal("an intent was exported twice", intent.IntentID)
		}
		exported[intent.IntentID] = intent.Purpose
	}
	if exported[emailIntent] != "otp-signin" {
		t.Fatal("the anonymous email OTP sign-in was not exported through its origin", len(projection.Delivery))
	}
	if _, ok := exported[smsIntent]; ok {
		t.Fatal("the anonymous SMS OTP sign-in entered the email export")
	}
	t.Logf("OTP-origin email export: %d intents exported; anonymous email sign-in included through its origin, anonymous SMS sign-in excluded", len(projection.Delivery))
}

// refuseAfterTOTP proves the refusal the export step was moved ahead of: once
// the target has a TOTP factor, the same password-only reauthentication for
// an export child is forbidden and admits no export job.
func (*referenceOTPOriginEmailExportFixture) refuseAfterTOTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, password string) {
	t.Helper()
	jobs := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_jobs WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := jobs()
	err := requestReauthRefusedReferencePrivacyExport(t, ctx, f, features, c, target, password, otpOriginExportEvidence(t), otpOriginExportProjections(t, c))
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) {
		t.Fatalf("a TOTP-enrolled target's password-only export reauthentication was not forbidden: %T %v", err, err)
	}
	if after := jobs(); after != before {
		t.Fatal("a forbidden reauthentication admitted an export job", before, after)
	}
	t.Log("TOTP-enrolled target: password-only export reauthentication forbidden, no export job admitted")
}

func otpOriginExportEvidence(t *testing.T) []identity.PrivacyExportEvidenceKey {
	t.Helper()
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xde})
	if err != nil {
		t.Fatal(err)
	}
	return []identity.PrivacyExportEvidenceKey{key}
}

// otpOriginExportProjections builds the combined email export over the OTP
// store's delivery origins, with every other owner absent.
func otpOriginExportProjections(t *testing.T, c reference.StoreConfiguration) []kernel.Contributor {
	t.Helper()
	source, err := deliverypg.NewEmailDeliveryMetadataSource(c.Delivery.Enqueue.Custody.Deployment, c.Delivery.Templates)
	if err != nil {
		t.Fatal(err)
	}
	email, err := kernel.NewEmailWithDeliveryHistoryPrivacyExportContributor(source, kernel.WithOTPDeliveryOrigins("otp_store"))
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{email}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/email" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	return projections
}
