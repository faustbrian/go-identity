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
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresEmailDeliveryMetadataExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailManagementResend: true, emailChangeCase: "graph", emailDeliveryMetadataExport: &referenceEmailDeliveryMetadataExportFixture{}}, true)
}

type referenceEmailDeliveryMetadataExportFixture struct {
	user       identity.UserID
	staged     referenceStagedPrivacyExport
	fragment   identity.PrivacyExportFragmentV1
	content    []byte
	managed    kernel.EmailDeliveryIntentMetadata
	ciphertext [32]byte
}

func (*referenceEmailDeliveryMetadataExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	(&referenceEmailHistoryPrivacyExportFixture{}).configure(t, c)
}
func (*referenceEmailDeliveryMetadataExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	(&referenceEmailHistoryPrivacyExportFixture{}).install(t, ctx, f)
	base := deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 1250, WorkerVersion: 1251, PolicyVersion: 1252, KeyedVersion: 1253, StateVersion: 1254}
	steps, err := (deliverypg.EmailMetadataExportIndexMigrationSource{Base: base, Version: 4800}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, steps[len(steps)-1].UpSQL()); err != nil {
		t.Fatal("concurrent retained metadata index", err)
	}
	subject, err := (deliverypg.EmailExportSubjectIndexMigrationSource{Base: base, Version: 4801}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, subject[len(subject)-1].UpSQL()); err != nil {
		t.Fatal("concurrent export subject index", err)
	}
}

type referenceEmailDeliveryProjection struct {
	Schema      string                               `json:"schema"`
	Identifiers []json.RawMessage                    `json:"identifiers"`
	History     []json.RawMessage                    `json:"verification_history"`
	Delivery    []kernel.EmailDeliveryIntentMetadata `json:"delivery_history"`
}

func (*referenceEmailDeliveryMetadataExportFixture) capture(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, cookies []*http.Cookie, csrf string) (referenceStagedPrivacyExport, identity.PrivacyExportFragmentV1, []byte, referenceEmailDeliveryProjection) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if target.user != user {
		t.Fatal("delivery export changed authenticated subject")
	}
	source, err := deliverypg.NewEmailDeliveryMetadataSource(c.Delivery.Enqueue.Custody.Deployment, c.Delivery.Templates)
	if err != nil {
		t.Fatal(err)
	}
	email, err := kernel.NewEmailWithDeliveryHistoryPrivacyExportContributor(source)
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{email}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity/email" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xdb})
	if err != nil {
		t.Fatal(err)
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour, "synthetic-registration-password", []identity.PrivacyExportEvidenceKey{key}, projections)
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/email", 1<<20, &content)
	if err != nil || fragment.ContributorID != "identity/email" || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentDigest != sha256.Sum256(content.Bytes()) {
		t.Fatal("actual combined email fragment unavailable", err)
	}
	lease, valid := staged.Lease.Record()
	if !valid || lease.Job.UserID != user || lease.Snapshot.ValidateFragment(fragment, content.Bytes(), 1<<20) != nil {
		t.Fatal("combined fragment lost original scope/cut/digest")
	}
	var projection referenceEmailDeliveryProjection
	if json.Unmarshal(content.Bytes(), &projection) != nil || projection.Schema != "identity.email.lifecycle-export.v1" {
		t.Fatal("combined schema absent")
	}
	return staged, fragment, bytes.Clone(content.Bytes()), projection
}

func (p *referenceEmailDeliveryMetadataExportFixture) before(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	p.user = user
	var data referenceEmailDeliveryProjection
	p.staged, p.fragment, p.content, data = p.capture(t, ctx, f, features, c, user, cookies, csrf)
	p.ciphertext = emailHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged)
	if len(data.Identifiers) != 2 || len(data.History) != 3 || len(data.Delivery) != 2 {
		t.Fatal("original signup/managed email scope incomplete", len(data.Identifiers), len(data.History), len(data.Delivery))
	}
	planned, accepted := 0, 0
	for _, intent := range data.Delivery {
		if intent.Purpose != "identity.email.verification-request" {
			t.Fatal("foreign purpose entered email export")
		}
		switch intent.LocalState {
		case "planned":
			if len(intent.Attempts) != 0 || intent.StatusVersion != 1 {
				t.Fatal("unsent intent acquired a fictional attempt")
			}
			planned++
			p.managed = intent
		case "submitted":
			if len(intent.Attempts) != 1 || intent.Attempts[0].Outcome != "accepted" {
				t.Fatal("genuine anonymous signup attempt was not correlated")
			}
			accepted++
		default:
			t.Fatal("unexpected original native local state")
		}
	}
	if planned != 1 || accepted != 1 {
		t.Fatal("original two native purposes/attempts unavailable")
	}
}

func (p *referenceEmailDeliveryMetadataExportFixture) after(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, cookies []*http.Cookie, csrf string) {
	t.Helper()
	var original bytes.Buffer
	fragment, err := p.staged.Reader.ReadStaged(ctx, p.staged.Lease, "identity/email", 1<<20, &original)
	if err != nil || fragment != p.fragment || !bytes.Equal(original.Bytes(), p.content) {
		t.Fatal("async attempt recaptured or replaced original frozen metadata", err)
	}
	_, _, _, data := p.capture(t, ctx, f, features, c, p.user, cookies, csrf)
	if len(data.Identifiers) != 2 || len(data.History) != 3 || len(data.Delivery) != 2 {
		t.Fatal("async delivery fabricated email mutation/history")
	}
	matched := false
	for _, intent := range data.Delivery {
		if intent.IntentID == p.managed.IntentID {
			matched = true
			if intent.CommandID != p.managed.CommandID || intent.StatusVersion <= p.managed.StatusVersion || intent.LocalState != "submitted" || len(intent.Attempts) != 1 || intent.Attempts[0].Generation != 1 || intent.Attempts[0].Number != 1 || intent.Attempts[0].Outcome != "accepted" || intent.Attempts[0].CompletedAt == nil {
				t.Fatal("actual claim/send/complete did not advance original delivery cut")
			}
		}
	}
	if !matched {
		t.Fatal("native completed intent disappeared from retained membership")
	}
	if emailHistoryRetainedEnvelopeDigest(t, ctx, f, p.staged) != p.ciphertext {
		t.Fatal("later export rewrote original encrypted delivery metadata")
	}
	var denied bytes.Buffer
	if _, err := p.staged.Reader.ReadStaged(ctx, p.staged.Lease, "identity/email", 1<<20, &denied); err == nil || denied.Len() != 0 {
		t.Fatal("superseded original privacy epoch renewed disclosure")
	}
}
