//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Real schema, real export: every intent below is persisted by the native
// delivery enqueue owner with all constraints and triggers live, and read
// back through the genuine staged email export.
func TestReferencePostgresEmailDeliveryMetadataExportPaged(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, emailGenericDeliveryExport: &referenceEmailGenericDeliveryExportFixture{}}, true)
}

// referenceEmailGenericDeliveryExportFixture proves the generic enqueue
// scoping and the paged bound on one genuine user with a verified phone.
type referenceEmailGenericDeliveryExportFixture struct{}

// genericExportEmails is above the old 128-intent bound and spans pages.
const genericExportEmails = 300

func (*referenceEmailGenericDeliveryExportFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	(&referenceEmailDeliveryMetadataExportFixture{}).configure(t, c)
}

func (*referenceEmailGenericDeliveryExportFixture) install(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	(&referenceEmailDeliveryMetadataExportFixture{}).install(t, ctx, f)
}

func (*referenceEmailGenericDeliveryExportFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, user identity.UserID, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	cookies, csrf := fresh()
	target := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if target.user != user {
		t.Fatal("generic export changed authenticated subject")
	}
	emailID := referenceVerifiedIdentifier(t, ctx, f, user, "email")
	phoneID := referenceVerifiedIdentifier(t, ctx, f, user, "phone")
	baseline := len(captureGenericEmailExport(t, ctx, f, features, c, target, c.Delivery.Templates).Delivery)
	// Register the other genuine user first: the registration helper delivers
	// the oldest pending intent, which must be its own signup link.
	other := registerCurrentAddressHuman(t, ctx, client, base, origin, "", workers, messages, "generic-export-other")

	enqueue := referenceGenericEnqueue(t, ctx, f, c, user)
	enqueued := map[string]bool{}
	for i := range genericExportEmails {
		enqueued[string(enqueue(fmt.Sprintf("generic-email-%03d", i), emailID, delivery.ChannelEmail, "otp-code"))] = true
	}
	sms := enqueue("generic-sms-notice-0001", phoneID, delivery.ChannelSMS, "phone-code")
	// Another genuine user's send to their own address never enters this
	// user's export.
	foreign := referenceGenericEnqueue(t, ctx, f, c, other.user)("generic-other-user-notice", referenceVerifiedIdentifier(t, ctx, f, other.user, "email"), delivery.ChannelEmail, "otp-code")

	exported := captureGenericEmailExport(t, ctx, f, features, c, target, c.Delivery.Templates)
	// The exported generic intents are exactly the enqueued set: a duplicate
	// and a skip at a page boundary cannot keep the count right.
	generic := map[string]bool{}
	for _, intent := range exported.Delivery {
		if intent.IntentID == string(sms) || intent.IntentID == string(foreign) {
			t.Fatal("an SMS or another user's generic send entered the email export")
		}
		if intent.Purpose != "reference.generic-notice" {
			continue
		}
		if generic[intent.IntentID] || !enqueued[intent.IntentID] {
			t.Fatal("paged export repeated or invented a generic email intent", intent.IntentID)
		}
		generic[intent.IntentID] = true
	}
	if len(generic) != len(enqueued) || len(enqueued) != genericExportEmails || len(exported.Delivery) != baseline+genericExportEmails {
		t.Fatal("paged export lost generic email intents", len(generic), len(enqueued), len(exported.Delivery), baseline)
	}

	// A catalog missing the enqueued template version refuses the export
	// before anything is staged, never silently dropping those emails.
	var withoutEmail []delivery.Template
	for _, template := range c.Delivery.Templates {
		if template.ID != "otp-code" {
			withoutEmail = append(withoutEmail, template)
		}
	}
	fragments := func() int {
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := fragments()
	// The coordinator reports the refused export as not committed and keeps
	// no cause. The positive control below isolates the cause to the missing
	// template: the same staged request with the full catalog succeeds.
	var refused identity.NotCommittedError
	if err := requestRefusedReferencePrivacyExport(t, ctx, f, features, c, target, genericExportEvidence(t), genericExportProjections(t, c, withoutEmail)); !errors.As(err, &refused) {
		t.Fatalf("an unknown template version was not refused as not committed: %T %v", err, err)
	}
	if after := fragments(); after != before {
		t.Fatal("a refused export staged fragments", before, after)
	}
	again := captureGenericEmailExport(t, ctx, f, features, c, target, c.Delivery.Templates)
	control := 0
	for _, intent := range again.Delivery {
		if intent.Purpose == "reference.generic-notice" && enqueued[intent.IntentID] {
			control++
		}
	}
	if control != genericExportEmails {
		t.Fatal("the same export with the full template catalog did not succeed", control)
	}
}

func referenceVerifiedIdentifier(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, kind string) identity.IdentifierID {
	t.Helper()
	var id identity.IdentifierID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind=$3 AND verified ORDER BY identifier_id LIMIT 1`, otpTenant, string(user), kind).Scan(&id); err != nil {
		t.Fatal("verified", kind, "identifier absent", err)
	}
	return id
}

// referenceGenericEnqueue composes the unchanged native enqueue owner for one
// user and returns a function that commits one generic send.
func referenceGenericEnqueue(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, user identity.UserID) func(key string, identifier identity.IdentifierID, channel delivery.Channel, template string) delivery.IntentID {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	config := c.Delivery.Enqueue
	correlation := "reference-generic-export-" + string(user)
	owner, err := deliverypg.NewEnqueueService(ctx, f.pool, config, crypto, referenceQueuedDeliveryPolicy{user: user, policy: config.PolicyVersion, correlation: correlation}, c.Delivery.Templates)
	if err != nil {
		t.Fatal("compose the native enqueue owner", err)
	}
	op := deliverypg.EnqueueOperation()
	// SMS goes through the phone graph's own provider profile.
	providers := map[delivery.Channel]uint64{delivery.ChannelEmail: 1, delivery.ChannelSMS: c.Phone.Issuance.ProviderVersion}
	return func(key string, identifier identity.IdentifierID, channel delivery.Channel, template string) delivery.IntentID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		queued, err := owner.Enqueue(ctx, deliverypg.EnqueueCommandRequest{
			Binding: identity.CommandBinding{CommandID: id, TenantID: otpTenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser,
				OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, CorrelationID: correlation},
			IdentifierID: identifier, ProviderConfigVersion: providers[channel],
			ActorScope: authorization.DecisionContext{PolicyRevision: authorization.Revision(config.PolicyVersion), CorrelationID: correlation,
				Request: authorization.Request{Tenant: otpTenant, Action: authorization.Action(op.OperationID),
					Subject:  authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
					Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}},
			Message: delivery.Message{Purpose: "reference.generic-notice", Channel: channel, TemplateID: template, TemplateVersion: 1, LocaleChain: []string{"en"},
				Variables: []delivery.TemplateVariable{{Name: "code", Kind: "code", CodeValue: "generic-notice", Sensitive: true}}},
			// PostgreSQL keeps microseconds, so Enqueue refuses a finer
			// expiry; Linux clocks carry nanoseconds.
			IdempotencyKey: key, ExpiresAt: time.Now().Add(time.Hour).Truncate(time.Microsecond),
		})
		if err != nil || queued.State != delivery.CommitCommitted || !queued.Queued || queued.IntentID == "" {
			t.Fatal("native generic enqueue did not commit", key, err)
		}
		return queued.IntentID
	}
}

func genericExportEvidence(t *testing.T) []identity.PrivacyExportEvidenceKey {
	t.Helper()
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xdc})
	if err != nil {
		t.Fatal(err)
	}
	return []identity.PrivacyExportEvidenceKey{key}
}

func genericExportProjections(t *testing.T, c reference.StoreConfiguration, templates []delivery.Template) []kernel.Contributor {
	t.Helper()
	source, err := deliverypg.NewEmailDeliveryMetadataSource("deployment", templates)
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
	return projections
}

func captureGenericEmailExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, templates []delivery.Template) referenceEmailDeliveryProjection {
	t.Helper()
	if !strings.EqualFold(c.Delivery.Enqueue.Custody.Deployment, "deployment") {
		t.Fatal("generic export fixture expects the Reference delivery deployment")
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, time.Hour, "synthetic-registration-password", genericExportEvidence(t), genericExportProjections(t, c, templates))
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "identity/email", 8<<20, &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentDigest != sha256.Sum256(content.Bytes()) {
		t.Fatal("genuine email fragment unavailable", err)
	}
	var projection referenceEmailDeliveryProjection
	if json.Unmarshal(content.Bytes(), &projection) != nil || projection.Schema != "identity.email.lifecycle-export.v1" {
		t.Fatal("email export schema absent")
	}
	return projection
}
