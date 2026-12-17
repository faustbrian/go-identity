package mfapostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// All authorities in this fixture are synthetic projections. These tests can
// establish native encrypted custody, never authenticated admission or commit.
func recoveryIssueDeliveryFixture(t *testing.T, kind identity.IdentifierKind) (identity.CommandBinding, mfa.AdminMFARecoveryIssueIntent, mfa.AdminMFARecoveryCapabilitySpec, kernel.RecipientRecord, adminMFARecoveryIssueDeliveryPreparation) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	signing := bytes.Repeat([]byte{41}, 32)
	signer, err := capability.NewHMACSHA256Signer("recovery-signing", signing)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signing)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "recovery-signing", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := issuerpg.NewIssuer(issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "recovery", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {42}}, PreparationTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := issuerpg.NewIssuancePreparationCodec(issuer, issuerpg.IssuancePreparationConfig{Deployment: "recovery-test", ActiveEnvelopeKey: "issuer", EnvelopeKeys: map[string][]byte{"issuer": bytes.Repeat([]byte{43}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "recovery-signing", HMAC: signing}}, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := keyring.New(map[string][]byte{"delivery": bytes.Repeat([]byte{44}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := deliverypg.NewContributor(deliverypg.ContributorConfig{Deployment: "recovery-test", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {45}}, ActiveEnvelopeKeyID: "delivery", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "test", PolicyVersion: 1}}}, crypto)
	if err != nil {
		t.Fatal(err)
	}
	channel, address := delivery.ChannelEmail, "verified@example.test"
	if kind == identity.IdentifierPhone {
		channel, address = delivery.ChannelSMS, "+12025550123"
	}
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{{ID: "admin-recovery", Version: 1, Channel: channel, Locale: "en", Body: "Recover: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://identity.test"}, MaxRenderedBytes: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(mfa.AdminMFARecoveryCapabilityProfileConfig{Issuer: "https://identity.test", Audience: "recovery"})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(mfa.AdminMFARecoveryIssueIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8, ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1, IdentifierKind: kind, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5, Reason: "separate recovery approval"})
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAABg", TenantID: "tenant", UserID: "target", ActorID: "administrator", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-recovery-issue", PolicyID: "recovery-policy", PolicyVersion: 1, SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, CorrelationID: "correlation", RecordID: "target"}
	original := mfa.AdminMFARecoveryCapabilitySpec{TenantID: b.TenantID, UserID: b.UserID, IssueCommandID: b.CommandID, ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8, ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1, IdentifierKind: kind, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5, UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13, IssuedAt: now, ExpiresAt: now.Add(4 * time.Minute)}
	r := kernel.RecipientRecord{Query: kernel.RecipientQuery{TenantID: b.TenantID, UserID: b.UserID, Kind: kind, CanonicalValue: address, Eligibility: kernel.RecipientVerified}, User: identity.User{TenantID: b.TenantID, ID: b.UserID, Status: identity.StatusActive, Version: 2}, Identifier: identity.Identifier{ID: "verified-channel", UserID: b.UserID, Kind: kind, CanonicalValue: address, Verified: true, Version: 3}, Verification: identity.Verification{IdentifierID: "verified-channel", State: identity.VerificationVerified, VerifiedAt: now.Add(-time.Hour), Version: 5}, UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13, ObservedAt: now}
	c := adminMFARecoveryIssueDeliveryPreparation{issuer: issuer, codec: codec, profile: profile, owner: owner, renderer: renderer, resolver: keys, endpoint: "https://identity.test/recover", allowedEndpoints: []string{"https://identity.test/recover"}, template: "admin-recovery", templateVersion: 1, providerVersion: 1, locales: []string{"en"}, scopeKey: [32]byte{46}, timeout: time.Second}
	if r.Validate() != nil || b.ValidateFor(adminMFARecoveryIssueActorOperation()) != nil {
		t.Fatal("invalid structural fixture")
	}
	return b, intent, original, r, c
}

func TestAdminMFARecoveryIssueDeliverySealsNativeOriginalEmailAndPhone(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		t.Run(string(kind), func(t *testing.T) {
			b, intent, original, recipient, c := recoveryIssueDeliveryFixture(t, kind)
			ctx := context.Background()
			prepared, err := prepareAdminMFARecoveryIssueDelivery(ctx, b, intent, original, recipient, 7, c)
			if err != nil {
				t.Fatal("native preparation", err)
			}
			plan, err := prepared.issuance.Plan()
			if err != nil || len(plan.Grants) != 1 || plan.Grants[0].CapabilityID == "" || plan.Grants[0].Purpose != mfa.AdminMFARecoveryCapabilityPurpose || plan.Grants[0].MaxUses != 1 {
				t.Fatal("original native grant missing", err)
			}
			if c.issuer.ValidateCapabilityIssuance(b, plan) != nil {
				t.Fatal("native issuance validator rejected operation")
			}
			grants, err := prepared.issuance.Grants()
			original.CapabilityID = plan.Grants[0].CapabilityID
			if err != nil || len(grants) != 1 || c.profile.Authorize(grants[0], original, time.Now().UTC()) != nil {
				t.Fatal("signed original scope not retained", err)
			}
			deliveryPlan, err := prepared.delivery.Plan()
			if err != nil || len(deliveryPlan.Intents) != 1 {
				t.Fatal("one delivery absent", err)
			}
			effect := deliveryPlan.Intents[0]
			if effect.EffectIndex != 0 || effect.Purpose != b.OperationID || effect.SubjectID != string(b.UserID) || effect.ExpiresAt != original.ExpiresAt || c.owner.ValidateDeliveryPlan(b, deliveryPlan) != nil {
				t.Fatal("delivery changed original scope or lifetime")
			}
			for _, wire := range [][]byte{prepared.issuanceWire, prepared.deliveryWire} {
				if len(wire) == 0 || bytes.Contains(wire, []byte(recipient.Identifier.CanonicalValue)) || bytes.Contains(wire, []byte("Recover: ")) {
					t.Fatal("plaintext in checkpoint")
				}
			}
			if _, err := json.Marshal(prepared); err == nil {
				t.Fatal("custody serialized")
			}
			if strings.Contains(fmt.Sprintf("%#v", prepared), recipient.Identifier.CanonicalValue) {
				t.Fatal("recipient logged")
			}
			if err := prepared.issuance.TransferForDelivery(ctx, 0, func(context.Context, []byte) error { t.Fatal("second bearer disclosure"); return nil }); err == nil {
				t.Fatal("one-transfer violated")
			}
			restoredIssue, err := c.codec.RestorePreparation(ctx, b, 7, plan, prepared.issuanceWire)
			if err != nil {
				t.Fatal("native issuer restore", err)
			}
			restoredDelivery, err := c.owner.RestorePreparation(ctx, b, 7, prepared.deliveryWire)
			if err != nil {
				t.Fatal("native delivery restore", err)
			}
			againIssue, _ := restoredIssue.Plan()
			againDelivery, _ := restoredDelivery.Plan()
			if !reflect.DeepEqual(plan, againIssue) || !reflect.DeepEqual(deliveryPlan, againDelivery) {
				t.Fatal("checkpoint changed original metadata")
			}
			if c.issuer.Stage(ctx, kernel.Work{}, restoredIssue) == nil || c.owner.Stage(ctx, kernel.Work{}, restoredDelivery) == nil {
				t.Fatal("preparation fabricated native Work authority")
			}
			for _, generation := range []uint64{0, 8} {
				if _, err := c.codec.RestorePreparation(ctx, b, generation, plan, prepared.issuanceWire); err == nil {
					t.Fatal("foreign issuer generation")
				}
				if _, err := c.owner.RestorePreparation(ctx, b, generation, prepared.deliveryWire); err == nil {
					t.Fatal("foreign delivery generation")
				}
			}
			foreign := b
			foreign.CommandID = "AAAAAAAAAAAAAAAAAAAABw"
			if _, err := c.codec.RestorePreparation(ctx, foreign, 7, plan, prepared.issuanceWire); err == nil {
				t.Fatal("foreign issuance restored")
			}
			if _, err := c.owner.RestorePreparation(ctx, foreign, 7, prepared.deliveryWire); err == nil {
				t.Fatal("foreign delivery restored")
			}
			for _, wire := range [][]byte{prepared.issuanceWire, prepared.deliveryWire} {
				wire[len(wire)-1] ^= 1
			}
			if _, err := c.codec.RestorePreparation(ctx, b, 7, plan, prepared.issuanceWire); err == nil {
				t.Fatal("corrupt issuance restored")
			}
			if _, err := c.owner.RestorePreparation(ctx, b, 7, prepared.deliveryWire); err == nil {
				t.Fatal("corrupt delivery restored")
			}
		})
	}
}

func TestAdminMFARecoveryIssueDeliveryRejectsRetargetingAndUnsupportedPreparation(t *testing.T) {
	b, intent, original, recipient, config := recoveryIssueDeliveryFixture(t, identity.IdentifierEmail)
	for _, name := range []string{"operation", "schema", "actor", "target", "command", "caller-id", "reset", "factor", "cascade", "channel", "identifier", "verification", "user-epoch", "identifier-epoch", "credential-epoch", "discovery", "pending", "suppressed", "expired", "endpoint", "missing-allowlist", "renderer-origin", "renderer-channel", "missing-provider", "generation", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			binding, scope, r, c, generation := b, original, recipient, config, uint64(1)
			ctx := context.Background()
			switch name {
			case "operation":
				binding.OperationID = "identity.admin.mfa-reset"
			case "schema":
				binding.SchemaVersion++
			case "actor":
				binding.ActorID = "approver"
			case "target":
				binding.UserID = "other"
			case "command":
				binding.CommandID = "AAAAAAAAAAAAAAAAAAAABw"
			case "caller-id":
				scope.CapabilityID = "AAAAAAAAAAAAAAAAAAAABw"
			case "reset":
				scope.ResetCommandID = "AAAAAAAAAAAAAAAAAAAABw"
			case "factor":
				scope.ResetFactorAuthorityVersion++
			case "cascade":
				scope.ResetCascadeGeneration++
			case "channel":
				scope.IdentifierKind = identity.IdentifierPhone
			case "identifier":
				scope.IdentifierID = "other-channel"
			case "verification":
				scope.VerificationVersion++
			case "user-epoch":
				scope.UserAuthorityVersion++
			case "identifier-epoch":
				scope.IdentifierAuthorityVersion++
			case "credential-epoch":
				scope.CredentialAuthorityVersion++
			case "discovery":
				r.Query.UserID = ""
			case "pending":
				r.Query.Eligibility = kernel.RecipientPendingOrVerified
			case "suppressed":
				r.Suppressed = true
			case "expired":
				scope.IssuedAt = scope.IssuedAt.Add(-time.Hour)
				scope.ExpiresAt = scope.ExpiresAt.Add(-time.Hour)
			case "endpoint":
				c.endpoint = "http://identity.test/recover"
			case "missing-allowlist":
				c.allowedEndpoints = nil
			case "renderer-origin":
				c.endpoint = "https://foreign.test/recover"
				c.allowedEndpoints = []string{c.endpoint}
			case "renderer-channel":
				c.template = "missing-template"
			case "missing-provider":
				c.providerVersion = 2
			case "generation":
				generation = 0
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			out, err := prepareAdminMFARecoveryIssueDelivery(ctx, binding, intent, scope, r, generation, c)
			if err == nil || len(out.issuanceWire) != 0 || len(out.deliveryWire) != 0 {
				t.Fatal("invalid preparation returned usable checkpoint")
			}
			if _, err := out.issuance.Plan(); err == nil {
				t.Fatal("failure retained issuance")
			}
			if _, err := out.delivery.Plan(); err == nil {
				t.Fatal("failure retained delivery")
			}
		})
	}
}

func TestAdminMFARecoveryIssueCallbackRequiresExactTrustedHTTPSDestination(t *testing.T) {
	for _, endpoint := range []string{"http://identity.test/recover", "https://user:password@identity.test/recover", "https://identity.test/recover#", "https://identity.test/recover#fragment", "https://identity.test/recover?token=existing", "https://identity.test/recover?%74oken=existing", "https://identity.test/recover?bad=%"} {
		if _, err := adminMFARecoveryIssueCallback(endpoint, []string{endpoint}); err == nil {
			t.Fatal("unsafe callback accepted")
		}
	}
	if _, err := adminMFARecoveryIssueCallback("https://other.test/recover", []string{"https://identity.test/recover"}); err == nil {
		t.Fatal("unapproved callback accepted")
	}
}
