package reference

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const notificationRetryTestTenant = "AAAAAAAAAAAAAAAAAAAAAQ"
const notificationRetryTestContract = "original-provider-key-v1"

type notificationRetryNoCallQuerier struct{}

func (notificationRetryNoCallQuerier) QueryOutcome(context.Context, delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
	panic("construction invoked provider query")
}

type notificationRetryNoCallSender struct{}

func (notificationRetryNoCallSender) Send(context.Context, delivery.Attempt) (delivery.DeliveryResult, error) {
	panic("construction invoked provider sender")
}

func TestReferenceNotificationRetrySelection(t *testing.T) {
	const retryVersion migrations.Version = 1419
	var reconciliationHistory []migrations.Migration
	var reconciliationWithSessionHistory []migrations.Migration
	for _, testcase := range []struct {
		name           string
		reconciliation bool
		retry          bool
	}{
		{"default", false, false},
		{"reconciliation only", true, false},
		{"ordinary notification retry", true, true},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			c, deps, worker := notificationRetryGraphFixture(t)
			if testcase.reconciliation {
				c.Delivery.Enqueue.Reconciliation = &deliverypg.ReconciliationConfig{Timeout: time.Second, Concurrency: 1, Providers: []deliverypg.ReconciliationProvider{{TenantID: notificationRetryTestTenant, ProviderConfigVersion: 1, ActorID: "lookup-service", Querier: notificationRetryNoCallQuerier{}}}}
				c.Delivery.Enqueue.ReceiptTracking = true
				c.Delivery.Enqueue.Cancellation = true
				c.Delivery.Enqueue.Receipts = &deliverypg.ReceiptAuthenticationConfig{Profiles: []deliverypg.ReceiptKeyProfile{{TenantID: notificationRetryTestTenant, Provider: "test-sender", ProviderConfigVersion: 1, ActorID: "receipt-service", KeyID: "receipt-key", Key: [32]byte{0x41}, NotBefore: time.Unix(1700000000, 0).UTC(), NotAfter: time.Unix(1700003600, 0).UTC()}}}
			}
			if testcase.retry {
				c.Delivery.Enqueue.Reconciliation.Providers[0].NotificationRetry = &deliverypg.NotificationRetryProfile{TemplateID: "notice", TemplateVersion: 1, ProviderIdempotencyContract: notificationRetryTestContract}
				worker.ProviderIdempotencyContract = notificationRetryTestContract
			}
			stores, err := ComposeStores(c, deps)
			if err != nil {
				t.Fatal("construct stores", err)
			}
			t.Cleanup(func() {
				if err := stores.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			providers, err := ComposeProviders(stores)
			if err != nil {
				t.Fatal("construct providers", err)
			}
			workers, err := ComposeWorkers(stores, providers, worker)
			if err != nil {
				t.Fatal("construct native worker", err)
			}
			if _, err := ComposeFeatures(stores, providers, workers); err != nil {
				t.Fatal("construct features", err)
			}
			catalog, err := stores.baseMigrationCatalog(t.Context())
			if err != nil {
				t.Fatal("load selected catalog", err)
			}
			history := catalog[0].history
			if got := catalog[0].owners[retryVersion] == "identity/delivery/postgres"; got != testcase.retry {
				t.Fatalf("notification retry migration selected = %t, want %t", got, testcase.retry)
			}
			if got := catalog[0].owners[1260] == "identity/delivery/postgres"; got != testcase.reconciliation {
				t.Fatalf("query migration selected = %t, want %t", got, testcase.reconciliation)
			}
			if got := catalog[0].owners[1257] == "identity/delivery/postgres"; got != testcase.reconciliation {
				t.Fatalf("receipt migration selected = %t, want %t", got, testcase.reconciliation)
			}
			// Check the retained full session history without constructing or using
			// any session workflow. The new schema must also follow applied 1418.
			full := stores.state.features.migrations
			full.signinSchema = "authenticated_store"
			full.singleSessionRevocation = true
			full.sessionRotation = true
			fullState := &storeState{config: stores.state.config, features: &featureState{migrations: full}}
			fullHistory, err := (StoreSet{state: fullState}).MigrationSource().Load(t.Context())
			if err != nil {
				t.Fatal("load selected full session history", err)
			}
			if testcase.reconciliation && !testcase.retry {
				reconciliationHistory = history
				reconciliationWithSessionHistory = fullHistory
			}
			if testcase.retry {
				assertNotificationRetryForwardHistory(t, reconciliationHistory, history)
				assertNotificationRetryForwardHistory(t, reconciliationWithSessionHistory, fullHistory)
				guarded := slices.ContainsFunc(catalog[0].guards, func(g migrationGuard) bool {
					return g.version == retryVersion && g.schema == "identity" && slices.Contains(g.columns, "delivery_reconciliation_checkpoints.retry_not_before") && slices.Contains(g.tables, "identity_delivery_notification_retry")
				})
				if !guarded {
					t.Fatal("selected retry migration has no adopted-schema guard")
				}
			}
		})
	}
}

func TestReferenceNotificationRetryRejectsInvalidOrdinaryTemplate(t *testing.T) {
	c, deps, _ := notificationRetryGraphFixture(t)
	c.Delivery.Enqueue.Reconciliation = &deliverypg.ReconciliationConfig{Timeout: time.Second, Concurrency: 1, Providers: []deliverypg.ReconciliationProvider{{TenantID: notificationRetryTestTenant, ProviderConfigVersion: 1, ActorID: "lookup-service", Querier: notificationRetryNoCallQuerier{}, NotificationRetry: &deliverypg.NotificationRetryProfile{TemplateID: "not-configured", TemplateVersion: 1, ProviderIdempotencyContract: notificationRetryTestContract}}}}
	if stores, err := ComposeStores(c, deps); !errors.Is(err, delivery.ErrInvalidInput) || stores.state != nil {
		t.Fatal("invalid selected retry template did not fail native construction", err)
	}
}

func assertNotificationRetryForwardHistory(t *testing.T, before, after []migrations.Migration) {
	t.Helper()
	if len(after) != len(before)+1 || !slices.Equal(before, after[:len(before)]) {
		t.Fatal("selected retry did not append to unchanged historical migration prefix")
	}
	// The native source remains the schema authority. Reconstruct the frozen
	// delivery prefix and append the selected native version without copying SQL.
	owner := deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 1250, WorkerVersion: 1251, PolicyVersion: 1252, KeyedVersion: 1253, StateVersion: 1254, CancellationVersion: 1255, ReceiptVersion: 1256, ReceiptCommandVersion: 1257, ReconciliationVersion: 1258, ReconciliationCommandVersion: 1259, ReconciliationQueryVersion: 1260, NotificationRetryVersion: 1419}
	native, err := owner.Load(t.Context())
	if err != nil || after[len(after)-1] != native[len(native)-1] {
		t.Fatal("reference retry migration differs from native source", err)
	}
	installed := make([]migrations.Record, len(before))
	for i, m := range before {
		installed[i], err = migrations.NewRecord(migrations.RecordKindMigration, m.Version(), m.Name(), m.Checksum(), time.Unix(1700000000, 0), time.Millisecond, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	plan, err := migrations.PlanUp(after, installed)
	if err != nil || len(plan.Steps()) != 1 {
		t.Fatal("applied reconciliation history cannot upgrade with exactly one step", err)
	}
}

func notificationRetryGraphFixture(t *testing.T) (StoreConfiguration, ReferenceDependencies, deliverypg.WorkerConfig) {
	t.Helper()
	_, deps, _ := serverFixture(t)
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	digestKey, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c := StoreConfiguration{DurableAdmission: &DurableAdmissionConfiguration{Schema: "risk_store", Namespace: "reference", Policy: policy, Keys: []risk.CounterDigestKey{digestKey}, ReplayKey: bytes.Repeat([]byte{10}, 32), Tenants: []string{notificationRetryTestTenant}, MaximumRecords: 1000, Timeout: time.Second}}
	// The existing Reference delivery composition requires its OTP companion to
	// construct. No issuance, verification, processing or policy call is made.
	code, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposeSignin, Alphabet: "0123456789", Length: 6, TTL: 5 * time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	otpPolicy, err := otp.NewAttemptPolicy(code, otp.CheckPolicySpec{Enabled: true, MaximumChecks: 2, LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig("notification-reference", [32]byte{0x41}, kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: &serverNoCallPolicy{}, PolicyVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	riskKey, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	coordinator := kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: 4 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}
	c.OTP = &OTPSendConfiguration{
		BootstrapTenantIDs: []identity.TenantID{notificationRetryTestTenant},
		Store:              otppg.ContributorConfig{Schema: "otp_store", GlobalAuthorityID: "deployment", UserPolicyNamespace: "users", LockoutKey: [32]byte{0x61}, PreAuth: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, PreAuthCookieKeys: map[uint32][]byte{3: bytes.Repeat([]byte{0x57}, 32)}},
		Codec:              otppg.AttemptCodecConfig{WrappingKeys: map[string][]byte{"wrap-1": bytes.Repeat([]byte{0x21}, 32)}, CurrentWrappingKey: "wrap-1", AttemptKeys: map[uint32][32]byte{7: {0x31}}, CodeKeys: map[uint32][32]byte{4: {0x42}}, CurrentCodeKeyVersion: 4, MaximumDuration: time.Second},
		Coordinator:        coordinator, RequestKeys: requestKeys, Policy: otpPolicy, TemplateID: "otp-code", TemplateVersion: 1, LocaleChain: []string{"en"}, ProviderVersion: 1, PolicyID: "otp-policy", PolicyVersion: 7, PreAuthAction: "identity.otp.signin", IntentKey: [32]byte{0x67}, IdentifierKey: [32]byte{0x68}, Timeout: 3 * time.Second, RiskTimeout: 2 * time.Second, AuditTimeout: time.Second, RiskPolicyID: notificationRetryTestTenant, ConfigurationID: "notification-reference-v1", RiskKeys: []risk.EvidenceKey{riskKey},
	}
	deliveryPolicy := delivery.DefaultConfig()
	deliveryPolicy.Production = true
	c.Delivery = &DeliveryConfiguration{
		Enqueue: deliverypg.EnqueueConfig{Custody: deliverypg.ContributorConfig{Deployment: "deployment", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {0x72}}, ActiveEnvelopeKeyID: "issue-envelope", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "test-sender", PolicyVersion: 1}}}, Coordinator: coordinator, PolicyID: "otp-policy", PolicyVersion: 9, AuditRetentionVersion: 1, Timeout: 3 * time.Second, NamespaceKey: [32]byte{0x73}, Policies: map[uint64]delivery.Config{1: deliveryPolicy}, StateTracking: true},
		Templates: []delivery.Template{
			{ID: "otp-code", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 128, Subject: "verification", Body: "{{.code}}", ContentType: "text/plain"},
			{ID: "notice", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", MaxRenderedBytes: 128, Subject: "notice", Body: "Account notice", ContentType: "text/plain"},
		},
	}
	deps.EnvelopeKeys, err = keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	deps.DeliverySender = notificationRetryNoCallSender{}
	worker := deliverypg.WorkerConfig{ProviderConfigVersion: 1, Scope: authorization.DecisionContext{PolicyRevision: 9, CorrelationID: "worker-correlation", Request: authorization.Request{Tenant: notificationRetryTestTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "worker"}, Action: "identity.delivery.process", Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "delivery-worker"}}}}
	return c, deps, worker
}
