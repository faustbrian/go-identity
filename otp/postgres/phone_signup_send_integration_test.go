//go:build integration

package postgres

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
)

// Real native command, pre-auth, OTP, audit/outbox and encrypted-delivery owners.
// The existing external risk counter boundary remains an explicit test double;
// this does not certify Valkey/provider durability or account verification.
func TestPhoneSignupSendPostgresNeutralAndOriginalReplay(t *testing.T) {
	// The skew modes stamp the original browser flow as an application clock
	// ahead of or behind PostgreSQL would, and otherwise run "available".
	skews := map[string]time.Duration{"skew-application-2s-ahead": 2 * time.Second, "skew-application-100ms-behind": -100 * time.Millisecond, "skew-application-beyond-maximum-lead": identity.MaximumStampLead + time.Second}
	for _, mode := range []string{"available", "occupied", "retired", "occupied-after-preparation", "skew-application-2s-ahead", "skew-application-100ms-behind", "skew-application-beyond-maximum-lead"} {
		t.Run(mode, func(t *testing.T) {
			skew, skewed := skews[mode]
			if skewed {
				mode = "available"
			}
			ctx, db, pool, config, crypto := phoneSignupSendDatabaseFixture(t)
			numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 128})
			if err != nil {
				t.Fatal(err)
			}
			number, err := numbers.Canonicalize(ctx, "+358401234567")
			if err != nil {
				t.Fatal(err)
			}
			occupy := func() {
				t.Helper()
				if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','existing-customer','active',1);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version)
VALUES('AAAAAAAAAAAAAAAAAAAAAQ','existing-customer','pending-phone','phone','+358401234567',false,false,1,1,1)`); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "occupied" {
				occupy()
			}
			if mode == "retired" {
				// Independent Ruby/OpenSSL framing of the kernel's retained reuse
				// HMAC: key {1}, AAAAAAAAAAAAAAAAAAAAAQ/phone/+358401234567,
				// with each field prefixed by its uint32 length.
				if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','retired-customer','active',1);
INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until)
VALUES('AAAAAAAAAAAAAAAAAAAAAQ','retired-customer','retired-phone','phone',1,1,true,'AQEBAQEBAQEBAQEBAQEBAQ',1,
decode('2a94575b9c612b4a2e6a26b3197e55697aca346e6e08aeb2faa813bcde79a715','hex'),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 day')`); err != nil {
					t.Fatal(err)
				}
			}
			sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			var duringRisk func()
			if mode == "occupied-after-preparation" {
				duringRisk = occupy
			}
			riskConfig, riskCalls := phoneSignupSendRisk(t, sink, duringRisk)
			config.Risk = riskConfig
			service, err := NewPhoneSignupSendService(pool, PhoneSignupSendConfig{Send: config, Numbers: numbers,
				Domain: kernel.PhoneEnrollmentDomainConfig{NormalizationProfile: numbers.Profile().ID, NormalizationVersion: numbers.Profile().Version,
					CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: time.Hour}}, crypto)
			if err != nil {
				t.Fatal("selected native phone signup composition", err)
			}
			if err := service.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			flowID, err := identity.NewPreAuthTransactionID()
			if err != nil {
				t.Fatal(err)
			}
			cookie := bearer.NewBearerCredential("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU")
			var now time.Time
			if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			original := session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: flowID,
				Intent: session.PreAuthIntent{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Action: "identity.phone.verify", Origin: "https://identity.test", Nonce: [32]byte{1},
					Remember: rememberPolicyForNativeSignup(t), PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion},
				IssuedAt: now.Add(skew).UTC().Truncate(time.Microsecond), ExpiresAt: now.Add(skew).UTC().Truncate(time.Microsecond).Add(5 * time.Minute)},
				Cookie: session.TokenDigest{KeyVersion: 3}, Version: 1}
			original.Binding.Intent.IdentifierBinding, err = phone.SignupIdentifierBinding(number, "AAAAAAAAAAAAAAAAAAAAAQ", config.IdentifierKey[:])
			if err != nil {
				t.Fatal(err)
			}
			transaction := phoneSignupOriginalWithCookie(t, original, cookie)
			preauthOwner, err := newPreAuthProfile(config.Store.PreAuth, config.Store.PreAuthCookieKeys)
			if err != nil {
				t.Fatal(err)
			}
			admissionInsert(t, ctx, db, preauthOwner, transaction)
			flow, err := otp.NewPreAuthSendFlow(flowID, cookie)
			if err != nil {
				t.Fatal(err)
			}
			key, err := identity.NewIdempotencyKey([]byte("original-public-phone-signup"))
			if err != nil {
				t.Fatal(err)
			}
			destination, _ := otp.NewDestinationInput("+358401234567")
			request := otp.SendRequest{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Flow: flow, Channel: otp.ChannelSMS, Destination: destination,
				Purpose: otp.PurposePhoneVerification, TargetID: "identity.phone.verify", Network: "192.0.2.8", Device: "signup-browser", IdempotencyKey: key,
				Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: "AAAAAAAAAAAAAAAAAAAAAQ", Action: "identity.phone.send-verification",
					Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.send-verification"}}}}
			wrong := request
			wrong.Destination, _ = otp.NewDestinationInput("+358409876543")
			if _, err := service.Send(ctx, wrong); err == nil || *riskCalls != 0 {
				t.Fatal("mismatched original number reached native risk/generation", err)
			}
			result, err := service.Send(ctx, request)
			if skew > identity.MaximumStampLead {
				var challenges int
				if qerr := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges`).Scan(&challenges); qerr != nil {
					t.Fatal(qerr)
				}
				if err == nil || result.Outcome == identity.CommitOutcomeCommitted || challenges != 0 {
					t.Fatal("flow stamped beyond the maximum stamp lead was accepted", err)
				}
				return
			}
			if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.CommandID == "" {
				t.Fatal("public phone signup did not return neutral native acceptance", skew, err)
			}
			var challenges, decoys, deliveries, users, identifiers int
			if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE NOT decoy),(SELECT count(*) FROM otp_store.challenges WHERE decoy),(SELECT count(*) FROM identity.delivery_intents),
(SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.identifiers)`).Scan(&challenges, &decoys, &deliveries, &users, &identifiers); err != nil {
				t.Fatal(err)
			}
			if mode == "available" && (challenges != 1 || decoys != 0 || deliveries != 1 || users != 0 || identifiers != 0) {
				t.Fatal("signup send did not atomically queue one OTP/SMS without creating an account")
			}
			wantIdentifiers := 1
			if mode == "retired" {
				wantIdentifiers = 0
			}
			// An occupied number keeps one never-delivered decoy where an
			// available one keeps its real challenge.
			if mode != "available" && (challenges != 0 || decoys != 1 || deliveries != 0 || users != 1 || identifiers != wantIdentifiers) {
				t.Fatal("occupied number retained a real challenge/delivery, lacked its decoy or mutated its occupant", challenges, decoys)
			}
			var action, subject, retention string
			if err := db.QueryRow(ctx, `SELECT r.action,r.subject_type,convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'retention.class'
FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id
WHERE convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'command.id'=$1`, string(result.CommandID)).Scan(&action, &subject, &retention); err != nil {
				t.Fatal(err)
			}
			if action != "identity.identifier.request_verification" || subject != "authentication_attempt" || retention != "standard" {
				t.Fatal("signup selected another operation's audit or disclosed occupancy")
			}
			sender := service.state()
			caller := request.Caller.Clone()
			caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flowID)}
			query := identity.RecoveryQuery{CommandID: result.CommandID, TenantID: request.TenantID, AnonymousFlowID: string(flowID), ActorID: "AAAAAAAAAAAAAAAAAAAAAw",
				ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.phone.send-verification", RecordID: string(result.CommandID)}
			retained, err := sender.coordinator.QueryPreparedFeature(ctx, query, caller, kernel.PhoneSignupSendRegistration(), sender.owner)
			if err != nil {
				t.Fatal("original native preparation history unavailable", err)
			}
			defer clear(retained.InputCiphertext)
			defer clear(retained.OutputCiphertext)
			input, err := sender.owner.store.restoreSendInitiation(ctx, retained.InputBinding, retained.InputCiphertext, cookie)
			if err != nil {
				t.Fatal("original native input cannot restore", err)
			}
			bound, _ := input.request.continuation.Bindings()
			originalFlow, _ := bound.Authorization.PreAuthTransaction()
			actualOriginal, _ := originalFlow.Bindings()
			wantedOriginal, _ := transaction.Bindings()
			if actualOriginal != wantedOriginal || bound.RememberPolicy != wantedOriginal.Binding.Intent.Remember || bound.Scope.SubjectID != "" ||
				bound.Scope.Purpose != otp.PurposePhoneVerification || bound.Scope.Channel != otp.ChannelSMS || bound.Scope.ChallengeID != string(result.CommandID) {
				t.Fatal("native request history changed original remember, pre-auth, purpose or subject")
			}
			counted := *riskCalls
			replayed, err := service.Send(ctx, request)
			if err != nil || replayed != result || *riskCalls != counted {
				t.Fatal("same-key native replay changed result or repeated risk", err)
			}
			var afterChallenges, afterDeliveries int
			if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges),(SELECT count(*) FROM identity.delivery_intents)`).Scan(&afterChallenges, &afterDeliveries); err != nil || afterChallenges != challenges+decoys || afterDeliveries != deliveries {
				t.Fatal("same-key native replay issued another OTP/SMS", err)
			}
		})
	}
}

func rememberPolicyForNativeSignup(t *testing.T) session.RememberPolicy {
	t.Helper()
	policy, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession,
		AbsoluteTTL: 24 * time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func phoneSignupSendDatabaseFixture(t *testing.T) (context.Context, *pgx.Conn, *database.Pool, SendConfig, *envelope.Service) {
	t.Helper()
	ctx, db, _ := otpDatabase(t)
	directory := kernel.DirectoryAuthorityMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 12}, Version: 13}, Version: 14, GlobalAuthorityID: "deployment", TenantIDs: []identity.TenantID{"AAAAAAAAAAAAAAAAAAAAAQ"}}
	preparation := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}
	keyed := kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 15}, Version: 16}
	identifiers := kernel.IdentifierNormalizationMigrationSource{Base: kernel.IdentifierMutationMigrationSource{Base: kernel.MigrationSource{}, Version: 17}, Version: 18}
	for _, source := range []migrations.Source{preparation, directory, keyed, identifiers, MigrationSource{Schema: "otp_store", Version: 100},
		LockoutMigrationSource{Schema: "otp_store", Version: 101}, SendFamilyMigrationSource{Schema: "otp_store", Version: 102}, IssuanceMigrationSource{Schema: "otp_store", Version: 103}, DecoyChallengeMigrationSource{Schema: "otp_store", Version: 106},
		PhonePurposeMigrationSource{Schema: "otp_store", Version: 104}, sessionpg.MigrationSource{Schema: "session_store", Version: 200},
		sessionpg.PreAuthMigrationSource{Schema: "session_store", Version: 201}, deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 250}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			if m.Version() >= 10 {
				if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
					t.Fatal("native signup history", err)
				}
			}
		}
	}
	var roles int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname IN('audit_writer','audit_reader','audit_retention')`).Scan(&roles); err != nil {
		t.Fatal(err)
	}
	if roles == 0 {
		if _, err := db.Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
			t.Fatal(err)
		}
	} else if roles != 3 {
		t.Fatal("partial native audit roles")
	}
	for _, source := range []fs.FS{auditpg.Migrations(), outboxpg.Migrations(), lifecyclepg.Migrations()} {
		files, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			wire, err := fs.ReadFile(source, f.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
				t.Fatal(err)
			}
		}
	}
	pool, err := database.New(ctx, database.Config{DSN: os.Getenv("IDENTITY_OTP_POSTGRES_TEST_DSN"), Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = db.Config().Database; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig("phone-signup-native-test", [32]byte{0x41}, kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: publicSendPolicy{}, PolicyVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePhoneVerification, Alphabet: "0123456789", Length: 6, TTL: time.Minute,
		ResendInterval: 30 * time.Second, MaximumSends: 5, Attempts: 5, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	templates := preparedSendTemplates("{{.code}}")
	templates[0].Channel, templates[0].Subject = delivery.ChannelSMS, ""
	config := SendConfig{Store: ContributorConfig{Schema: "otp_store", GlobalAuthorityID: "deployment", UserPolicyNamespace: "users", LockoutKey: [32]byte{0x61},
		PreAuth: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, PreAuthCookieKeys: map[uint32][]byte{3: bytes.Repeat([]byte{0x56}, 32)}}, Codec: codecConfig(),
		Delivery:    deliverypg.ContributorConfig{Deployment: "deployment", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {0x72}}, ActiveEnvelopeKeyID: "issue-envelope", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "test-sender", PolicyVersion: 1}}},
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: 4 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}},
		RequestKeys: requestKeys, Policy: policy, TemplateID: "otp-code", TemplateVersion: 1, LocaleChain: []string{"en"}, Templates: templates, ProviderVersion: 1,
		PolicyID: "phone-signup-policy", PolicyVersion: 7, PreAuthAction: "identity.phone.verify", IntentKey: [32]byte{0x67}, IdentifierKey: [32]byte{0x68}, Timeout: 3 * time.Second}
	config.Coordinator.QueryPolicy = &requestKeys.Policy
	return ctx, db, pool, config, crypto
}

func phoneSignupSendRisk(t *testing.T, sink audit.Sink, duringRisk func()) (risk.AuthenticationAdmissionCustodyConfig, *int) {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}
	for i := range profiles {
		profiles[i].RequiredSignals = []string{"status", "velocity"}
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{0x31}, 32))
	calls := new(int)
	counter, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: []risk.CounterDigestKey{key}, Clock: time.Now, Timeout: time.Second,
		Store: authenticationCounterStore(func(_ context.Context, command risk.CounterCommand) (risk.CounterResult, error) {
			*calls++
			b := command.Bindings()
			if b.Tenant != "AAAAAAAAAAAAAAAAAAAAAQ" || b.Operation != "identity.phone.send-verification" {
				t.Fatal("signup risk used another canonical operation or tenant")
			}
			var snapshots []risk.Counter
			for _, target := range b.Targets {
				snapshots = append(snapshots, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: b.PreparedAt, WindowStartedAt: b.PreparedAt.Add(-time.Second), WindowExpiresAt: b.PreparedAt.Add(b.Window - time.Second)})
			}
			return risk.NewCounterResult(command, risk.CounterCommitted, snapshots)
		})})
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Counters: &counter, Clock: time.Now, Timeout: 5 * time.Second,
		Sources: []risk.Source{{Name: "status", Version: "status-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
			if duringRisk != nil {
				duringRisk()
				duringRisk = nil
			}
			return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "status", Trust: risk.ServerVerified, State: risk.SignalClean, ObservedAt: c.Now, ExpiresAt: c.Now.Add(30 * time.Second)}, nil
		}}}, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: "AAAAAAAAAAAAAAAAAAAAAQ", Timeout: time.Second, OnLoss: func(context.Context, risk.DecisionDelivery) error { return nil }, Delivery: audit.RecorderConfig{Mode: audit.DeliveryFailClosed, Sink: sink}}})
	if err != nil {
		t.Fatal(err)
	}
	integrity, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x61}, 32))
	return risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "native-phone-signup-v1", Keys: []risk.EvidenceKey{integrity}}, calls
}
