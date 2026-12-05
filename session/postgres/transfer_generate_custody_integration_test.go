//go:build integration

package postgres

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type m38TransferGenerationCustody struct {
	Issuer      *capabilitypg.Issuer
	Checkpoint  *capabilitypg.IssuancePreparationCodec
	Output      *envelope.Service
	OutputOwner envelope.KeyProvider
	OutputKeyID string
	Counters    *riskpg.Repository
	RequestKeys kernel.RequestKeyConfig
}

func newM38TransferGenerationCustody(t *testing.T, execution IssueExecutorConfig, audience string) m38TransferGenerationCustody {
	t.Helper()
	const issuerURL = "https://identity.example.test"
	signing := bytes.Repeat([]byte{72}, 32)
	signer, err := capability.NewHMACSHA256Signer("m38-signing", signing)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signing)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: issuerURL, ID: "m38-signing", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	c := capabilitypg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: issuerURL, Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: audience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {74}}, PreparationTimeout: time.Second}
	issuer, err := capabilitypg.NewIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	p := capabilitypg.IssuancePreparationConfig{Deployment: "m38-test", ActiveEnvelopeKey: "m38-checkpoint", EnvelopeKeys: map[string][]byte{"m38-checkpoint": bytes.Repeat([]byte{75}, 32)}, VerificationKeys: []capabilitypg.PreparationVerificationKey{{ID: "m38-signing", HMAC: signing}}, Clock: time.Now}
	checkpoint, err := capabilitypg.NewIssuancePreparationCodec(issuer, p)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := keyring.New(map[string][]byte{"m38-output": bytes.Repeat([]byte{77}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	output, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}

	// This is the existing complete protected policy fixture, not a velocity
	// store or a fabricated positive evaluator verdict. Its transfer profile
	// reserves four native Privileged dimensions with the actual command.
	pc := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}}
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	counterKey, err := risk.NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{81}, 32), bytes.Repeat([]byte{82}, 32))
	if err != nil {
		t.Fatal(err)
	}
	r := riskpg.Config{Schema: "m38_risk", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"m38-risk": bytes.Repeat([]byte{83}, 32)}, CurrentEnvelopeKey: "m38-risk", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{counterKey}}, EnforceLockouts: true}
	counters, err := riskpg.NewRepository(r)
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig("m38-test", [32]byte{84}, kernel.CommandQueryPolicy{Authorization: execution.Authorization, Clock: execution.Clock, PolicyVersion: execution.PolicyVersion})
	if err != nil {
		t.Fatal(err)
	}
	return m38TransferGenerationCustody{Issuer: issuer, Checkpoint: checkpoint, Output: output, OutputOwner: provider, OutputKeyID: "m38-output", Counters: counters, RequestKeys: requestKeys}
}

// These numbers are confined to the existing disposable native test database.
// Base must be that fixture's complete installed history (currently through 40),
// not a separately reconstructed kernel. The primary's existing runner owns IO.
func m38GenerationCustodyHistory(t *testing.T, ctx context.Context, installed []migrations.Migration) []migrations.Migration {
	t.Helper()
	var base migrations.Source = fixtureSource(installed)
	base = kernel.RequestKeyMigrationSource{Base: base, Version: 1000}
	base = kernel.RequestKeyPreparationMigrationSource{Base: base, Version: 1001}
	base = kernel.RequestKeyExpiryMigrationSource{Base: base, Version: 1002}
	base = kernel.PreparationMigrationSource{Base: base, Version: 1003}
	base = kernel.AdmissionPreparationMigrationSource{Base: base, Version: 1004}
	base = kernel.CounterPreparationMigrationSource{Base: base, Version: 1005}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	riskBase := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "m38_risk", Version: 2000}, Version: 2001}, Version: 2002}, Version: 2003}
	items, err := (riskpg.LockoutMigrationSource{Base: riskBase, Version: 2004}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, items...)
	issuance, err := (TransferIssuanceMigrationSource{Schema: "session_store", Version: 3001, ValidationVersion: 3002, PreviousConstraint: "session_issuances_purpose_v6"}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, issuance...)
	for _, source := range []migrations.Source{AccountSetMigrationSource{Schema: "session_store", Version: 3100}, AccountSetEffectMigrationSource{Schema: "session_store", Version: 3101}} {
		items, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, items...)
	}
	return history
}

// Install the capability module's shared history once for the transfer and
// magic-link branches of the same disposable database.
func installNativeCapabilityFixture(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	history, err := fs.Glob(capabilitypg.Migrations(), "*.sql")
	if err != nil || len(history) == 0 {
		t.Fatal("load shared native capability history", err)
	}
	var outsideTransaction []string
	for _, name := range history {
		raw, err := fs.ReadFile(capabilitypg.Migrations(), name)
		if err != nil {
			t.Fatal(err)
		}
		up, _, _ := strings.Cut(string(raw), "-- +migrations Down")
		if strings.HasPrefix(up, "-- +migrations NoTransaction\n") {
			outsideTransaction = append(outsideTransaction, up)
			continue
		}
		if len(outsideTransaction) != 0 {
			t.Fatal("native-only capability suffix must follow the transactional prefix", name)
		}
		if _, err := tx.Exec(ctx, up); err != nil {
			t.Fatal("install existing capability owner", name, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, up := range outsideTransaction {
		if _, err := pool.Raw().Exec(ctx, up); err != nil {
			t.Fatal("install existing native-only capability suffix", err)
		}
	}
}
