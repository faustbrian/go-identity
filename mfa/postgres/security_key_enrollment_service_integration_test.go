//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	webauthn "github.com/faustbrian/go-webauthn"
)

// securityKeyServicePrimary is a labeled test adapter for the consumer-owned
// primary source: it returns the one-use probe fixtures, bound to a genuine
// session of the caller. It proves no password, session or CSRF check; the
// production adapter has its own PostgreSQL tests.
type securityKeyServicePrimary struct {
	// rotated reports the caller's current session one version past the
	// original, with a synchronizer the gate accepts.
	rotated         bool
	enrollment      *securityKeyPrimaryFixture
	activation      *securityKeyActivationPrimaryFixture
	session         session.Session
	prepared        int
	restored        int
	activations     int
	lastFactor      string
	lastActivation  identity.CommandID
	lastParent      identity.CommandID
	lastSnapshotLen int
}

type securityKeyServicePrimaryCustody struct {
	*securityKeyPrimaryFixture
	session session.Session
}

func (p securityKeyServicePrimaryCustody) Original() (session.Session, error) { return p.session, nil }

// Recover reports the original one-use probe marker, which the fixture's
// Consume writes in the same Work as the pending key.
func (p securityKeyServicePrimaryCustody) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	b, _, _, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, `SELECT count(*) FROM security_key_primary_probe WHERE command_id=$1`, string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var n int
	if !rows.Next() || rows.Scan(&n) != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if n == 1 {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

// securityKeyServiceFault drops the connection around the protected commit
// of the Work that wrote marker: before sending COMMIT (the Work rolls back
// and the reservation stays pending) or after it (acknowledgement lost).
type securityKeyServiceFault struct {
	before bool
	// query drops the connection when the marked statement is sent, once,
	// so the read fails like an outage instead of a commit interruption.
	query  bool
	marker []byte
	hit    atomic.Bool
}

type securityKeyServiceFaultConn struct {
	net.Conn
	fault    *securityKeyServiceFault
	mutation atomic.Bool
	pending  []byte
}

func (f *securityKeyServiceFault) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &securityKeyServiceFaultConn{Conn: c, fault: f}, nil
}

func (c *securityKeyServiceFaultConn) Write(p []byte) (int, error) {
	if c.fault.query {
		if bytes.Contains(p, c.fault.marker) && c.fault.hit.CompareAndSwap(false, true) {
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		return c.Conn.Write(p)
	}
	if bytes.Contains(p, c.fault.marker) {
		c.mutation.Store(true)
	}
	if c.fault.before && c.mutation.Load() && len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("commit\x00")) && c.fault.hit.CompareAndSwap(false, true) {
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return c.Conn.Write(p)
}

func (c *securityKeyServiceFaultConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size < 4 || size > 16<<20 {
			return 0, io.ErrUnexpectedEOF
		}
		message := make([]byte, int(size)+1)
		copy(message, header[:])
		if _, err := io.ReadFull(c.Conn, message[5:]); err != nil {
			return 0, err
		}
		if !c.fault.before && c.mutation.Load() && header[0] == 'C' && bytes.Equal(message[5:], []byte("COMMIT\x00")) && c.fault.hit.CompareAndSwap(false, true) {
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		c.pending = message
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// securityKeyServiceOptions selects a fixture variant.
type securityKeyServiceOptions struct {
	fault *securityKeyServiceFault
	limit int
	lease time.Duration
}

func (p *securityKeyServicePrimary) PrepareSecurityKeyEnrollment(_ context.Context, _ SecurityKeyOptionsRequest, _ identity.CommandID, factor string) (SecurityKeyEnrollmentPrimary, error) {
	p.prepared++
	p.lastFactor = factor
	return securityKeyServicePrimaryCustody{p.enrollment, p.session}, nil
}
func (p *securityKeyServicePrimary) RestoreSecurityKeyEnrollment(_ context.Context, _ SecurityKeyOptionsRequest, _ identity.CommandID, factor string, snapshot []byte) (SecurityKeyEnrollmentPrimary, error) {
	p.restored++
	if string(snapshot) != "fixture" || factor == "" {
		return nil, identity.ForbiddenError{}
	}
	return securityKeyServicePrimaryCustody{p.enrollment, p.session}, nil
}
func (p *securityKeyServicePrimary) AuthenticateSecurityKeySession(_ context.Context, _ identity.TenantID, _ bearerauth.BearerCredential, _ session.CSRFToken, user identity.UserID) (string, uint64, error) {
	spec, err := p.session.Bindings()
	if err != nil || spec.UserID != user {
		return "", 0, identity.ForbiddenError{}
	}
	if p.rotated {
		return spec.SessionID, spec.Version + 1, nil
	}
	return spec.SessionID, spec.Version, nil
}
func (p *securityKeyServicePrimary) RestoreSecurityKeyActivation(_ context.Context, _ SecurityKeyVerifyRequest, id, parent identity.CommandID, factor string, snapshot []byte) (SecurityKeyActivationPrimary, error) {
	p.activations++
	p.lastActivation, p.lastParent, p.lastSnapshotLen = id, parent, len(snapshot)
	if string(snapshot) != "fixture" || factor == "" {
		return nil, identity.ForbiddenError{}
	}
	return p.activation, nil
}

func newSecurityKeyEnrollmentServiceFixture(t *testing.T, o ...securityKeyServiceOptions) (*securityKeyEnrollmentFixture, *SecurityKeyEnrollmentService, *securityKeyServicePrimary) {
	t.Helper()
	var opt securityKeyServiceOptions
	if len(o) == 1 {
		opt = o[0]
	}
	if opt.limit == 0 {
		opt.limit = 5
	}
	f := newSecurityKeyEnrollmentFixture(t)
	base := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "security_key_risk", Version: 1}, Version: 2}, Version: 3}, Version: 4}
	history, err := (riskpg.LockoutMigrationSource{Base: base, Version: 5}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("risk history", step.Name(), err)
		}
	}
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	requestKeys, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: accounts, Version: 13}, Version: 14}, Version: 15}, Version: 16}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range requestKeys[len(requestKeys)-2:] {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("request-key history", step.Name(), err)
		}
	}
	pc := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: uint64(opt.limit), ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}}
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := risk.NewCounterDigestKey(7, bytes.Repeat([]byte{49}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{50}, 32), bytes.Repeat([]byte{51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var sources []risk.Source
	for _, name := range []string{"velocity", "status"} {
		sources = append(sources, risk.Source{Name: name, Version: "fixture-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
			return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: name, State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(time.Minute)}, nil
		}})
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: func() time.Time { return time.Now().UTC() }, Timeout: time.Second, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	pool := f.pool
	if opt.fault != nil {
		var name string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_database()`).Scan(&name); err != nil {
			t.Fatal(err)
		}
		pool, err = database.Connect(f.ctx, database.Config{DSN: os.Getenv("IDENTITY_MFA_TEST_DSN"), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
			c.ConnConfig.Database = name
			c.ConnConfig.DialFunc = opt.fault.dial
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := kernel.ResolveIssuancePrivacy(f.ctx, pool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			_ = pool.Close(bounded)
		})
	}
	keys, err := keyring.New(map[string][]byte{"security-key-v1": bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := f.parent.config
	if opt.lease != 0 {
		coordinator.LeaseDuration = opt.lease
	}
	requests, err := kernel.NewRequestKeyConfig("security-key-test", [32]byte{8}, *coordinator.QueryPolicy)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	primary := &securityKeyServicePrimary{enrollment: &securityKeyPrimaryFixture{deadline: time.Now().Add(time.Minute)}, activation: &securityKeyActivationPrimaryFixture{}, session: passkeyFactorSession(t)}
	service, err := NewSecurityKeyEnrollmentService(pool, SecurityKeyEnrollmentConfig{
		ConfigurationID: "security-key-enrollment", PolicyID: "security-key-enrollment", PolicyVersion: 1,
		MaximumDuration: 5 * time.Second, TTL: 5 * time.Minute, Coordinator: coordinator, RequestKeys: requests,
		Protocol: webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1},
			ChallengeKey: challenge, MaximumDuration: 5 * time.Second},
		Store: f.parent.Store, Primary: primary, ActiveEnvelopeKeyID: "security-key-v1", Profiles: FactorProfiles{OTP: true, SecurityKeys: true},
		Risk:     risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "security-key-risk-v1", Keys: []risk.EvidenceKey{evidence}},
		Counters: riskpg.Config{Schema: "security_key_risk", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"risk": bytes.Repeat([]byte{52}, 32)}, CurrentEnvelopeKey: "risk", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{digest}}, EnforceLockouts: true},
	}, keys)
	if err != nil {
		t.Fatal(err)
	}
	return f, service, primary
}

func securityKeyServiceCaller(action string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant-a", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-a"},
		Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: "user-a"}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
}

func securityKeyServiceKey(t *testing.T, text string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The production enrollment service runs options and verify through the
// kernel request keys, the native WebAuthn owner and the MFA writers on
// PostgreSQL. A retry of the same options key recovers the original command
// metadata (same factor and expiry) without a new challenge; another key
// selects another factor. Verify confirms the key as the account's first
// active factor, a verify retry is metadata only, and one key per account
// refuses further options.
func TestSecurityKeyEnrollmentServicePostgres(t *testing.T) {
	f, service, primary := newSecurityKeyEnrollmentServiceFixture(t)
	options := func(key string) (SecurityKeyOptionsResult, error) {
		return service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, key))
	}
	first, err := options("options-a")
	if err != nil || first.Outcome != identity.CommitOutcomeCommitted || first.Replayed || first.FactorID == "" || first.ExpiresAt.IsZero() {
		t.Fatal("options did not commit a pending security key", err, first.Outcome)
	}
	challenge := securityKeyOptionsChallenge(t, f.ctx, first.Options)
	retry, err := options("options-a")
	if err != nil || !retry.Replayed || retry.Outcome != identity.CommitOutcomeCommitted || retry.CommandID != first.CommandID || retry.FactorID != first.FactorID || !retry.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatal("options retry did not recover the original command metadata", err, retry)
	}
	if primary.prepared != 1 {
		t.Fatal("options retry prepared a new primary", primary.prepared)
	}
	other, err := options("options-b")
	if err != nil || other.FactorID == first.FactorID || other.CommandID == first.CommandID {
		t.Fatal("another options key reused the first factor", err)
	}
	var pending int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&pending); err != nil || pending != 2 {
		t.Fatal("options did not persist one pending key per command", err, pending)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(key string, response []byte) (SecurityKeyVerifyResult, error) {
		return service.VerifyEnrollment(f.ctx, SecurityKeyVerifyRequest{TenantID: "tenant-a", CommandID: securityKeyServiceCommand(t, key), CeremonyID: string(first.CommandID), Response: response,
			Caller: securityKeyServiceCaller("identity.mfa.security-key-register-verify"), Origin: "https://login.example.com", Network: "127.0.0.1"})
	}
	response := securityKeyRegistrationResponse(t, signer, []byte("service-security-key"), challenge, 0)
	activated, err := verify("verify-a", response)
	if err != nil || !activated.Activated || activated.Outcome != identity.CommitOutcomeCommitted || activated.FactorID != first.FactorID {
		t.Fatal("verify did not confirm the pending security key", err, activated.Outcome)
	}
	if primary.lastParent != first.CommandID || primary.lastSnapshotLen == 0 {
		t.Fatal("activation primary did not restore the options command's retained snapshot")
	}
	var confirmed, active int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND factor_id=$1),a.active_factors FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='user-a'`, first.FactorID).Scan(&confirmed, &active); err != nil || confirmed != 1 || active != 1 {
		t.Fatal("verify did not make the key the first active factor", err, confirmed, active)
	}
	if activated.CommandID != securityKeyServiceCommand(t, "verify-a") {
		t.Fatal("verify did not run under the client's command")
	}
	replayed, err := verify("verify-a", response)
	if err != nil || !replayed.Replayed || replayed.Activated || replayed.CommandID != activated.CommandID {
		t.Fatal("verify retry was not metadata only", err, replayed)
	}
	// A changed response under the committed command is a conflict, not a
	// replay of its outcome.
	changed := securityKeyRegistrationResponse(t, signer, []byte("service-security-key-2"), challenge, 0)
	conflict, err := verify("verify-a", changed)
	var conflicted identity.ConflictError
	if !errors.As(err, &conflicted) || conflicted.CommandID != activated.CommandID || conflict.Replayed || conflict.Activated || conflict.Outcome != 0 {
		t.Fatal("a changed response under the committed command was not a conflict", err, conflict)
	}
	if _, err := options("options-c"); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("a confirmed security key did not refuse more options", err)
	}
}

func securityKeyServiceOptionsRequest(t *testing.T, key string) SecurityKeyOptionsRequest {
	return SecurityKeyOptionsRequest{TenantID: "tenant-a", IdempotencyKey: securityKeyServiceKey(t, key),
		Caller: securityKeyServiceCaller("identity.mfa.security-key-register-options"), Origin: "https://login.example.com", Network: "127.0.0.1"}
}

// Options are counted credential mutations: past the policy limit a fresh
// command is refused before any pending key, like TOTP enrollment.
func TestSecurityKeyEnrollmentServiceRateLimitPostgres(t *testing.T) {
	f, service, _ := newSecurityKeyEnrollmentServiceFixture(t, securityKeyServiceOptions{limit: 2})
	for i, key := range []string{"limit-a", "limit-b"} {
		if out, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, key)); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("options within the limit refused", i, err)
		}
	}
	denied, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "limit-c"))
	// The same kernel counter denial TOTP enrollment gets: a bare
	// ForbiddenError with a not-committed outcome.
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || denied.Outcome != identity.CommitOutcomeNotCommitted || denied.Replayed {
		t.Fatalf("options past the counted limit were not the kernel counter denial: %T %v outcome=%v", err, err, denied.Outcome)
	}
	var pending int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&pending); err != nil || pending != 2 {
		t.Fatal("rate-limited options persisted a pending key", err, pending)
	}
}

// An interrupted options commit reconciles to its original outcome. With the
// acknowledgement lost after COMMIT, the retry recovers the committed command
// and its original factor. With the connection lost before COMMIT, the Work
// rolls back and, once its lease ends, the retry's Recover proves nothing was
// committed, so no pending key or primary marker exists.
func TestSecurityKeyEnrollmentServiceInterruptedCommitPostgres(t *testing.T) {
	t.Run("acknowledgement-lost", func(t *testing.T) {
		fault := &securityKeyServiceFault{marker: []byte("identity_mfa.security_key_enrollments(")}
		f, service, _ := newSecurityKeyEnrollmentServiceFixture(t, securityKeyServiceOptions{fault: fault})
		first, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "interrupted-a"))
		if !fault.hit.Load() || err == nil || first.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("commit acknowledgement loss was not observed", fault.hit.Load(), err, first.Outcome)
		}
		retry, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "interrupted-a"))
		if err != nil || !retry.Replayed || retry.Outcome != identity.CommitOutcomeCommitted || retry.CommandID != first.CommandID || retry.FactorID != first.FactorID {
			t.Fatal("retry did not recover the committed original", err, retry)
		}
	})
	t.Run("lost-before-commit", func(t *testing.T) {
		fault := &securityKeyServiceFault{before: true, marker: []byte("identity_mfa.security_key_enrollments(")}
		f, service, _ := newSecurityKeyEnrollmentServiceFixture(t, securityKeyServiceOptions{fault: fault, lease: 2 * time.Second})
		first, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "interrupted-b"))
		if !fault.hit.Load() || err == nil || first.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("connection loss before commit was not observed", fault.hit.Load(), err, first.Outcome)
		}
		time.Sleep(2500 * time.Millisecond)
		retry, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "interrupted-b"))
		if !retry.Replayed || retry.Outcome != identity.CommitOutcomeNotCommitted || retry.CommandID != first.CommandID {
			t.Fatal("retry did not reconcile the rolled-back original to not committed", err, retry)
		}
		var pending, probes int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_enrollments),(SELECT count(*) FROM security_key_primary_probe)`).Scan(&pending, &probes); err != nil || pending != 0 || probes != 0 {
			t.Fatal("rolled-back options left a pending key or primary marker", err, pending, probes)
		}
	})
}

// An interrupted verify commit reconciles to its original outcome like
// options: a lost acknowledgement recovers the committed confirmation; a drop
// before COMMIT rolls back, and after the lease the retry's Recover proves
// nothing was confirmed.
func TestSecurityKeyEnrollmentServiceInterruptedVerifyPostgres(t *testing.T) {
	run := func(t *testing.T, before bool) (*securityKeyEnrollmentFixture, SecurityKeyVerifyResult, SecurityKeyVerifyResult, error) {
		t.Helper()
		fault := &securityKeyServiceFault{before: before, marker: []byte("identity_mfa.security_key_factors(")}
		f, service, _ := newSecurityKeyEnrollmentServiceFixture(t, securityKeyServiceOptions{fault: fault, lease: 2 * time.Second})
		options, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "verify-options"))
		if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("options unavailable", err)
		}
		challenge := securityKeyOptionsChallenge(t, f.ctx, options.Options)
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		request := SecurityKeyVerifyRequest{TenantID: "tenant-a", CommandID: securityKeyServiceCommand(t, "interrupted-verify"), CeremonyID: string(options.CommandID),
			Response: securityKeyRegistrationResponse(t, signer, []byte("interrupted-key"), challenge, 0),
			Caller:   securityKeyServiceCaller("identity.mfa.security-key-register-verify"), Origin: "https://login.example.com", Network: "127.0.0.1"}
		first, err := service.VerifyEnrollment(f.ctx, request)
		if !fault.hit.Load() || err == nil || first.Outcome == identity.CommitOutcomeCommitted || first.Activated {
			t.Fatal("verify interruption was not observed", fault.hit.Load(), err, first.Outcome)
		}
		if before {
			time.Sleep(2500 * time.Millisecond)
		}
		retry, err := service.VerifyEnrollment(f.ctx, request)
		if retry.CommandID != first.CommandID || !retry.Replayed || retry.Activated {
			t.Fatal("verify retry was not the original command's metadata", err, retry)
		}
		return f, first, retry, err
	}
	t.Run("acknowledgement-lost", func(t *testing.T) {
		f, _, retry, err := run(t, false)
		if err != nil || retry.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("retry did not recover the committed confirmation", err, retry.Outcome)
		}
		var confirmed int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.security_key_factors`).Scan(&confirmed); err != nil || confirmed != 1 {
			t.Fatal("committed confirmation missing", err, confirmed)
		}
	})
	t.Run("lost-before-commit", func(t *testing.T) {
		f, _, retry, err := run(t, true)
		if retry.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("retry did not reconcile the rolled-back confirmation to not committed", err, retry.Outcome)
		}
		var confirmed, active int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),(SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a')`).Scan(&confirmed, &active); err != nil || confirmed != 0 || active != 0 {
			t.Fatal("rolled-back verify confirmed a factor", err, confirmed, active)
		}
	})
}

// A genuine session of another user is a definite proof denial: the kernel
// passes the bare ProofDeniedError for the security-key options registration.
func TestSecurityKeyEnrollmentServiceForeignSessionPostgres(t *testing.T) {
	f, service, _ := newSecurityKeyEnrollmentServiceFixture(t)
	// The primary's genuine session is user-a's; the caller is user-b.
	r := securityKeyServiceOptionsRequest(t, "foreign-session")
	r.Caller.Request.Subject.ID, r.Caller.Request.Resource.ID = "user-b", "user-b"
	out, err := service.BeginEnrollment(f.ctx, r)
	var denied identity.ProofDeniedError
	if !errors.As(err, &denied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatalf("foreign session was not a definite proof denial: %T %v", err, err)
	}
	var pending int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.security_key_enrollments`).Scan(&pending); err != nil || pending != 0 {
		t.Fatal("foreign session created a pending key", err, pending)
	}
}

func securityKeyServiceVerifyRequest(t *testing.T, key, ceremony string, response []byte) SecurityKeyVerifyRequest {
	return SecurityKeyVerifyRequest{TenantID: "tenant-a", CommandID: securityKeyServiceCommand(t, key), CeremonyID: ceremony, Response: response,
		Caller: securityKeyServiceCaller("identity.mfa.security-key-register-verify"), Origin: "https://login.example.com", Network: "127.0.0.1"}
}

// Negative enrollment cases: one key per account under concurrent verifies,
// verify refused for another user's, an uncommitted or a confirmed ceremony,
// and a retry whose origin changed refused as a different request.
func TestSecurityKeyEnrollmentServiceNegativesPostgres(t *testing.T) {
	f, service, _ := newSecurityKeyEnrollmentServiceFixture(t)
	begin := func(key string) (SecurityKeyOptionsResult, string) {
		t.Helper()
		out, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, key))
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("options unavailable", key, err)
		}
		return out, securityKeyOptionsChallenge(t, f.ctx, out.Options)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(err error) bool {
		var forbidden identity.ForbiddenError
		return errors.As(err, &forbidden)
	}
	// A retry of the same options key with a changed origin is a different
	// request under the original key: the kernel refuses it as a conflict.
	first, firstChallenge := begin("negative-a")
	changed := securityKeyServiceOptionsRequest(t, "negative-a")
	changed.Origin = "https://other.example.com"
	if out, err := service.BeginEnrollment(f.ctx, changed); err == nil || out.Replayed && out.Outcome == identity.CommitOutcomeCommitted && out.Options != (webauthn.RegistrationOptions{}) {
		t.Fatal("options retry with a changed origin was accepted", err)
	} else {
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("options retry with a changed origin was not a request-key conflict: %T %v", err, err)
		}
	}
	// Another user cannot verify this user's ceremony.
	foreign := securityKeyServiceVerifyRequest(t, "negative-foreign", string(first.CommandID), securityKeyRegistrationResponse(t, signer, []byte("foreign-key"), firstChallenge, 0))
	foreign.Caller.Request.Subject.ID, foreign.Caller.Request.Resource.ID = "user-b", "user-b"
	if _, err := service.VerifyEnrollment(f.ctx, foreign); !refused(err) {
		t.Fatalf("another user's ceremony was not refused: %T %v", err, err)
	}
	// A ceremony that never committed has no pending key to confirm.
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.VerifyEnrollment(f.ctx, securityKeyServiceVerifyRequest(t, "negative-uncommitted", string(missing), []byte(`{}`))); !refused(err) {
		t.Fatalf("an uncommitted ceremony was not refused: %T %v", err, err)
	}
	// Two pending keys verified concurrently: one key per account, so only
	// one confirmation commits.
	second, secondChallenge := begin("negative-b")
	requests := []SecurityKeyVerifyRequest{
		securityKeyServiceVerifyRequest(t, "negative-verify-a", string(first.CommandID), securityKeyRegistrationResponse(t, signer, []byte("concurrent-key-a"), firstChallenge, 0)),
		securityKeyServiceVerifyRequest(t, "negative-verify-b", string(second.CommandID), securityKeyRegistrationResponse(t, signer, []byte("concurrent-key-b"), secondChallenge, 0)),
	}
	results := make([]SecurityKeyVerifyResult, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() { results[i], errs[i] = service.VerifyEnrollment(f.ctx, requests[i]) })
	}
	wg.Wait()
	activated := 0
	for i := range results {
		if results[i].Activated {
			activated++
		} else if errs[i] == nil {
			t.Fatal("a concurrent verify neither activated nor failed")
		}
	}
	var confirmed, active int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),a.active_factors FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='user-a'`).Scan(&confirmed, &active); err != nil || activated != 1 || confirmed != 1 || active != 1 {
		t.Fatal("concurrent verifies did not confirm exactly one key", err, activated, confirmed, active, errs)
	}
	// A confirmed ceremony cannot be verified again under a new key.
	winner := first
	if !results[0].Activated {
		winner = second
	}
	if _, err := service.VerifyEnrollment(f.ctx, securityKeyServiceVerifyRequest(t, "negative-confirmed", string(winner.CommandID), []byte(`{}`))); !refused(err) {
		t.Fatalf("a confirmed ceremony was not refused: %T %v", err, err)
	}
}

// A session rotated after options, presenting a synchronizer valid for its
// new version, is still not the options command's session: verify is
// forbidden before admission, with an empty result and no request-key row.
//
// A stand-in gate reports the rotation because a real one cannot be produced
// in the password harness: native rotation (session/postgres RotationExecutor)
// needs an aged, refresh-eligible record re-encoded by session/postgres
// internals plus a full issue-executor composition, and editing the record by
// SQL leaves a session the store cannot decode. The real password gate's
// version and CSRF refusal is proven in password/postgres.
func TestSecurityKeyEnrollmentServiceRotatedSessionPostgres(t *testing.T) {
	f, service, primary := newSecurityKeyEnrollmentServiceFixture(t)
	options, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "rotated-options"))
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("options unavailable", err)
	}
	primary.rotated = true
	out, err := service.VerifyEnrollment(f.ctx, securityKeyServiceVerifyRequest(t, "rotated-verify", string(options.CommandID), []byte(`{}`)))
	if !errors.Is(err, identity.ForbiddenError{}) || out != (SecurityKeyVerifyResult{}) {
		t.Fatalf("a rotated session's verify was not forbidden with an empty result: %T %v %+v", err, err, out)
	}
	var mappings int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.mfa.security-key-register-verify'`).Scan(&mappings); err != nil || mappings != 0 {
		t.Fatal("a refused verify wrote an admission row", err, mappings)
	}
}

// securityKeyServiceCommand derives a stable client verify command from text.
func securityKeyServiceCommand(t *testing.T, text string) identity.CommandID {
	t.Helper()
	sum := sha256.Sum256([]byte(text))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(sum[:16]))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A committed verify retry whose retained request digest cannot be read is
// an unknown match, not a conflict: the caller repeats the same request.
func TestSecurityKeyEnrollmentServiceVerifyDigestOutagePostgres(t *testing.T) {
	fault := &securityKeyServiceFault{query: true, marker: []byte("SELECT activation_request_digest")}
	f, service, _ := newSecurityKeyEnrollmentServiceFixture(t, securityKeyServiceOptions{fault: fault})
	options, err := service.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "digest-outage-options"))
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("options unavailable", err)
	}
	challenge := securityKeyOptionsChallenge(t, f.ctx, options.Options)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := securityKeyServiceVerifyRequest(t, "digest-outage", string(options.CommandID), securityKeyRegistrationResponse(t, signer, []byte("digest-outage-key"), challenge, 0))
	first, err := service.VerifyEnrollment(f.ctx, request)
	if err != nil || !first.Activated || fault.hit.Load() {
		t.Fatal("verify did not commit before the injected read", err, first.Outcome)
	}
	retry, err := service.VerifyEnrollment(f.ctx, request)
	var conflict identity.ConflictError
	if !fault.hit.Load() || errors.As(err, &conflict) || !errors.Is(err, identity.UnavailableError{}) || retry.CommandID != first.CommandID || retry.Outcome != identity.CommitOutcomeUnknown || retry.Activated {
		t.Fatal("a digest read outage was not an unknown outcome", fault.hit.Load(), err, retry)
	}
	again, err := service.VerifyEnrollment(f.ctx, request)
	if err != nil || !again.Replayed || again.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the retry after the outage did not recover the committed outcome", err, again)
	}
}
