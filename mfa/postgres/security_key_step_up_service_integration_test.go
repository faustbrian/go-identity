//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// securityKeyStepUpTestPrimary is a labeled test adapter for the consumer's
// session source: it returns a genuine session of the caller and proves no
// bearer, CSRF or current-owner check; the session owner's adapter has its
// own PostgreSQL tests. refuseCheck makes the in-Work fence refuse.
type securityKeyStepUpTestPrimary struct {
	session     session.Session
	deadline    time.Time
	prepared    int
	refuseCheck bool
}

func (p *securityKeyStepUpTestPrimary) PrepareSecurityKeyStepUpOptions(context.Context, mfa.SecurityKeyStepUpOptionsRequest, identity.CommandID) (SecurityKeyStepUpPrimary, error) {
	p.prepared++
	return p, nil
}
func (p *securityKeyStepUpTestPrimary) PrepareSecurityKeyStepUpVerify(context.Context, mfa.SecurityKeyStepUpVerifyRequest) (SecurityKeyStepUpPrimary, error) {
	p.prepared++
	return p, nil
}
func (p *securityKeyStepUpTestPrimary) Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error {
	if p.refuseCheck {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyStepUpTestPrimary) Deadline() (time.Time, error)       { return p.deadline, nil }
func (p *securityKeyStepUpTestPrimary) Original() (session.Session, error) { return p.session, nil }
func (p *securityKeyStepUpTestPrimary) Command(b identity.CommandBinding, fields []identity.FeatureField) (identity.Command, error) {
	op := securityKeyStepUpOperation(b.OperationID == securityKeyStepUpOperation(true).OperationID)
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
}

type securityKeyStepUpFixture struct {
	*securityKeyEnrollmentFixture
	service    *SecurityKeyActiveStepUpService
	enrollment *SecurityKeyEnrollmentService
	primary    *securityKeyStepUpTestPrimary
	signer     *ecdsa.PrivateKey
	keyID      []byte
	handle     []byte
	public     ed25519.PublicKey
}

// newSecurityKeyStepUpFixture enrolls one genuine confirmed security key
// through the production enrollment service, installs the step-up proof
// storage and selects the step-up service over the same native owners.
func newSecurityKeyStepUpFixture(t *testing.T) *securityKeyStepUpFixture {
	t.Helper()
	return newSecurityKeyStepUpFixtureWith(t, true, true)
}

// newSecurityKeyStepUpFixtureWith selects whether the v55/v56 target storage
// is installed and whether factor-management proofs are selected.
func newSecurityKeyStepUpFixtureWith(t *testing.T, targets, factorUpdate bool) *securityKeyStepUpFixture {
	t.Helper()
	return newSecurityKeyStepUpFixtureSelecting(t, targets, factorUpdate, false)
}

// newSecurityKeyStepUpFixtureSelecting also selects disable proofs.
func newSecurityKeyStepUpFixtureSelecting(t *testing.T, targets, factorUpdate, disable bool) *securityKeyStepUpFixture {
	t.Helper()
	f, enrollment, _ := newSecurityKeyEnrollmentServiceFixture(t)
	options, err := enrollment.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "enroll"))
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("enrollment options", err)
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte("step-up-security-key")
	verified, err := enrollment.VerifyEnrollment(f.ctx, securityKeyServiceVerifyRequest(t, "enroll-verify", string(options.CommandID), securityKeyRegistrationResponse(t, signer, keyID, securityKeyOptionsChallenge(t, f.ctx, options.Options), 0)))
	if err != nil || !verified.Activated {
		t.Fatal("enrollment verify", err)
	}
	var handle []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_handle FROM webauthn.user_handles WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&handle); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, securityKeyStepUpProofSQL); err != nil {
		t.Fatal("step-up proof storage", err)
	}
	if targets {
		installSecurityKeyStepUpTargets(t, f.ctx, f.pool)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
	signing, err := NewFactorVerificationSigningKey("step-up-v1", private)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	c := enrollment.state.config
	primary := &securityKeyStepUpTestPrimary{session: passkeyFactorSession(t), deadline: time.Now().Add(time.Hour)}
	service, err := NewSecurityKeyActiveStepUpService(f.pool, SecurityKeyActiveStepUpConfig{
		ConfigurationID: "security-key-step-up", PolicyID: "security-key-step-up", PolicyVersion: 1, MaximumDuration: c.MaximumDuration,
		Coordinator: c.Coordinator, RequestKeys: c.RequestKeys, Protocol: c.Protocol, Store: c.Store, Primary: primary,
		OrganizationActions: []auth.Purpose{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"},
		FactorUpdate:        factorUpdate, Disable: disable,
		SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{"step-up-v1": public},
		Issuer: "reference", Environment: "test", Audience: "reference-mfa", TTL: 5 * time.Minute, Risk: c.Risk, Counters: c.Counters,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &securityKeyStepUpFixture{securityKeyEnrollmentFixture: f, service: service, enrollment: enrollment, primary: primary, signer: signer, keyID: keyID, handle: handle, public: public}
}

// installSecurityKeyStepUpTargets applies the v55 expand and v56 validate
// steps exactly as the migration source returns them.
func installSecurityKeyStepUpTargets(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, sql := range []string{securityKeyStepUpTargetSQL, securityKeyStepUpTargetValidateSQL} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, sql); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("step-up target storage", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func securityKeyStepUpCaller(verify bool) authorization.DecisionContext {
	return securityKeyServiceCaller(securityKeyStepUpOperation(verify).OperationID)
}

func securityKeyStepUpBearer(*testing.T) bearerauth.BearerCredential {
	return bearerauth.NewBearerCredential(strings.Repeat("A", 43))
}

func securityKeyStepUpCSRF(t *testing.T) session.CSRFToken {
	t.Helper()
	csrf, err := session.ParseCSRFToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	return csrf
}

func (f *securityKeyStepUpFixture) options(t *testing.T, key string, action auth.Purpose, organization string) (mfa.SecurityKeyStepUpOptionsResult, string, error) {
	t.Helper()
	out, err := f.service.StepUpOptions(f.ctx, mfa.SecurityKeyStepUpOptionsRequest{TenantID: "tenant-a", IdempotencyKey: securityKeyServiceKey(t, key), Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t),
		Purpose: action, OrganizationID: organization, Caller: securityKeyStepUpCaller(false), Origin: "https://login.example.com", Network: "127.0.0.1"})
	if err != nil || out.Replayed {
		return out, "", err
	}
	var challenge string
	if terr := out.Options.TransferJSON(f.ctx, func(_ context.Context, b []byte) error {
		var wire struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(b, &wire); err != nil {
			return err
		}
		challenge = wire.PublicKey.Challenge
		return nil
	}); terr != nil || challenge == "" {
		t.Fatal("step-up challenge delivery", terr)
	}
	return out, challenge, nil
}

func (f *securityKeyStepUpFixture) verify(t *testing.T, command string, options identity.CommandID, action auth.Purpose, organization string, response []byte) (mfa.SecurityKeyStepUpVerifyResult, error) {
	t.Helper()
	return f.service.StepUpVerify(f.ctx, mfa.SecurityKeyStepUpVerifyRequest{TenantID: "tenant-a", CommandID: securityKeyServiceCommand(t, command), OptionsCommandID: options, Response: response, Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t),
		Purpose: action, OrganizationID: organization, Caller: securityKeyStepUpCaller(true), Origin: "https://login.example.com", Network: "127.0.0.1"})
}

// optionsFactor and verifyFactor run a factor-management step-up bound to
// factor.
func (f *securityKeyStepUpFixture) optionsFactor(t *testing.T, key string, factor mfa.FactorID) (mfa.SecurityKeyStepUpOptionsResult, string, error) {
	t.Helper()
	return f.optionsFor(t, key, mfa.SecurityKeyFactorUpdatePurpose, factor)
}

// optionsFor runs options for a factor-bound purpose.
func (f *securityKeyStepUpFixture) optionsFor(t *testing.T, key string, purpose auth.Purpose, factor mfa.FactorID) (mfa.SecurityKeyStepUpOptionsResult, string, error) {
	t.Helper()
	out, err := f.service.StepUpOptions(f.ctx, mfa.SecurityKeyStepUpOptionsRequest{TenantID: "tenant-a", IdempotencyKey: securityKeyServiceKey(t, key), Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t),
		Purpose: purpose, FactorID: factor, Caller: securityKeyStepUpCaller(false), Origin: "https://login.example.com", Network: "127.0.0.1"})
	if err != nil || out.Replayed {
		return out, "", err
	}
	var challenge string
	if terr := out.Options.TransferJSON(f.ctx, func(_ context.Context, b []byte) error {
		var wire struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(b, &wire); err != nil {
			return err
		}
		challenge = wire.PublicKey.Challenge
		return nil
	}); terr != nil || challenge == "" {
		t.Fatal("step-up challenge delivery", terr)
	}
	return out, challenge, nil
}

func (f *securityKeyStepUpFixture) verifyFactor(t *testing.T, command string, options identity.CommandID, factor mfa.FactorID, response []byte) (mfa.SecurityKeyStepUpVerifyResult, error) {
	t.Helper()
	return f.verifyFor(t, command, options, mfa.SecurityKeyFactorUpdatePurpose, factor, response)
}

// verifyFor runs verify for a factor-bound purpose.
func (f *securityKeyStepUpFixture) verifyFor(t *testing.T, command string, options identity.CommandID, purpose auth.Purpose, factor mfa.FactorID, response []byte) (mfa.SecurityKeyStepUpVerifyResult, error) {
	t.Helper()
	return f.service.StepUpVerify(f.ctx, mfa.SecurityKeyStepUpVerifyRequest{TenantID: "tenant-a", CommandID: securityKeyServiceCommand(t, command), OptionsCommandID: options, Response: response, Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t),
		Purpose: purpose, FactorID: factor, Caller: securityKeyStepUpCaller(true), Origin: "https://login.example.com", Network: "127.0.0.1"})
}

// factorID reads the enrolled key's confirmed factor ID.
func (f *securityKeyStepUpFixture) factorID(t *testing.T) mfa.FactorID {
	t.Helper()
	var id string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return mfa.FactorID(id)
}

// assertion is a genuine user-verified ES256 assertion by the enrolled key.
func (f *securityKeyStepUpFixture) assertion(t *testing.T, challenge string, count uint32, flags byte) []byte {
	t.Helper()
	client, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": "https://login.example.com", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("example.com"))
	data := append(append([]byte{}, rp[:]...), flags)
	data = append(data, byte(count>>24), byte(count>>16), byte(count>>8), byte(count))
	h := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(data), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, f.signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(f.keyID), "rawId": b64(f.keyID), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig), "userHandle": b64(f.handle)}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func (f *securityKeyStepUpFixture) state(t *testing.T, ceremony identity.CommandID) securityKeyStepUpStateRow {
	t.Helper()
	var s securityKeyStepUpStateRow
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factor_verifications),
 (SELECT count(*) FROM webauthn.ceremonies WHERE ceremony_id=$1 AND consumed_by IS NOT NULL),
 (SELECT version::integer FROM webauthn.credentials WHERE credential_id=$2)`, string(ceremony), f.keyID).Scan(&s.proofs, &s.consumed, &s.credential); err != nil {
		t.Fatal(err)
	}
	return s
}

type securityKeyStepUpStateRow struct{ proofs, consumed, credential int }

// The production step-up service issues options bound to the session, its
// version, the action and the organization, then verifies a genuine
// user-verified assertion: the counter advances, the ceremony is consumed
// and one signed schema 4 proof bound to the organization is stored in one
// Work, and the proof is delivered once. Retries are metadata only.
func TestSecurityKeyStepUpServicePostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	options, challenge, err := f.options(t, "step-up-a", "identity.organization.archive", "organization-a")
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted || options.ExpiresAt.IsZero() {
		t.Fatal("step-up options did not commit", err, options.Outcome)
	}
	retry, _, err := f.options(t, "step-up-a", "identity.organization.archive", "organization-a")
	if err != nil || !retry.Replayed || retry.CommandID != options.CommandID || retry.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("options retry was not the original metadata", err, retry)
	}
	before := f.state(t, options.CommandID)
	verified, err := f.verify(t, "step-up-verify-a", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05))
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a genuine step-up assertion was refused", err, verified.Outcome)
	}
	proof := verified.StepUpProof.Bindings()
	if proof.Proof.Method != "security-key" || proof.Proof.Purpose != "identity.organization.archive" || proof.Action != "identity.organization.archive" || proof.SessionID != "session-a" || proof.SessionVersion != 1 || proof.Proof.Subject != "user-a" || proof.Proof.Audience != "reference-mfa" {
		t.Fatal("the delivered proof is not the action's session-bound security-key proof", proof)
	}
	after := f.state(t, options.CommandID)
	if after.proofs != before.proofs+1 || after.consumed != 1 || after.credential != before.credential+1 {
		t.Fatal("verify did not commit proof, ceremony and counter together", before, after)
	}
	var organization string
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT organization_id,record FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, string(proof.Proof.ID)).Scan(&organization, &wire); err != nil || organization != "organization-a" {
		t.Fatal("the proof row is not bound to the organization", err, organization)
	}
	record, err := decodeSecurityKeyFactorVerificationRecord(proof.Proof.ID, "tenant-a", "user-a", wire)
	if err != nil || record.OrganizationID != "organization-a" || record.Original.Proof != proof {
		t.Fatal("the stored record is not the delivered organization-bound proof", err)
	}
	frame, err := record.Original.SigningBytes()
	if err != nil || !ed25519.Verify(f.public, frame, record.Original.Signature) {
		t.Fatal("the stored proof is not signed by the configured key", err)
	}
	replayed, err := f.verify(t, "step-up-verify-a", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05))
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.StepUpProof.Bindings() != (auth.ReauthenticationProof{}) {
		t.Fatal("a verify retry redelivered the proof", err)
	}
	if again := f.state(t, options.CommandID); again != after {
		t.Fatal("a verify retry wrote again", after, again)
	}
	// A fresh command replaying the consumed ceremony is refused.
	if _, err := f.verify(t, "step-up-verify-b", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 2, 0x05)); err == nil {
		t.Fatal("a consumed ceremony verified again")
	}
	if again := f.state(t, options.CommandID); again != after {
		t.Fatal("a replayed ceremony wrote", after, again)
	}
}

// A verify naming another organization, action or ceremony scope, or an
// assertion without user verification, is refused definitely before any
// reservation, with nothing consumed; the genuine verify still succeeds.
func TestSecurityKeyStepUpServiceRefusesAnotherScopePostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	options, challenge, err := f.options(t, "step-up-scope", "identity.organization.archive", "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	before := f.state(t, options.CommandID)
	for name, c := range map[string]struct {
		action       auth.Purpose
		organization string
		flags        byte
	}{
		"another organization": {"identity.organization.archive", "organization-b", 0x05},
		"another action":       {"identity.organization.delete", "organization-a", 0x05},
		"no user verification": {"identity.organization.archive", "organization-a", 0x01},
	} {
		out, err := f.verify(t, "verify-"+name, options.CommandID, c.action, c.organization, f.assertion(t, challenge, 1, c.flags))
		var denied identity.ProofDeniedError
		if !errors.As(err, &denied) || out.Outcome == identity.CommitOutcomeCommitted || out.StepUpProof.Bindings() != (auth.ReauthenticationProof{}) {
			t.Fatal("a verify outside the ceremony's scope was not refused definitely", name, err, out.Outcome)
		}
		if got := f.state(t, options.CommandID); got != before {
			t.Fatal("a refused verify wrote", name, before, got)
		}
	}
	if out, err := f.verify(t, "verify-genuine", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05)); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the genuine holder lost the ceremony after refusals", err)
	}
}

// A session fence that refuses in the verify Work, or a confirmed key that
// was removed after options, refuses the verify with nothing consumed and
// no proof.
func TestSecurityKeyStepUpServiceFencesTheFactorAndSessionPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	options, challenge, err := f.options(t, "step-up-fence", "identity.organization.restore", "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	before := f.state(t, options.CommandID)
	f.primary.refuseCheck = true
	if out, err := f.verify(t, "verify-session", options.CommandID, "identity.organization.restore", "organization-a", f.assertion(t, challenge, 1, 0x05)); err == nil || out.StepUpProof.Bindings() != (auth.ReauthenticationProof{}) {
		t.Fatal("a refused session fence issued a proof", err)
	}
	if got := f.state(t, options.CommandID); got != before {
		t.Fatal("a refused session fence wrote", before, got)
	}
	f.primary.refuseCheck = false
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	var refused identity.ForbiddenError
	if out, err := f.verify(t, "verify-removed", options.CommandID, "identity.organization.restore", "organization-a", f.assertion(t, challenge, 1, 0x05)); !errors.As(err, &refused) || out.StepUpProof.Bindings() != (auth.ReauthenticationProof{}) {
		t.Fatal("a removed key verified a step-up", err)
	}
	if got := f.state(t, options.CommandID); got.proofs != before.proofs || got.consumed != 0 {
		t.Fatal("a removed key's verify wrote", before, got)
	}
}

// The accepted deviation: the ceremony binds session, version, action and
// organization, not the factor generation. A generation bump with the same
// key still confirmed (another factor change for the account) issues the
// proof under the new generation, which verify fences as current and the
// action consumer re-checks; a removed or replaced key is refused.
func TestSecurityKeyStepUpServiceIssuesUnderTheCurrentGenerationPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	options, challenge, err := f.options(t, "step-up-generation", "identity.organization.owner-transfer", "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	var generation uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id='tenant-a' AND user_id='user-a' RETURNING version::text::bigint`).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	verified, err := f.verify(t, "verify-generation", options.CommandID, "identity.organization.owner-transfer", "organization-a", f.assertion(t, challenge, 1, 0x05))
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a same-key generation bump refused the step-up", err)
	}
	var stored uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_authority_version::text::bigint FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, string(verified.StepUpProof.Bindings().Proof.ID)).Scan(&stored); err != nil || stored != generation {
		t.Fatal("the proof was not issued under the current generation", err, stored, generation)
	}
}

// User anonymization erases a step-up proof's signed record, after which
// the residual check passes, the proof can no longer be read or consumed,
// and the rest of the row is immutable original history.
func TestSecurityKeyStepUpProofAnonymizationErasurePostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	options, challenge, err := f.options(t, "step-up-erase", "identity.organization.archive", "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	verified, err := f.verify(t, "verify-erase", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05))
	if err != nil {
		t.Fatal(err)
	}
	id := string(verified.StepUpProof.Bindings().Proof.ID)
	residual := func() bool {
		t.Helper()
		var remains bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT `+userAnonymizeMFAResidualSecurityKeyVerificationSQL, "tenant-a", "user-a").Scan(&remains); err != nil {
			t.Fatal(err)
		}
		return remains
	}
	if !residual() {
		t.Fatal("the residual check missed a retained step-up proof")
	}
	// The security-key source reads the proof from its own storage and a
	// TOTP source cannot, so the constructor is tied to that storage.
	source, err := NewSecurityKeyFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(id)); err != nil || got.Proof != verified.StepUpProof.Bindings() || len(got.Signature) == 0 {
		t.Fatal("the security-key source did not read the retained proof", err)
	}
	totp, err := NewFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := totp.Reauthentication(f.ctx, auth.ProofID(id)); err == nil || got.Proof != (auth.ReauthenticationProof{}) {
		t.Fatal("a TOTP source read a security-key proof")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "user-a"}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	result, err := eraseUserAnonymizeSecurityKeyVerificationPage(f.ctx, tx, scope, UserAnonymizeSecurityKeyVerificationPage{Limit: 64}, f.service.state.config.VerificationKeys)
	if err != nil || result.Erased != 1 || result.Examined != 1 || result.More {
		_ = tx.Rollback(f.ctx)
		t.Fatal("the eraser did not erase the one signed proof", err, result)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if residual() {
		t.Fatal("the residual check still reports an erased proof")
	}
	if _, err := source.Reauthentication(f.ctx, auth.ProofID(id)); !errors.Is(err, auth.ErrInvalidProof) {
		t.Fatal("an erased proof was still readable", err)
	}
	for _, mutation := range []string{
		`UPDATE identity_mfa.security_key_factor_verifications SET record=decode('01','hex') WHERE proof_id=$1`,
		`UPDATE identity_mfa.security_key_factor_verifications SET organization_id='organization-b' WHERE proof_id=$1`,
		`DELETE FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, mutation, id); err == nil {
			t.Fatal("erased step-up proof history could be changed", mutation)
		}
	}
	again, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Rollback(context.Background())
	if result, err := eraseUserAnonymizeSecurityKeyVerificationPage(f.ctx, again, scope, UserAnonymizeSecurityKeyVerificationPage{Limit: 64}, f.service.state.config.VerificationKeys); err != nil || result.Erased != 0 || result.Examined != 1 {
		t.Fatal("erasure was not idempotent", err, result)
	}
}

// A host that deselected the step-up still erases its users' retained
// proofs with the standalone eraser's verification keys alone, no service
// composed. An eraser missing the signing key fails closed and changes
// nothing.
func TestSecurityKeyStepUpProofEraserWithoutServicePostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	options, challenge, err := f.options(t, "step-up-retained", "identity.organization.archive", "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	verified, err := f.verify(t, "verify-retained", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05))
	if err != nil {
		t.Fatal(err)
	}
	id := string(verified.StepUpProof.Bindings().Proof.ID)
	keys := f.service.state.config.VerificationKeys
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "user-a"}
	erase := func(eraser *SecurityKeyStepUpProofEraser) (UserAnonymizeSecurityKeyVerificationPageResult, error) {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Admission is the shared prefix both erasers run; like the service
		// erasure row, this drives the material pass with the eraser's keys.
		result, err := eraseUserAnonymizeSecurityKeyVerificationPage(f.ctx, tx, scope, UserAnonymizeSecurityKeyVerificationPage{Limit: 64}, eraser.keys)
		if err != nil {
			_ = tx.Rollback(f.ctx)
			return result, err
		}
		return result, tx.Commit(f.ctx)
	}
	present := func() bool {
		t.Helper()
		var remains bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record IS NOT NULL FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, id).Scan(&remains); err != nil {
			t.Fatal(err)
		}
		return remains
	}
	wrong, err := NewSecurityKeyStepUpProofEraser(map[string]ed25519.PublicKey{"other-key": ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if _, err := erase(wrong); !errors.As(err, &unavailable) || !present() {
		t.Fatal("an eraser without the signing key erased or did not fail closed", err)
	}
	eraser, err := NewSecurityKeyStepUpProofEraser(keys)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := erase(eraser); err != nil || result.Erased != 1 || result.Examined != 1 || result.More || present() {
		t.Fatal("the standalone eraser did not erase the retained proof", err, result)
	}
	var remains bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT `+userAnonymizeMFAResidualSecurityKeyVerificationSQL, "tenant-a", "user-a").Scan(&remains); err != nil || remains {
		t.Fatal("the residual check still reports the erased proof", err, remains)
	}
}
