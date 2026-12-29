//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// securityKeyRemovalTestPrimary is the step-up test session adapter under
// the removal's own operation.
type securityKeyRemovalTestPrimary struct{ *securityKeyStepUpTestPrimary }

func (p securityKeyRemovalTestPrimary) PrepareSecurityKeyFactorUpdate(_ context.Context, _ mfa.FactorUpdateRequest, _ identity.CommandID) (SecurityKeyStepUpPrimary, error) {
	p.prepared++
	return p, nil
}

func (p securityKeyRemovalTestPrimary) Command(b identity.CommandBinding, fields []identity.FeatureField) (identity.Command, error) {
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: securityKeyFactorUpdateOperation(), Fields: fields})
}

// securityKeyRemovalTestSessions is a labeled session-effect adapter: it
// checks it runs inside the removal's exact feature scope and records the
// commands it saw. Recover reports what this process applied and checked.
type securityKeyRemovalTestSessions struct {
	applied, checked map[identity.CommandID]int
}

func (s *securityKeyRemovalTestSessions) scope(w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) (identity.CommandBinding, error) {
	b, f, l, err := w.FeatureScope(owner)
	spec, ok := c.Feature()
	if err != nil || !ok || spec.Binding != b || f.Operation != securityKeyFactorUpdateOperation() && f.Operation != securityKeyDisableOperation() || l.EventType != "factor.removed.v1" || b.RecordID != string(b.UserID) {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	return b, nil
}

func (s *securityKeyRemovalTestSessions) Apply(_ context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	b, err := s.scope(w, owner, c)
	if err == nil {
		s.applied[b.CommandID]++
	}
	return err
}

func (s *securityKeyRemovalTestSessions) Check(_ context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	b, err := s.scope(w, owner, c)
	if err != nil || s.applied[b.CommandID] == 0 {
		return identity.ForbiddenError{}
	}
	s.checked[b.CommandID]++
	return nil
}

func (s *securityKeyRemovalTestSessions) Recover(_ context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	b, _, _, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if s.checked[b.CommandID] > 0 {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

// securityKeyRemovalTestRecovery is a labeled email recovery adapter that
// requires the removal action in the command and counts its checks.
type securityKeyRemovalTestRecovery struct{ checks int }

func (*securityKeyRemovalTestRecovery) FactorRemovalRecoveryIdentity() [32]byte { return [32]byte{7} }

func (r *securityKeyRemovalTestRecovery) CheckFactorRemovalRecovery(_ context.Context, _ kernel.Work, _ kernel.FeatureExecutionContributor, c identity.Command) error {
	spec, ok := c.Feature()
	if !ok {
		return identity.ForbiddenError{}
	}
	for _, field := range spec.Fields {
		if field.Name == "factor.action" && field.Value.Uint64 == uint64(mfa.Remove) {
			r.checks++
			return nil
		}
	}
	return identity.ForbiddenError{}
}

type securityKeyRemovalFixture struct {
	*securityKeyStepUpFixture
	removal  *SecurityKeyFactorUpdateService
	sessions *securityKeyRemovalTestSessions
	recovery *securityKeyRemovalTestRecovery
	target   mfa.FactorID
}

// newSecurityKeyRemovalFixture enrolls one confirmed key, installs the
// removal effect storage and selects the removal service; recovery selects
// the email recovery path a last-factor removal needs.
func newSecurityKeyRemovalFixture(t *testing.T, recovery bool) *securityKeyRemovalFixture {
	t.Helper()
	f := newSecurityKeyStepUpFixture(t)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, securityKeyFactorUpdateEffectsSQL); err != nil {
		_ = tx.Rollback(f.ctx)
		t.Fatal("removal effect storage", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	out := &securityKeyRemovalFixture{securityKeyStepUpFixture: f, sessions: &securityKeyRemovalTestSessions{applied: map[identity.CommandID]int{}, checked: map[identity.CommandID]int{}}, recovery: &securityKeyRemovalTestRecovery{}, target: f.factorID(t)}
	c := SecurityKeyFactorUpdateConfig{Primary: securityKeyRemovalTestPrimary{f.primary}, Sessions: out.sessions, MaximumAge: 5 * time.Minute, PrimaryMaximumAge: 5 * time.Minute}
	if recovery {
		c.RemovalRecoveryPath, c.RemovalRecovery = auth.RecoveryPathEmail, out.recovery
	}
	if out.removal, err = NewSecurityKeyFactorUpdateService(f.service, c); err != nil {
		t.Fatal(err)
	}
	return out
}

// proof issues a fresh factor-management proof for factor.
func (f *securityKeyRemovalFixture) proof(t *testing.T, key string, factor mfa.FactorID, count uint32) auth.Proof {
	t.Helper()
	options, challenge, err := f.optionsFactor(t, key+"-options", factor)
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("factor-management options", err)
	}
	verified, err := f.verifyFactor(t, key+"-verify", options.CommandID, factor, f.assertion(t, challenge, count, 0x05))
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("factor-management verify", err)
	}
	return verified.StepUpProof.Bindings().Proof
}

func (f *securityKeyRemovalFixture) remove(t *testing.T, key string, factor mfa.FactorID, version uint64, proof auth.Proof) (mfa.FactorUpdateResult, error) {
	t.Helper()
	return f.removal.FactorUpdate(f.ctx, mfa.FactorUpdateRequest{TenantID: "tenant-a", FactorID: factor, Action: mfa.Remove, ExpectedVersion: version, FactorProof: proof,
		Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t), Caller: securityKeyServiceCaller("identity.mfa.factor-update"),
		Origin: "https://login.example.com", Network: "127.0.0.1", IdempotencyKey: securityKeyServiceKey(t, key)})
}

// addConfirmedTOTP gives the account a second active factor.
func (f *securityKeyRemovalFixture) addConfirmedTOTP(t *testing.T) {
	t.Helper()
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw := mustContinuationCommandBytes(string(factor))
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, []any{raw}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.mfa.enable')`, []any{raw}},
		{`INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES('tenant-a','user-a',$1,2,1,1,'SHA1',6,30,0,'Example',decode('01','hex'),$2,'identity.mfa.enable',$3,$4,$3)`, []any{string(factor), raw, now, now.Add(5 * time.Minute)}},
		{`UPDATE identity_mfa.factor_authorities SET active_factors=2 WHERE tenant_id='tenant-a' AND user_id='user-a' AND active_factors=1`, nil},
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, step.sql, step.args...); err != nil {
			t.Fatal("second factor", err)
		}
	}
}

// securityKeyRemovalState is every row a removal writes or must keep.
type securityKeyRemovalState struct {
	Factors, Enrollments, References, Effects, Removals int
	Authority                                           string
	Active                                              int
	Credential                                          string
	PublicKey                                           bool
	Used                                                int
}

func (f *securityKeyRemovalFixture) state(t *testing.T) securityKeyRemovalState {
	t.Helper()
	var s securityKeyRemovalState
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND factor_id=$1),
 (SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND factor_id=$1),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id='tenant-a' AND factor_id=$1 AND method='security-key'),
 (SELECT count(*) FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id='tenant-a'),
 (SELECT count(*) FROM webauthn.effects WHERE tenant_id='tenant-a' AND purpose='identity.mfa.factor-update'),
 (SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'),
 (SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'),
 (SELECT version::text FROM webauthn.credentials WHERE tenant_id='tenant-a' AND credential_id=$2),
 (SELECT COALESCE(record->>'PublicKey','')<>'' FROM webauthn.credentials WHERE tenant_id='tenant-a' AND credential_id=$2),
 (SELECT count(*) FROM identity_mfa.security_key_factor_verifications WHERE tenant_id='tenant-a' AND used_command_id IS NOT NULL)`, string(f.target), f.keyID).
		Scan(&s.Factors, &s.Enrollments, &s.References, &s.Effects, &s.Removals, &s.Authority, &s.Active, &s.Credential, &s.PublicKey, &s.Used); err != nil {
		t.Fatal(err)
	}
	return s
}

// A removal of a key beside another active factor erases the confirmed
// factor and enrollment and keeps the reference, revokes the WebAuthn
// credential, consumes the target-bound proof once, revokes sessions,
// advances the generation and lowers the active count in one committed
// Work; a retry and recovery report the outcome only, and the key can no
// longer step up.
func TestSecurityKeyFactorUpdateRemovesTheKeyPostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, false)
	f.addConfirmedTOTP(t)
	proof := f.proof(t, "remove", f.target, 1)
	before := f.state(t)
	if before.Factors != 1 || before.Enrollments != 1 || before.References != 1 || before.Active != 2 || !before.PublicKey || before.Used != 0 {
		t.Fatal("unexpected starting state", before)
	}
	out, err := f.remove(t, "remove", f.target, 2, proof)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the removal did not commit", err)
	}
	if out.Factor.ID != f.target || out.Factor.Method != "security-key" || out.Factor.State != mfa.FactorRevoked || out.Factor.Version != 3 {
		t.Fatal("the result does not describe the removed key", out.Factor)
	}
	after := f.state(t)
	authority := map[string]string{"1": "2", "2": "3", "3": "4"}[before.Authority]
	if after.Factors != 0 || after.Enrollments != 0 || after.References != 1 || after.Effects != 1 || after.Removals != 1 || after.Authority != authority || after.Active != 1 || after.PublicKey || after.Credential == before.Credential || after.Used != 1 {
		t.Fatal("the removal's effects are not exact", before, after)
	}
	id, err := base64.RawURLEncoding.DecodeString(string(out.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var usedBy []byte
	var usedPurpose, effectProof string
	var recovery []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT v.used_command_id,v.used_purpose,e.proof_id,e.recovery_identity FROM identity_mfa.security_key_factor_update_effects e JOIN identity_mfa.security_key_factor_verifications v ON v.proof_id=e.proof_id WHERE e.command_id=$1 AND e.factor_id=$2 AND v.target_factor_id=$2`, id, string(f.target)).Scan(&usedBy, &usedPurpose, &effectProof, &recovery); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(usedBy, id) || usedPurpose != "identity.mfa.factor-update" || effectProof != string(proof.ID) || recovery != nil {
		t.Fatal("the proof was not consumed by exactly this removal", usedPurpose, effectProof)
	}
	if f.sessions.applied[out.CommandID] != 1 || f.sessions.checked[out.CommandID] == 0 {
		t.Fatal("sessions were not revoked in the removing Work", f.sessions.applied, f.sessions.checked)
	}
	var committed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id='tenant-a' AND purpose='identity.mfa.factor-update' AND command_id=$1 AND state='committed'`, id).Scan(&committed); err != nil || committed != 1 {
		t.Fatal("the removal command is not committed", committed, err)
	}
	replay, err := f.remove(t, "remove", f.target, 2, proof)
	if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.CommandID != out.CommandID || replay.Factor != (mfa.FactorProjection{}) {
		t.Fatal("a retry did not report the outcome only", err, replay.Factor)
	}
	if got := f.state(t); got != after || f.sessions.applied[out.CommandID] != 1 {
		t.Fatal("a retry repeated the removal", after, got)
	}
	recovered, err := f.removal.RecoverFactorUpdate(f.ctx, identity.RecoveryQuery{CommandID: out.CommandID, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: "identity.mfa.factor-update"}, securityKeyServiceCaller("identity.mfa.factor-update"))
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Factor != (mfa.FactorProjection{}) {
		t.Fatal("recovery did not report the committed outcome", err)
	}
	if _, err := f.remove(t, "remove-again", f.target, 2, proof); err == nil {
		t.Fatal("a consumed proof removed again")
	}
	if _, _, err := f.optionsFactor(t, "after-removal", f.target); err == nil {
		t.Fatal("a removed key could still step up")
	}
}

// Removing the last active factor keeps a recovery path: without the email
// recovery selection it is refused with nothing written; with it the
// recovery owner is checked in the Work and its identity is recorded.
func TestSecurityKeyFactorUpdateLastFactorPostgres(t *testing.T) {
	t.Run("unselected", func(t *testing.T) {
		f := newSecurityKeyRemovalFixture(t, false)
		proof := f.proof(t, "last-unselected", f.target, 1)
		before := f.state(t)
		var refused identity.ForbiddenError
		if out, err := f.remove(t, "last-unselected", f.target, 2, proof); !errors.As(err, &refused) || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("an unselected last-factor removal was not refused", err)
		}
		if got := f.state(t); got != before || len(f.sessions.applied) != 0 {
			t.Fatal("an unselected last-factor removal wrote", before, got)
		}
		var commands int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id='tenant-a' AND purpose='identity.mfa.factor-update'`).Scan(&commands); err != nil || commands != 0 {
			t.Fatal("an unselected last-factor removal reserved a command", commands, err)
		}
	})
	t.Run("email-recovery", func(t *testing.T) {
		f := newSecurityKeyRemovalFixture(t, true)
		proof := f.proof(t, "last-recovery", f.target, 1)
		out, err := f.remove(t, "last-recovery", f.target, 2, proof)
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("a last-factor removal with email recovery did not commit", err)
		}
		if got := f.state(t); got.Factors != 0 || got.Active != 0 || got.Effects != 1 || got.Used != 1 || got.PublicKey {
			t.Fatal("the last-factor removal's effects are not exact", got)
		}
		var recovery []byte
		var activeBefore, activeAfter int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT recovery_identity,active_before,active_after FROM identity_mfa.security_key_factor_update_effects WHERE factor_id=$1`, string(f.target)).Scan(&recovery, &activeBefore, &activeAfter); err != nil {
			t.Fatal(err)
		}
		want := f.recovery.FactorRemovalRecoveryIdentity()
		if !bytes.Equal(recovery, want[:]) || activeBefore != 1 || activeAfter != 0 || f.recovery.checks < 2 {
			t.Fatal("the kept recovery path was not checked and recorded", activeBefore, activeAfter, f.recovery.checks)
		}
	})
}

// Every refusal leaves the account unchanged: a proof naming another
// factor, an owner-action proof, a stale expected version, an unsupported
// action, a generation advanced since the proof, a proof from another
// session and a session refused in the Work.
func TestSecurityKeyFactorUpdateRefusalsPostgres(t *testing.T) {
	var denied identity.ProofDeniedError
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func())
		want  any
	}{
		{"other-factor", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			r := f.request(t, "other-factor", f.proof(t, "other-factor", f.target, 1))
			r.FactorID = "AAAAAAAAAAAAAAAAAAAAAQ"
			return r, nil
		}, &denied},
		{"owner-action-proof", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			options, challenge, err := f.options(t, "owner-proof-options", "identity.organization.archive", "organization-a")
			if err != nil {
				t.Fatal(err)
			}
			verified, err := f.verify(t, "owner-proof-verify", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05))
			if err != nil {
				t.Fatal(err)
			}
			proof := verified.StepUpProof.Bindings().Proof
			proof.Purpose = mfa.SecurityKeyFactorUpdatePurpose
			return f.request(t, "owner-action-proof", proof), nil
		}, &denied},
		{"stale-version", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			r := f.request(t, "stale-version", f.proof(t, "stale-version", f.target, 1))
			r.ExpectedVersion = 1
			return r, nil
		}, &conflict},
		{"rename", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			r := f.request(t, "rename", f.proof(t, "rename", f.target, 1))
			r.Action, r.Name = mfa.Rename, "renamed"
			return r, nil
		}, &forbidden},
		{"advanced-generation", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			r := f.request(t, "advanced-generation", f.proof(t, "advanced-generation", f.target, 1))
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
				t.Fatal(err)
			}
			return r, nil
		}, &forbidden},
		{"other-session", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			r := f.request(t, "other-session", f.proof(t, "other-session", f.target, 1))
			original := f.primary.session
			spec, err := original.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			spec.SessionID = "session-b"
			if f.primary.session, err = session.NewSession(spec); err != nil {
				t.Fatal(err)
			}
			return r, func() { f.primary.session = original }
		}, &denied},
		{"session-refused-in-work", func(t *testing.T, f *securityKeyRemovalFixture) (mfa.FactorUpdateRequest, func()) {
			r := f.request(t, "session-refused-in-work", f.proof(t, "session-refused-in-work", f.target, 1))
			f.primary.refuseCheck = true
			return r, func() { f.primary.refuseCheck = false }
		}, &forbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyRemovalFixture(t, false)
			f.addConfirmedTOTP(t)
			r, undo := c.setup(t, f)
			if undo != nil {
				defer undo()
			}
			before := f.state(t)
			out, err := f.removal.FactorUpdate(f.ctx, r)
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted || !errors.As(err, c.want) {
				t.Fatal("the removal was not refused as expected", err)
			}
			if got := f.state(t); got != before {
				t.Fatal("a refused removal wrote", before, got)
			}
		})
	}
}

func (f *securityKeyRemovalFixture) request(t *testing.T, key string, proof auth.Proof) mfa.FactorUpdateRequest {
	t.Helper()
	return mfa.FactorUpdateRequest{TenantID: "tenant-a", FactorID: f.target, Action: mfa.Remove, ExpectedVersion: 2, FactorProof: proof,
		Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t), Caller: securityKeyServiceCaller("identity.mfa.factor-update"),
		Origin: "https://login.example.com", Network: "127.0.0.1", IdempotencyKey: securityKeyServiceKey(t, key)}
}

// Any of the user's own confirmed keys may authorize removing another: key A
// asserts a factor-management proof naming key B, and B is removed while A
// stays confirmed, beside it as the remaining factor. Enrollment and
// step-up take one key per account today, so B is enrolled while A is set
// aside, and the step-up runs while B is set aside; each is restored before
// the removal.
func TestSecurityKeyFactorUpdateAnotherKeyAuthorizesRemovalPostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, false)
	a := f.target
	hold := func(factor mfa.FactorID) func() {
		t.Helper()
		table := "public.held_" + strings.ToLower(strings.NewReplacer("-", "_").Replace(string(factor)))
		if _, err := f.pool.Raw().Exec(f.ctx, `CREATE TABLE `+table+` AS SELECT * FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND factor_id=$1`, string(factor)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND factor_id=$1`, string(factor)); err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.security_key_factors SELECT * FROM `+table); err != nil {
				t.Fatal("restore a held key", err)
			}
		}
	}
	// Enroll B for real while A is set aside and the account has no active
	// factor, then restore A beside it.
	restoreA := hold(a)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=0 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	options, err := f.enrollment.BeginEnrollment(f.ctx, securityKeyServiceOptionsRequest(t, "enroll-b"))
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("key B enrollment options", err)
	}
	signerB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyB := []byte("removed-security-key")
	verified, err := f.enrollment.VerifyEnrollment(f.ctx, securityKeyServiceVerifyRequest(t, "enroll-b-verify", string(options.CommandID), securityKeyRegistrationResponse(t, signerB, keyB, securityKeyOptionsChallenge(t, f.ctx, options.Options), 0)))
	if err != nil || !verified.Activated {
		t.Fatal("key B enrollment verify", err)
	}
	b := mfa.FactorID(options.FactorID)
	restoreA()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=2 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	// A asserts a proof naming B while B is set aside.
	restoreB := hold(b)
	proof := f.proof(t, "another-key", b, 1)
	restoreB()
	var proofFactor, target string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id,target_factor_id FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, string(proof.ID)).Scan(&proofFactor, &target); err != nil || proofFactor != string(a) || target != string(b) {
		t.Fatal("the proof is not A's naming B", proofFactor, target, err)
	}
	out, err := f.remove(t, "another-key", b, 2, proof)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Factor.ID != b || out.Factor.State != mfa.FactorRevoked {
		t.Fatal("key A did not authorize removing key B", err)
	}
	var keysLeft int
	var active int
	var liveA, liveB bool
	var recovery []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a' AND factor_id=$1),
 (SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'),
 (SELECT COALESCE(record->>'PublicKey','')<>'' FROM webauthn.credentials WHERE tenant_id='tenant-a' AND credential_id=$2),
 (SELECT COALESCE(record->>'PublicKey','')<>'' FROM webauthn.credentials WHERE tenant_id='tenant-a' AND credential_id=$3),
 (SELECT recovery_identity FROM identity_mfa.security_key_factor_update_effects WHERE factor_id=$4)`, string(a), f.keyID, keyB, string(b)).Scan(&keysLeft, &active, &liveA, &liveB, &recovery); err != nil {
		t.Fatal(err)
	}
	if keysLeft != 1 || active != 1 || !liveA || liveB || recovery != nil {
		t.Fatal("removing B through A's proof did not keep exactly A", keysLeft, active, liveA, liveB)
	}
}

// User anonymization after a removal erases the consumed proof's signed
// record, after which no MFA residual remains. The effect row holds only
// opaque identifiers, versions and the recovery configuration digest, like
// the TOTP and OTP factor-update effect rows, so it stays as immutable
// history: its parents (the factor reference and the proof row) are never
// deleted, and the removal still recovers as committed.
func TestSecurityKeyFactorUpdateSurvivesAnonymizationPostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, true)
	proof := f.proof(t, "anonymize", f.target, 1)
	out, err := f.remove(t, "anonymize", f.target, 2, proof)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the removal did not commit", err)
	}
	effect := func() string {
		t.Helper()
		var row string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pg_catalog.to_jsonb(e)::text FROM identity_mfa.security_key_factor_update_effects e WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target)).Scan(&row); err != nil {
			t.Fatal("the effect row is missing", err)
		}
		return row
	}
	before := effect()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "user-a"}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	result, err := eraseUserAnonymizeSecurityKeyVerificationPage(f.ctx, tx, scope, UserAnonymizeSecurityKeyVerificationPage{Limit: 64}, f.service.state.config.VerificationKeys)
	if err != nil || result.Erased != 1 || result.More {
		_ = tx.Rollback(f.ctx)
		t.Fatal("the eraser did not erase the consumed removal proof", err, result)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var residual, recorded bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT `+userAnonymizeMFAResidualSecurityKeyVerificationSQL+`,`+userAnonymizeMFAResidualSecurityKeySQL, "tenant-a", "user-a").Scan(&residual, &recorded); err != nil || residual || recorded {
		t.Fatal("an MFA residual remains after removal and erasure", residual, recorded, err)
	}
	if got := effect(); got != before {
		t.Fatal("anonymization changed the removal's effect history", before, got)
	}
	for _, parent := range []string{
		`DELETE FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`,
		`DELETE FROM identity_mfa.factor_references WHERE tenant_id='tenant-a' AND factor_id=$2`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, parent, string(proof.ID), string(f.target)); err == nil {
			t.Fatal("an effect row's parent could be deleted", parent)
		}
	}
	recovered, err := f.removal.RecoverFactorUpdate(f.ctx, identity.RecoveryQuery{CommandID: out.CommandID, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: "identity.mfa.factor-update"}, securityKeyServiceCaller("identity.mfa.factor-update"))
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the removal no longer recovers as committed after erasure", err)
	}
}
