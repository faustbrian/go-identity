//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// securityKeyDisableTestPrimary is the step-up test session adapter under
// the disable operation.
type securityKeyDisableTestPrimary struct{ *securityKeyStepUpTestPrimary }

func (p securityKeyDisableTestPrimary) PrepareSecurityKeyDisable(context.Context, mfa.DisableRequest, identity.CommandID) (SecurityKeyStepUpPrimary, error) {
	p.prepared++
	return p, nil
}

func (p securityKeyDisableTestPrimary) Command(b identity.CommandBinding, fields []identity.FeatureField) (identity.Command, error) {
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: securityKeyDisableOperation(), Fields: fields})
}

type securityKeyDisableFixture struct {
	*securityKeyStepUpFixture
	disable  *SecurityKeyDisableService
	sessions *securityKeyRemovalTestSessions
	recovery *securityKeyRemovalTestRecovery
	target   mfa.FactorID
}

// newSecurityKeyDisableFixture enrolls one confirmed key, installs the
// removal effect and disable storage and selects the disable service.
func newSecurityKeyDisableFixture(t *testing.T) *securityKeyDisableFixture {
	t.Helper()
	f := newSecurityKeyStepUpFixtureSelecting(t, true, true, true)
	installSecurityKeyFactorUpdateEffects(t, f.ctx, f.pool)
	installSecurityKeyDisableStorage(t, f.ctx, f.pool)
	out := &securityKeyDisableFixture{securityKeyStepUpFixture: f, sessions: &securityKeyRemovalTestSessions{applied: map[identity.CommandID]int{}, checked: map[identity.CommandID]int{}}, recovery: &securityKeyRemovalTestRecovery{}, target: f.factorID(t)}
	var err error
	out.disable, err = NewSecurityKeyDisableService(f.service, SecurityKeyDisableConfig{Primary: securityKeyDisableTestPrimary{f.primary}, Sessions: out.sessions,
		RecoveryPath: auth.RecoveryPathEmail, Recovery: out.recovery, MaximumAge: 5 * time.Minute, PrimaryMaximumAge: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *securityKeyDisableFixture) proof(t *testing.T, key string, purpose auth.Purpose, count uint32) auth.Proof {
	t.Helper()
	options, challenge, err := f.optionsFor(t, key+"-options", purpose, f.target)
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("step-up options", err)
	}
	verified, err := f.verifyFor(t, key+"-verify", options.CommandID, purpose, f.target, f.assertion(t, challenge, count, 0x05))
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("step-up verify", err)
	}
	return verified.StepUpProof.Bindings().Proof
}

func (f *securityKeyDisableFixture) request(t *testing.T, key string, target mfa.FactorTarget, factor mfa.FactorID, proof auth.Proof) mfa.DisableRequest {
	t.Helper()
	return mfa.DisableRequest{TenantID: "tenant-a", Target: target, FactorID: factor, FactorProof: proof, Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t),
		Caller: securityKeyServiceCaller("identity.mfa.disable"), Origin: "https://login.example.com", Network: "127.0.0.1", IdempotencyKey: securityKeyServiceKey(t, key)}
}

// seedPendingSecurityKey stores one live pending enrollment beside the
// confirmed key, as an options step leaves it.
func (f *securityKeyDisableFixture) seedPendingSecurityKey(t *testing.T) mfa.FactorID {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw := mustContinuationCommandBytes(string(command))
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.mfa.security-key-register-options',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, []any{raw}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.mfa.security-key-register-options')`, []any{raw}},
		{`INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
SELECT 'tenant-a','user-a',$1,1,a.version,'example.com','https://login.example.com',1,decode(repeat('04',32),'hex'),$2,'identity.mfa.security-key-register-options',clock_timestamp(),clock_timestamp()+interval '5 minutes' FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='user-a'`, []any{string(factor), raw}},
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, step.sql, step.args...); err != nil {
			t.Fatal("pending security key", err)
		}
	}
	return mfa.FactorID(factor)
}

type securityKeyDisableState struct {
	Factors, Pending, Effects int
	Active                    int
	Live                      bool
	Used                      int
}

func (f *securityKeyDisableFixture) state(t *testing.T) securityKeyDisableState {
	t.Helper()
	var s securityKeyDisableState
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a'),
 (SELECT count(*) FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id='tenant-a' AND e.user_id='user-a' AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors x WHERE x.tenant_id=e.tenant_id AND x.factor_id=e.factor_id)),
 (SELECT count(*) FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id='tenant-a'),
 (SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'),
 (SELECT COALESCE(record->>'PublicKey','')<>'' FROM webauthn.credentials WHERE tenant_id='tenant-a' AND credential_id=$1),
 (SELECT count(*) FROM identity_mfa.security_key_factor_verifications WHERE tenant_id='tenant-a' AND used_command_id IS NOT NULL)`, f.keyID).Scan(&s.Factors, &s.Pending, &s.Effects, &s.Active, &s.Live, &s.Used); err != nil {
		t.Fatal(err)
	}
	return s
}

// Disable over the sole security key, for one named factor and for all
// factors: the key is erased with its credential, the generation advances
// to no active factor with the email recovery kept, the disable proof is
// consumed once, sessions are revoked, the effect names its target, and
// all-target also erases the pending enrollment that one-target lists as
// remaining. A retry and recovery report the outcome only.
func TestSecurityKeyDisablePostgres(t *testing.T) {
	for _, target := range []mfa.FactorTarget{mfa.OneFactor, mfa.AllFactors} {
		t.Run(map[mfa.FactorTarget]string{mfa.OneFactor: "one", mfa.AllFactors: "all"}[target], func(t *testing.T) {
			f := newSecurityKeyDisableFixture(t)
			pending := f.seedPendingSecurityKey(t)
			proof := f.proof(t, "disable", mfa.SecurityKeyDisablePurpose, 1)
			factor := f.target
			if target == mfa.AllFactors {
				factor = ""
			}
			r := f.request(t, "disable", target, factor, proof)
			out, err := f.disable.Disable(f.ctx, r)
			if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("the disable did not commit", err)
			}
			got := f.state(t)
			wantPending := map[mfa.FactorTarget]int{mfa.OneFactor: 1, mfa.AllFactors: 0}[target]
			if got.Factors != 0 || got.Pending != wantPending || got.Effects != 1 || got.Active != 0 || got.Live || got.Used != 1 {
				t.Fatal("the disable's effects are not exact", got)
			}
			if target == mfa.OneFactor && (len(out.Factors) != 1 || out.Factors[0].ID != pending || out.Factors[0].State != mfa.FactorPending) || target == mfa.AllFactors && (out.Factors == nil || len(out.Factors) != 0) {
				t.Fatal("the remaining inventory is not the pending enrollment", out.Factors)
			}
			var purpose string
			var disableTarget int16
			var recovery []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT e.purpose,e.disable_target,e.recovery_identity FROM identity_mfa.security_key_factor_update_effects e JOIN identity_mfa.security_key_factor_verifications v ON v.proof_id=e.proof_id AND v.used_purpose='identity.mfa.disable' WHERE e.factor_id=$1`, string(f.target)).Scan(&purpose, &disableTarget, &recovery); err != nil {
				t.Fatal(err)
			}
			want := f.recovery.FactorRemovalRecoveryIdentity()
			if purpose != "identity.mfa.disable" || disableTarget != int16(target) || string(recovery) != string(want[:]) || f.sessions.applied[out.CommandID] != 1 {
				t.Fatal("the disable effect does not name its target and kept recovery", purpose, disableTarget)
			}
			replay, err := f.disable.Disable(f.ctx, r)
			if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.CommandID != out.CommandID || replay.Factors != nil {
				t.Fatal("a retry did not report the outcome only", err)
			}
			recovered, err := f.disable.RecoverDisable(f.ctx, identity.RecoveryQuery{CommandID: out.CommandID, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: "identity.mfa.disable"}, securityKeyServiceCaller("identity.mfa.disable"))
			if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Factors != nil {
				t.Fatal("recovery did not report the committed outcome", err)
			}
		})
	}
}

// Every refusal leaves the account unchanged: a factor-management proof, a
// one-target disable naming another factor, an unknown proof ID (such as a
// TOTP disable proof, which this owner's storage never holds), and a live
// TOTP factor beside the key. A security-key disable proof is never
// readable by the TOTP proof source either.
func TestSecurityKeyDisableRefusalsPostgres(t *testing.T) {
	var denied identity.ProofDeniedError
	var forbidden identity.ForbiddenError
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, f *securityKeyDisableFixture) mfa.DisableRequest
		want  any
	}{
		{"factor-management-proof", func(t *testing.T, f *securityKeyDisableFixture) mfa.DisableRequest {
			proof := f.proof(t, "management", mfa.SecurityKeyFactorUpdatePurpose, 1)
			proof.Purpose = mfa.SecurityKeyDisablePurpose
			return f.request(t, "management", mfa.OneFactor, f.target, proof)
		}, &denied},
		{"other-factor", func(t *testing.T, f *securityKeyDisableFixture) mfa.DisableRequest {
			return f.request(t, "other-factor", mfa.OneFactor, "AAAAAAAAAAAAAAAAAAAAAQ", f.proof(t, "other-factor", mfa.SecurityKeyDisablePurpose, 1))
		}, &denied},
		{"unknown-proof", func(t *testing.T, f *securityKeyDisableFixture) mfa.DisableRequest {
			proof := f.proof(t, "unknown", mfa.SecurityKeyDisablePurpose, 1)
			proof.ID = "AAAAAAAAAAAAAAAAAAAAAg"
			return f.request(t, "unknown", mfa.OneFactor, f.target, proof)
		}, &denied},
		{"live-totp", func(t *testing.T, f *securityKeyDisableFixture) mfa.DisableRequest {
			r := f.request(t, "live-totp", mfa.AllFactors, "", f.proof(t, "live-totp", mfa.SecurityKeyDisablePurpose, 1))
			removal := &securityKeyRemovalFixture{securityKeyStepUpFixture: f.securityKeyStepUpFixture}
			removal.addConfirmedTOTP(t)
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
				t.Fatal(err)
			}
			return r
		}, &forbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyDisableFixture(t)
			r := c.setup(t, f)
			before := f.state(t)
			out, err := f.disable.Disable(f.ctx, r)
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted || !errors.As(err, c.want) {
				t.Fatal("the disable was not refused as expected", err)
			}
			if got := f.state(t); got != before || len(f.sessions.applied) != 0 {
				t.Fatal("a refused disable wrote", before, got)
			}
		})
	}
	t.Run("totp-source-cannot-read", func(t *testing.T) {
		f := newSecurityKeyDisableFixture(t)
		proof := f.proof(t, "cross", mfa.SecurityKeyDisablePurpose, 1)
		totp, err := NewFactorVerificationSource(f.pool, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := totp.Reauthentication(f.ctx, proof.ID); err == nil || got.Proof != (auth.ReauthenticationProof{}) {
			t.Fatal("the TOTP proof source read a security-key disable proof", err)
		}
	})
}

// Disable needs its step-up selection and the email recovery path.
func TestSecurityKeyDisableServiceRefusesCompositionPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixtureSelecting(t, true, true, false)
	recovery := &securityKeyRemovalTestRecovery{}
	sessions := &securityKeyRemovalTestSessions{applied: map[identity.CommandID]int{}, checked: map[identity.CommandID]int{}}
	good := SecurityKeyDisableConfig{Primary: securityKeyDisableTestPrimary{f.primary}, Sessions: sessions, RecoveryPath: auth.RecoveryPathEmail, Recovery: recovery, MaximumAge: time.Minute, PrimaryMaximumAge: time.Minute}
	if service, err := NewSecurityKeyDisableService(f.service, good); err == nil || service != nil {
		t.Fatal("disable composed over a step-up without disable proofs")
	}
}

// A disable proof shares the factor binding with factor management but not
// its purpose: presented to the removal owner for the same key, it is
// proof-denied and nothing is written.
func TestSecurityKeyDisableProofCannotRemovePostgres(t *testing.T) {
	f := newSecurityKeyDisableFixture(t)
	removal, err := NewSecurityKeyFactorUpdateService(f.service, SecurityKeyFactorUpdateConfig{Primary: securityKeyRemovalTestPrimary{f.primary}, Sessions: f.sessions,
		MaximumAge: 5 * time.Minute, PrimaryMaximumAge: 5 * time.Minute, RemovalRecoveryPath: auth.RecoveryPathEmail, RemovalRecovery: f.recovery})
	if err != nil {
		t.Fatal(err)
	}
	proof := f.proof(t, "disable-as-removal", mfa.SecurityKeyDisablePurpose, 1)
	proof.Purpose = mfa.SecurityKeyFactorUpdatePurpose
	before := f.state(t)
	var denied identity.ProofDeniedError
	out, err := removal.FactorUpdate(f.ctx, mfa.FactorUpdateRequest{TenantID: "tenant-a", FactorID: f.target, Action: mfa.Remove, ExpectedVersion: 2, FactorProof: proof,
		Session: securityKeyStepUpBearer(t), CSRFToken: securityKeyStepUpCSRF(t), Caller: securityKeyServiceCaller("identity.mfa.factor-update"),
		Origin: "https://login.example.com", Network: "127.0.0.1", IdempotencyKey: securityKeyServiceKey(t, "disable-as-removal")})
	if !errors.As(err, &denied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a disable proof removed the key through factor management", err)
	}
	if got := f.state(t); got != before || len(f.sessions.applied) != 0 {
		t.Fatal("a refused cross-purpose removal wrote", before, got)
	}
}

// seedPendingBeside stores one pending TOTP or OTP enrollment beside the key,
// expired or not, with its creating command.
func (f *securityKeyDisableFixture) seedPendingBeside(t *testing.T, method string, expired bool) string {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw := mustContinuationCommandBytes(string(command))
	window := `clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes'`
	if expired {
		window = `clock_timestamp()-interval '10 minutes',clock_timestamp()-interval '5 minutes'`
	}
	steps := []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.mfa.enable')`,
	}
	for _, sql := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, sql, raw); err != nil {
			t.Fatal("pending factor command", err)
		}
	}
	switch method {
	case "totp":
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at) VALUES('tenant-a','user-a',$1,1,1,1,'SHA1',6,30,0,'Example',decode('01','hex'),$2,'identity.mfa.enable',`+window+`)`, string(factor), raw); err != nil {
			t.Fatal("pending TOTP", err)
		}
	case "otp":
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('tenant-a','user-a','pending-otp-email','email','pending-otp@example.invalid',true,false,1,2,1,clock_timestamp()) ON CONFLICT DO NOTHING`); err != nil {
			t.Fatal("OTP identifier", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at) VALUES('tenant-a','user-a',$1,1,1,1,'email','pending-otp-email',1,1,$2,'identity.mfa.enable',`+window+`)`, string(factor), raw); err != nil {
			t.Fatal("pending OTP", err)
		}
	}
	return string(factor)
}

func (f *securityKeyDisableFixture) pendingState(t *testing.T, method, factor string) int {
	t.Helper()
	var state int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM identity_mfa.`+method+`_factors WHERE tenant_id='tenant-a' AND factor_id=$1`, factor).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// An expired, abandoned pending TOTP or OTP enrollment never blocks disable
// and is left as it was; an unexpired one is a live factor: one-target
// disable is refused with nothing written, and all-target disable retires it
// in the disabling Work, as TOTP disable retires its pending siblings.
func TestSecurityKeyDisablePendingFactorsPostgres(t *testing.T) {
	for _, c := range []struct {
		name    string
		method  string
		expired bool
		target  mfa.FactorTarget
		commit  bool
		after   int
	}{
		{"expired-totp-one", "totp", true, mfa.OneFactor, true, 1},
		{"expired-otp-one", "otp", true, mfa.OneFactor, true, 1},
		{"expired-totp-all", "totp", true, mfa.AllFactors, true, 3},
		{"unexpired-totp-one", "totp", false, mfa.OneFactor, false, 1},
		{"unexpired-totp-all", "totp", false, mfa.AllFactors, true, 3},
		{"unexpired-otp-all", "otp", false, mfa.AllFactors, true, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyDisableFixture(t)
			pending := f.seedPendingBeside(t, c.method, c.expired)
			factor := f.target
			if c.target == mfa.AllFactors {
				factor = ""
			}
			r := f.request(t, c.name, c.target, factor, f.proof(t, c.name, mfa.SecurityKeyDisablePurpose, 1))
			before := f.state(t)
			out, err := f.disable.Disable(f.ctx, r)
			if c.commit {
				if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("the disable beside a pending factor did not commit", err)
				}
				if got := f.state(t); got.Factors != 0 || got.Active != 0 || got.Effects != 1 {
					t.Fatal("the disable's effects are not exact", got)
				}
			} else {
				var forbidden identity.ForbiddenError
				if !errors.As(err, &forbidden) || out.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("a one-target disable beside a live pending factor was not refused", err)
				}
				if got := f.state(t); got != before || len(f.sessions.applied) != 0 {
					t.Fatal("a refused disable wrote", before, got)
				}
			}
			if got := f.pendingState(t, c.method, pending); got != c.after {
				t.Fatal("the pending factor did not follow the rule", c.after, got)
			}
		})
	}
}
