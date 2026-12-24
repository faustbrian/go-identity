//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// securityKeyAdapterEnv is one genuine password-signed-in account with an
// exact-action security-key reauthentication proof and the production
// security-key enrollment service composed on the password adapter.
type securityKeyAdapterEnv struct {
	ctx     context.Context
	pool    *database.Pool
	tenant  identity.TenantID
	user    identity.UserID
	bearer  string
	csrf    session.CSRFToken
	caller  authorization.DecisionContext
	network string
	proof   func() auth.ReauthenticationProof
	service *mfapg.SecurityKeyEnrollmentService
}

func (e *securityKeyAdapterEnv) options(t *testing.T, key string, proof auth.ReauthenticationProof, csrf session.CSRFToken) (mfapg.SecurityKeyOptionsResult, error) {
	t.Helper()
	k, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return e.service.BeginEnrollment(e.ctx, mfapg.SecurityKeyOptionsRequest{TenantID: e.tenant, IdempotencyKey: k, Session: bearerauth.NewBearerCredential(e.bearer), Proof: proof, CSRFToken: csrf,
		Caller: e.caller, Origin: "https://login.example.com", Network: e.network})
}

func (e *securityKeyAdapterEnv) verify(t *testing.T, key, ceremony string, response []byte, csrf session.CSRFToken) (mfapg.SecurityKeyVerifyResult, error) {
	t.Helper()
	sum := sha256.Sum256([]byte(key))
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(sum[:16]))
	if err != nil {
		t.Fatal(err)
	}
	caller := e.caller.Clone()
	caller.Request.Action = "identity.mfa.security-key-register-verify"
	return e.service.VerifyEnrollment(e.ctx, mfapg.SecurityKeyVerifyRequest{TenantID: e.tenant, CommandID: command, CeremonyID: ceremony, Response: response, Session: bearerauth.NewBearerCredential(e.bearer), CSRFToken: csrf,
		Caller: caller, Origin: "https://login.example.com", Network: e.network})
}

func (e *securityKeyAdapterEnv) pending(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.pool.Raw().QueryRow(e.ctx, `SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2`, string(e.tenant), string(e.user)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *securityKeyAdapterEnv) exec(t *testing.T, statement string) {
	t.Helper()
	if _, err := e.pool.Raw().Exec(e.ctx, statement, string(e.tenant), string(e.user)); err != nil {
		t.Fatal("change the original session", err)
	}
}

func (e *securityKeyAdapterEnv) revokeSession(t *testing.T) {
	t.Helper()
	if _, err := e.pool.Raw().Exec(e.ctx, `UPDATE signin_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND user_id=$2`, string(e.tenant), string(e.user)); err != nil {
		t.Fatal("revoke the original session", err)
	}
}

func securityKeyAdapterForeignCSRF(t *testing.T) session.CSRFToken {
	t.Helper()
	token, err := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{77}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// withSecurityKeyAdapter composes the real password signin, reauthentication
// and security-key primary source with the native enrollment service.
func withSecurityKeyAdapter(t *testing.T, scenario string, run func(*testing.T, *securityKeyAdapterEnv)) {
	testNativeSigninPhaseIntegration(t, scenario, func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		testNativePhoneEnrollment(t, ctx, pool, nil, signup, keys, fresh, session.CredentialBearer, "normal", func(c SigninConfig, _ *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
			service, err := NewSigninService(pool, c)
			if err != nil {
				t.Fatal(err)
			}
			request, _, _, _ := nativeSigninFlow(t)
			request.TenantID, request.Caller.Request.Tenant = registration.TenantID, registration.Caller.Request.Tenant
			request.Identifier, request.Password, request.Device = "phone-owner@example.test", registration.Password, "security-key-enrollment"
			if request.PreAuthID, err = identity.NewPreAuthTransactionID(); err != nil {
				t.Fatal(err)
			}
			testPhoneMFASigninBrowser(t, ctx, pool, c, request, [32]byte{})
			signedIn, err := service.Signin(ctx, request)
			if err != nil || signedIn.State != auth.SignInStateAuthenticated {
				t.Fatal("genuine source signin", err)
			}
			wire, err := signedIn.Issuance.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: securityKeyEnrollmentAction, Audience: "security-key-enrollment"}
			signing, err := NewReauthenticationSigningKey("security-key-primary", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{231}, 32)))
			if err != nil {
				t.Fatal(err)
			}
			id, public := signing.public()
			owner, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: c.Repository, Verifier: c.Verifier, Session: c.Session, Profile: c.Profile, LookupKeys: []session.DigestKey{c.Issuance.LookupKey}, Risk: c.Risk, Coordinator: c.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{id: public}, Issuer: c.Issuer, Environment: c.Environment, Targets: []ReauthenticationTarget{target}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{232}, 32)})
			if err != nil {
				t.Fatal(err)
			}
			caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(registration.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: securityKeyEnrollmentAction, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
			proof := func() auth.ReauthenticationProof {
				p, err := owner.Verify(ctx, ReauthenticationRequest{TenantID: registration.TenantID, Session: bearerauth.NewBearerCredential(wire), Password: registration.Password, Target: target, Caller: caller, Network: request.Network, Device: request.Device})
				if err != nil || p.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("actual exact-action signed proof", err)
				}
				return p.Proof
			}
			primary, err := NewSecurityKeyEnrollmentPrimarySource(owner, MFAEnablePrimaryConfig{Audience: target.Audience, MaximumAge: 2 * time.Minute, PrimaryFreshFor: 10 * time.Minute}, []session.CSRFKey{c.CSRFKey})
			if err != nil {
				t.Fatal(err)
			}
			installSecurityKeyAdapterHistory(t, ctx, pool)
			run(t, &securityKeyAdapterEnv{ctx: ctx, pool: pool, tenant: registration.TenantID, user: user, bearer: wire, csrf: signedIn.CSRFToken, caller: caller, network: request.Network,
				proof: proof, service: newSecurityKeyAdapterService(t, ctx, pool, c, registration.TenantID, primary)})
		})
	})
}

// installSecurityKeyAdapterHistory adds the reauthentication, kernel
// request-key, MFA security-key, WebAuthn and risk-counter histories the
// enrollment service needs, applying only steps whose objects are absent.
func installSecurityKeyAdapterHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	present := func(query string) bool {
		var ok bool
		if err := pool.Raw().QueryRow(ctx, query).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	apply := func(label string, steps []string) {
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step); err != nil {
				t.Fatal("install", label, err)
			}
		}
	}
	base := PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}
	before, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (SecurityKeyReauthenticationMigrationSource{Base: base, AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !present(`SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='reauthentication_consumption_complete' AND pg_get_constraintdef(oid) LIKE '%security-key-register-options%')`) {
		var steps []string
		for _, m := range history[len(before):] {
			steps = append(steps, m.UpSQL())
		}
		apply("security-key reauthentication", steps)
	}
	kernelBase := kernel.DirectoryAuthorityMigrationSource{Base: kernel.CredentialReplacementMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}, Version: 13, GlobalAuthorityID: "signin-deployment", TenantIDs: []identity.TenantID{signinTestTenant}}
	requests, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernelBase, Version: 14}, Version: 15}, Version: 16}, Version: 17}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := len(requests)
	// The harness may already hold the kernel preparation history; apply only
	// the steps whose first object is absent.
	if !present(`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='commands' AND column_name='preparation_profile')`) {
		apply("kernel preparation", []string{requests[n-4].UpSQL(), requests[n-3].UpSQL()})
	}
	if !present(`SELECT to_regclass('identity.request_key_mappings') IS NOT NULL`) {
		apply("kernel request keys", []string{requests[n-2].UpSQL()})
	}
	if !present(`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='request_key_mappings' AND column_name='request_preparation_ciphertext')`) {
		apply("kernel request-key preparation", []string{requests[n-1].UpSQL()})
	}
	native := mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	mfaHistory, err := (mfapg.SecurityKeyActivationRequestMigrationSource{Base: mfapg.SecurityKeyFactorMigrationSource{Base: mfapg.SecurityKeyEnrollmentMigrationSource{Base: mfapg.OTPFactorMigrationSource{Base: mfapg.FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}, Version: 7}, IndexVersion: 8, Version: 9}, Version: 10}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	marker := map[string]string{"identity_mfa_continuations": "identity_mfa.continuations", "identity_mfa_totp_factors": "identity_mfa.totp_factors", "identity_mfa_recovery_sets": "identity_mfa.recovery_sets",
		"identity_mfa_factor_references": "identity_mfa.factor_references", "identity_mfa_otp_factors": "identity_mfa.otp_factors", "identity_mfa_security_key_enrollments": "identity_mfa.security_key_enrollments",
		"identity_mfa_security_key_factors": "identity_mfa.security_key_factors"}
	for _, step := range mfaHistory[1:] {
		table, known := marker[step.Name()]
		if step.Name() == "identity_mfa_security_key_activation_request" {
			if !present(`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='security_key_factors' AND column_name='activation_request_digest')`) {
				apply(step.Name(), []string{step.UpSQL()})
			}
			continue
		}
		if step.Name() == "identity_mfa_security_key_enrollment_subject" {
			if !present(`SELECT to_regclass('identity_mfa.mfa_security_key_enrollment_subject') IS NOT NULL OR to_regclass('identity_mfa.security_key_factors') IS NOT NULL`) {
				apply(step.Name(), []string{step.UpSQL()})
			}
			continue
		}
		if !known {
			t.Fatal("unmapped MFA history step", step.Name())
		}
		if !present(`SELECT to_regclass('` + table + `') IS NOT NULL`) {
			apply(step.Name(), []string{step.UpSQL()})
		}
	}
	if !present(`SELECT to_regclass('webauthn.ceremonies') IS NOT NULL`) {
		protocol, err := (webauthnpg.MigrationSource{}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		selected, err := (webauthnpg.SecurityKeyMigrationSource{Version: 7}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var steps []string
		for _, m := range append(protocol, selected...) {
			steps = append(steps, m.UpSQL())
		}
		apply("webauthn", steps)
	}
	counters := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "security_key_adapter_risk", Version: 1}, Version: 2}, Version: 3}, Version: 4}
	riskHistory, err := (riskpg.LockoutMigrationSource{Base: counters, Version: 5}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, m := range riskHistory {
		steps = append(steps, m.UpSQL())
	}
	apply("risk counters", steps)
}

func newSecurityKeyAdapterService(t *testing.T, ctx context.Context, pool *database.Pool, c SigninConfig, tenant identity.TenantID, primary *SecurityKeyEnrollmentPrimarySource) *mfapg.SecurityKeyEnrollmentService {
	t.Helper()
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
		sources = append(sources, risk.Source{Name: name, Version: "fixture-v1", Timeout: time.Second, Read: func(_ context.Context, rc risk.Context) (risk.Signal, error) {
			return risk.Signal{Tenant: rc.Tenant, Operation: rc.Operation, Attempt: rc.Attempt, Name: name, State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: rc.Now, ExpiresAt: rc.Now.Add(time.Minute)}, nil
		}})
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: func() time.Time { return time.Now().UTC() }, Timeout: time.Second, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := c.Coordinator
	requests, err := kernel.NewRequestKeyConfig("security-key-adapter", [32]byte{8}, *coordinator.QueryPolicy)
	if err != nil {
		t.Fatal(err)
	}
	store, err := webauthnpg.New(pool, webauthnpg.Config{Coordinator: coordinator, PolicyID: "security-key-adapter", PolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"security-key-v1": bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	service, err := mfapg.NewSecurityKeyEnrollmentService(pool, mfapg.SecurityKeyEnrollmentConfig{
		ConfigurationID: "security-key-adapter", PolicyID: "security-key-adapter", PolicyVersion: 1,
		MaximumDuration: 5 * time.Second, TTL: 5 * time.Minute, Coordinator: coordinator, RequestKeys: requests,
		Protocol: webauthn.Config{TenantID: tenant, RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1}, ChallengeKey: challenge, MaximumDuration: 5 * time.Second},
		Store:    store, Primary: primary, ActiveEnvelopeKeyID: "security-key-v1", Profiles: mfapg.FactorProfiles{OTP: true, SecurityKeys: true},
		Risk:     risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "security-key-adapter-risk", Keys: []risk.EvidenceKey{evidence}},
		Counters: riskpg.Config{Schema: "security_key_adapter_risk", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"risk": bytes.Repeat([]byte{52}, 32)}, CurrentEnvelopeKey: "risk", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{digest}}, EnforceLockouts: true},
	}, keys)
	if err != nil {
		t.Fatal("compose the production enrollment service", err)
	}
	return service
}

func securityKeyAdapterChallenge(t *testing.T, ctx context.Context, options webauthn.RegistrationOptions) string {
	t.Helper()
	var out string
	if err := options.TransferJSON(ctx, func(_ context.Context, b []byte) error {
		var wire struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(b, &wire); err != nil {
			return err
		}
		out = wire.PublicKey.Challenge
		return nil
	}); err != nil || out == "" {
		t.Fatal("challenge delivery", err)
	}
	return out
}

func securityKeyAdapterCBOR(major byte, b []byte) []byte {
	var head []byte
	switch n := len(b); {
	case n < 24:
		head = []byte{major<<5 | byte(n)}
	case n < 256:
		head = []byte{major<<5 | 24, byte(n)}
	default:
		head = binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
	return append(head, b...)
}

// securityKeyAdapterResponse is a genuine packed-none ES256 attestation for
// example.com over the delivered challenge.
func securityKeyAdapterResponse(t *testing.T, key *ecdsa.PrivateKey, id []byte, challenge string) []byte {
	t.Helper()
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	cose = append(cose, securityKeyAdapterCBOR(2, key.X.FillBytes(make([]byte, 32)))...)
	cose = append(cose, 0x22)
	cose = append(cose, securityKeyAdapterCBOR(2, key.Y.FillBytes(make([]byte, 32)))...)
	rp := sha256.Sum256([]byte("example.com"))
	authData := append(append([]byte{}, rp[:]...), 0x45|0xc0)
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(id)))
	authData = append(authData, id...)
	authData = append(authData, cose...)
	authData = append(authData, 0xa1)
	authData = append(authData, securityKeyAdapterCBOR(3, []byte("credProtect"))...)
	authData = append(authData, 0x03)
	att := []byte{0xa3}
	att = append(att, securityKeyAdapterCBOR(3, []byte("fmt"))...)
	att = append(att, securityKeyAdapterCBOR(3, []byte("none"))...)
	att = append(att, securityKeyAdapterCBOR(3, []byte("attStmt"))...)
	att = append(att, 0xa0)
	att = append(att, securityKeyAdapterCBOR(3, []byte("authData"))...)
	att = append(att, securityKeyAdapterCBOR(2, authData)...)
	client, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": "https://login.example.com", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key",
		"response":               map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(att)},
		"clientExtensionResults": map[string]any{"credProps": map[string]bool{"rk": false}}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func securityKeyAdapterDenied(err error) bool {
	var forbidden identity.ForbiddenError
	var proof identity.ProofDeniedError
	return errors.As(err, &forbidden) || errors.As(err, &proof)
}

// The production password adapter behind the native security-key enrollment
// owner: a wrong synchronizer or a used proof is refused at options, a wrong
// synchronizer at verify and on an options retry, and the genuine session,
// proof and synchronizer enroll and confirm a security key.
func TestSecurityKeyEnrollmentAdapterPostgres(t *testing.T) {
	withSecurityKeyAdapter(t, "security-key adapter custody", func(t *testing.T, e *securityKeyAdapterEnv) {
		forged := securityKeyAdapterForeignCSRF(t)
		proof := e.proof()
		if out, err := e.options(t, "adapter-forged-options", proof, forged); !securityKeyAdapterDenied(err) || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatalf("a wrong synchronizer was admitted at options: %T %v", err, err)
		}
		first, err := e.options(t, "adapter-options", proof, e.csrf)
		if err != nil || first.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("genuine options were refused: %T %v", err, err)
		}
		if retry, err := e.options(t, "adapter-options", proof, forged); !securityKeyAdapterDenied(err) || retry.Replayed || retry.FactorID != "" || !retry.ExpiresAt.IsZero() || retry.CommandID != first.CommandID {
			t.Fatalf("an options retry with a wrong synchronizer disclosed the original: %T %v %+v", err, err, retry)
		}
		if out, err := e.options(t, "adapter-used-proof", proof, e.csrf); !securityKeyAdapterDenied(err) || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatalf("a used proof was admitted again: %T %v", err, err)
		}
		if e.pending(t) != 1 {
			t.Fatal("refused options persisted a pending key")
		}
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		response := securityKeyAdapterResponse(t, signer, []byte("adapter-security-key"), securityKeyAdapterChallenge(t, e.ctx, first.Options))
		if out, err := e.verify(t, "adapter-forged-verify", string(first.CommandID), response, forged); !securityKeyAdapterDenied(err) || out.Activated {
			t.Fatalf("a wrong synchronizer was admitted at verify: %T %v", err, err)
		}
		activated, err := e.verify(t, "adapter-verify", string(first.CommandID), response, e.csrf)
		if err != nil || !activated.Activated {
			t.Fatalf("genuine verify did not confirm the key: %T %v", err, err)
		}
		if retry, err := e.verify(t, "adapter-verify", string(first.CommandID), response, forged); !securityKeyAdapterDenied(err) || retry != (mfapg.SecurityKeyVerifyResult{}) {
			t.Fatalf("a verify retry with a wrong synchronizer disclosed the original: %T %v %+v", err, err, retry)
		}
	})
}

// A revoked original session is refused at options, at verify and on an
// options retry, and enrolls nothing.
func TestSecurityKeyEnrollmentAdapterRevokedSessionPostgres(t *testing.T) {
	withSecurityKeyAdapter(t, "security-key adapter revoked session", func(t *testing.T, e *securityKeyAdapterEnv) {
		original := e.proof()
		first, err := e.options(t, "revoked-options", original, e.csrf)
		if err != nil || first.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("genuine options were refused: %T %v", err, err)
		}
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		response := securityKeyAdapterResponse(t, signer, []byte("revoked-security-key"), securityKeyAdapterChallenge(t, e.ctx, first.Options))
		fresh := e.proof()
		e.revokeSession(t)
		if out, err := e.options(t, "revoked-new-options", fresh, e.csrf); !securityKeyAdapterDenied(err) || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatalf("a revoked session was admitted at options: %T %v", err, err)
		}
		if retry, err := e.options(t, "revoked-options", original, e.csrf); err == nil || retry.Replayed || retry.FactorID != "" || !retry.ExpiresAt.IsZero() {
			t.Fatalf("an options retry on a revoked session disclosed the original: %T %v %+v", err, err, retry)
		}
		if out, err := e.verify(t, "revoked-verify", string(first.CommandID), response, e.csrf); !securityKeyAdapterDenied(err) || out != (mfapg.SecurityKeyVerifyResult{}) {
			t.Fatalf("a revoked session was admitted at verify: %T %v", err, err)
		}
		var confirmed int
		if err := e.pool.Raw().QueryRow(e.ctx, `SELECT count(*) FROM identity_mfa.security_key_factors`).Scan(&confirmed); err != nil || confirmed != 0 {
			t.Fatal("a revoked session confirmed a key", err, confirmed)
		}
	})
}

// A verify retry discloses the original outcome only to the original,
// still-current session: after revocation the retry is refused.
func TestSecurityKeyEnrollmentAdapterVerifyRetryPostgres(t *testing.T) {
	withSecurityKeyAdapter(t, "security-key adapter verify retry", func(t *testing.T, e *securityKeyAdapterEnv) {
		first, err := e.options(t, "retry-options", e.proof(), e.csrf)
		if err != nil || first.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("genuine options were refused: %T %v", err, err)
		}
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		response := securityKeyAdapterResponse(t, signer, []byte("retry-security-key"), securityKeyAdapterChallenge(t, e.ctx, first.Options))
		activated, err := e.verify(t, "retry-verify", string(first.CommandID), response, e.csrf)
		if err != nil || !activated.Activated {
			t.Fatalf("genuine verify did not confirm the key: %T %v", err, err)
		}
		replayed, err := e.verify(t, "retry-verify", string(first.CommandID), response, e.csrf)
		if err != nil || !replayed.Replayed || replayed.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("a verify retry on the current session lost the original outcome: %T %v", err, err)
		}
		e.revokeSession(t)
		if retry, err := e.verify(t, "retry-verify", string(first.CommandID), response, e.csrf); !securityKeyAdapterDenied(err) || retry != (mfapg.SecurityKeyVerifyResult{}) {
			t.Fatalf("a verify retry on a revoked session disclosed the original: %T %v", err, err)
		}
	})
}

// Session states the verify gate and options retries must refuse with no
// metadata: a revoked family, an expired session, a session version rotated
// between options and verify, and a caller who is not the session's user.
func TestSecurityKeyEnrollmentAdapterSessionStatesPostgres(t *testing.T) {
	for _, state := range []string{"family-revoked", "expired", "rotated-version", "foreign-user"} {
		t.Run(state, func(t *testing.T) {
			withSecurityKeyAdapter(t, "security-key adapter "+state, func(t *testing.T, e *securityKeyAdapterEnv) {
				original := e.proof()
				first, err := e.options(t, "state-options", original, e.csrf)
				if err != nil || first.Outcome != identity.CommitOutcomeCommitted {
					t.Fatalf("genuine options were refused: %T %v", err, err)
				}
				signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				response := securityKeyAdapterResponse(t, signer, []byte("state-security-key"), securityKeyAdapterChallenge(t, e.ctx, first.Options))
				fresh := e.proof()
				csrf := e.csrf
				switch state {
				case "family-revoked":
					e.exec(t, `UPDATE signin_sessions.families SET state='revoked' WHERE tenant_id=$1 AND user_id=$2`)
				case "expired":
					e.exec(t, `UPDATE signin_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{IssuedAt}','"2001-01-01T00:00:00Z"'),'{LastActivityAt}','"2001-01-01T00:00:00Z"') WHERE tenant_id=$1 AND user_id=$2`)
				case "rotated-version":
					// The version advances with the original synchronizer's
					// binding; a real native rotation with a freshly issued
					// synchronizer cannot be built here (see the mfa/postgres
					// TestSecurityKeyEnrollmentServiceRotatedSessionPostgres).
					e.exec(t, `UPDATE signin_sessions.sessions SET version=version+1,record=jsonb_set(jsonb_set(record,'{Version}',to_jsonb(version+1)),'{CSRF,Binding,SessionVersion}',to_jsonb(version+1)) WHERE tenant_id=$1 AND user_id=$2`)
				case "foreign-user":
					e.caller.Request.Subject.ID, e.caller.Request.Resource.ID = "foreign-user", "foreign-user"
				}
				if retry, err := e.options(t, "state-options", original, csrf); err == nil || retry.Replayed || retry.FactorID != "" || !retry.ExpiresAt.IsZero() {
					t.Fatalf("an options retry disclosed the original: %T %v %+v", err, err, retry)
				}
				if out, err := e.options(t, "state-fresh-options", fresh, csrf); err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.FactorID != "" {
					t.Fatalf("fresh options were admitted: %T %v %+v", err, err, out)
				}
				out, err := e.verify(t, "state-verify", string(first.CommandID), response, csrf)
				if err == nil || out != (mfapg.SecurityKeyVerifyResult{}) {
					t.Fatalf("verify was admitted: %T %v %+v", err, err, out)
				}
				var confirmed, keys, pending int
				if err := e.pool.Raw().QueryRow(e.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),(SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.mfa.security-key-register-verify'),(SELECT count(*) FROM identity_mfa.security_key_enrollments)`).Scan(&confirmed, &keys, &pending); err != nil || confirmed != 0 || keys != 0 || pending != 1 {
					t.Fatal("a refused verify confirmed a key or wrote an admission row", err, confirmed, keys)
				}
			})
		})
	}
}
