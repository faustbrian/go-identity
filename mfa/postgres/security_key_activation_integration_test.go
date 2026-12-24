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
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

// securityKeyActivationOwner is the registered MFA contributor that delegates
// its Apply/final Check to the activation writer under test.
type securityKeyActivationOwner struct {
	write      *SecurityKeyActivationWrite
	command    identity.Command
	applied    int
	afterApply func()
	denyFinal  bool
}

func (*securityKeyActivationOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyActivationOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyActivationOperation()}
}
func (p *securityKeyActivationOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return p.write.Validate(c, plan)
}
func (p *securityKeyActivationOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.write.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied++
	if p.afterApply != nil {
		p.afterApply()
	}
	life, _ := p.write.Lifecycle()
	return identity.FeatureReceipt{Operation: securityKeyActivationOperation(), BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, nil
}
func (p *securityKeyActivationOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.write.Check(ctx, w, p, c); err != nil {
		return err
	}
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyActivationOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.write.Recover(ctx, w, p)
}

// securityKeyActivationPrimaryFixture is a labeled test implementation of the
// original session and CSRF port; the genuine one lives with the session owner.
// Admit and Check record each call so the test proves both are required.
type securityKeyActivationPrimaryFixture struct {
	denyAdmit, denyCheck bool
	admitted, checked    int
}

func (p *securityKeyActivationPrimaryFixture) Command(b identity.CommandBinding, fields []identity.FeatureField) (identity.Command, error) {
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: securityKeyActivationOperation(), Fields: fields})
}
func (p *securityKeyActivationPrimaryFixture) Admit(ctx context.Context, _ kernel.Work, _ kernel.FeatureExecutionContributor, _ identity.Command) error {
	p.admitted++
	if p.denyAdmit {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}
func (p *securityKeyActivationPrimaryFixture) Check(ctx context.Context, _ kernel.Work, _ kernel.FeatureExecutionContributor, _ identity.Command) error {
	p.checked++
	if p.denyCheck {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}

// securityKeyActivationRun is one native activation execution.
type securityKeyActivationRun struct {
	owner     *securityKeyActivationOwner
	result    identity.CommandResult
	native    error
	resultErr error
}

// FinalizeRegistration runs each genuine verified registration through the
// native MFA activation writer for the pending factor its ceremony created.
func (s *securityKeyEnrollmentParent) FinalizeRegistration(ctx context.Context, input webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	m, err := input.Mutation()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	s.mu.Lock()
	preparation, ok := s.retained[identity.CommandID(m.Ceremony.ID)]
	activation := s.activation
	s.mu.Unlock()
	if !ok {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	if activation.FactorID == "" {
		activation.FactorID = preparation.FactorID
	}
	if activation.RequestDigest == ([32]byte{}) {
		// The fixture stands in for the verify owner's retained request digest.
		activation.RequestDigest = sha256.Sum256([]byte(m.Context.CommandID))
	}
	write, err := NewSecurityKeyActivationWrite(s.Store, input, activation, s.activationPrimary)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	owner := &securityKeyActivationOwner{write: write, afterApply: s.afterApply, denyFinal: s.denyActivation}
	fields, err := write.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	life, err := write.Lifecycle()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	op := securityKeyActivationOperation()
	b := identity.CommandBinding{CommandID: m.Context.CommandID, TenantID: m.Context.TenantID, UserID: m.Context.UserID, ActorID: m.Context.ActorID, ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "security-key-enrollment", PolicyVersion: 1, CorrelationID: m.Context.CorrelationID, RecordID: activation.FactorID}
	command, err := s.activationPrimary.Command(b, fields)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	owner.command = command
	result, runErr := s.runFeature(ctx, owner, b, command, op, life, nil)
	credential, resultErr := write.Result(result)
	s.mu.Lock()
	s.activations[m.Context.CommandID] = securityKeyActivationRun{owner: owner, result: result, native: runErr, resultErr: resultErr}
	s.mu.Unlock()
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	return credential, result.Outcome, resultErr
}

// runFeature drives one registered feature through the actual coordinator:
// reservation, optional generation outside SQL, Apply, final Check and commit.
func (s *securityKeyEnrollmentParent) runFeature(ctx context.Context, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, command identity.Command, op identity.FeatureOperation, life kernel.LifecyclePlan, generate func(context.Context) error) (identity.CommandResult, error) {
	coordinator, registry, err := s.coordinator(owner)
	if err != nil {
		return identity.CommandResult{}, err
	}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "factor", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "factor", "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "factor", seed)
	if err != nil {
		return identity.CommandResult{}, err
	}
	declaration := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "factor", Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	plan, err := coordinator.PrepareCommandPlan(b, command, declaration)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	if generate != nil {
		if err := generate(ctx); err != nil {
			return identity.CommandResult{}, err
		}
		if s.afterGenerate != nil {
			s.afterGenerate()
		}
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, err
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return coordinator.Abort(w, err)
	}
	return coordinator.Commit(w, provisional)
}

func securityKeyOptionsChallenge(t *testing.T, ctx context.Context, options webauthn.RegistrationOptions) string {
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

func securityKeyCBORHead(major byte, n int) []byte {
	if n < 24 {
		return []byte{major<<5 | byte(n)}
	}
	if n < 256 {
		return []byte{major<<5 | 24, byte(n)}
	}
	return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
}

func securityKeyCBORText(s string) []byte {
	return append(securityKeyCBORHead(3, len(s)), []byte(s)...)
}
func securityKeyCBORBytes(b []byte) []byte {
	return append(securityKeyCBORHead(2, len(b)), b...)
}

// securityKeyRegistrationResponse is a genuine packed-none ES256 attestation
// for example.com, signed by key over the delivered challenge.
func securityKeyRegistrationResponse(t *testing.T, key *ecdsa.PrivateKey, id []byte, challenge string, count uint32) []byte {
	t.Helper()
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	cose = append(cose, securityKeyCBORBytes(key.X.FillBytes(make([]byte, 32)))...)
	cose = append(cose, 0x22)
	cose = append(cose, securityKeyCBORBytes(key.Y.FillBytes(make([]byte, 32)))...)
	rp := sha256.Sum256([]byte("example.com"))
	auth := append(append([]byte{}, rp[:]...), 0x45|0xc0)
	auth = binary.BigEndian.AppendUint32(auth, count)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(id)))
	auth = append(auth, id...)
	auth = append(auth, cose...)
	auth = append(auth, 0xa1)
	auth = append(auth, securityKeyCBORText("credProtect")...)
	auth = append(auth, 0x03)
	att := []byte{0xa3}
	att = append(att, securityKeyCBORText("fmt")...)
	att = append(att, securityKeyCBORText("none")...)
	att = append(att, securityKeyCBORText("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, securityKeyCBORText("authData")...)
	att = append(att, securityKeyCBORBytes(auth)...)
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

type securityKeyActivationCounts struct {
	confirmed, credentials, consumed, active int
	authority                                string
}

func (f *securityKeyEnrollmentFixture) activationCounts(t *testing.T) securityKeyActivationCounts {
	t.Helper()
	var c securityKeyActivationCounts
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),(SELECT count(*) FROM webauthn.credentials),(SELECT count(*) FROM webauthn.ceremonies WHERE consumed_by IS NOT NULL),active_factors,version::text FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'`).
		Scan(&c.confirmed, &c.credentials, &c.consumed, &c.active, &c.authority)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// enroll commits one pending enrollment and returns its ceremony and challenge.
func (f *securityKeyEnrollmentFixture) enroll(t *testing.T) (string, string) {
	t.Helper()
	options, err := f.begin(t)
	if err != nil {
		t.Fatalf("pending enrollment denied: %v (native %v)", err, f.parent.lastErr)
	}
	ceremony, ok := options.Ceremony()
	if !ok {
		t.Fatal("pending enrollment returned no ceremony")
	}
	return ceremony.ID, securityKeyOptionsChallenge(t, f.ctx, options)
}

func (f *securityKeyEnrollmentFixture) verify(t *testing.T, ceremonyID string, response []byte) (webauthn.VerifyRegistrationRequest, webauthn.VerifiedRegistration, error) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := webauthn.VerifyRegistrationRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "security-key-activation"},
		CeremonyID: ceremonyID, Origin: "https://login.example.com", Response: response, ExpectedVersion: 1}
	verified, err := f.service.VerifyRegistration(f.ctx, request)
	return request, verified, err
}

// Native confirmed-factor activation: a genuine signed registration for the
// ceremony that created a pending security-key enrollment confirms exactly
// that factor, makes it the account's first active factor and persists the
// protocol credential in one coordinator Work on PostgreSQL. Retry, a second
// pending key, a stale generation, expiry, a foreign pending factor and a final
// denial confirm nothing.
func TestSecurityKeyActivationPostgres(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte("selected-security-key")

	t.Run("commit-and-replay", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		ceremonyID, challenge := f.enroll(t)
		f.parent.activation.AuthorityVersion = 2
		request, verified, err := f.verify(t, ceremonyID, securityKeyRegistrationResponse(t, signer, keyID, challenge, 1))
		run := f.parent.activations[request.Context.CommandID]
		if err != nil {
			t.Fatalf("genuine activation denied: %v (native %T %v)", err, run.native, run.native)
		}
		if credential, ok := verified.Credential(); !ok || !bytes.Equal(credential.ID, keyID) || credential.UserID != "user-a" {
			t.Fatal("activation returned no verified credential")
		}
		if got := f.activationCounts(t); got != (securityKeyActivationCounts{confirmed: 1, credentials: 1, consumed: 1, active: 1, authority: "3"}) {
			t.Fatalf("activation did not commit exactly once: %+v", got)
		}
		var factor, before string
		var credential, activation []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id,credential_id,authority_before::text,activation_command_id FROM identity_mfa.security_key_factors`).Scan(&factor, &credential, &before, &activation); err != nil {
			t.Fatal(err)
		}
		pending := f.parent.retained[identity.CommandID(ceremonyID)]
		want, _ := base64.RawURLEncoding.DecodeString(string(request.Context.CommandID))
		if factor != pending.FactorID || !bytes.Equal(credential, keyID) || before != "2" || !bytes.Equal(activation, want) {
			t.Fatal("confirmed mapping is not the exact pending factor and credential", factor, before)
		}
		original := f.parent.activations[request.Context.CommandID]
		if original.native != nil || original.resultErr != nil || original.result.Outcome != identity.CommitOutcomeCommitted || original.owner.applied != 1 {
			t.Fatal("original activation result is not the committed one", original.result.Outcome, original.native, original.resultErr)
		}
		if f.parent.activationPrimary.admitted != 1 || f.parent.activationPrimary.checked < 2 {
			t.Fatal("original session primary was not fenced in Apply and final Check", f.parent.activationPrimary.admitted, f.parent.activationPrimary.checked)
		}
		// Exact retry through the root service with the same verify command.
		retry, err := f.service.VerifyRegistration(f.ctx, request)
		if _, ok := retry.Credential(); ok {
			t.Fatal("exact retry returned a fresh verified credential", err)
		}
		var replayed webauthn.Replay
		again := f.parent.activations[request.Context.CommandID]
		if again.owner == original.owner || !errors.As(err, &replayed) || replayed.CommandID != request.Context.CommandID || again.native != nil || again.result.Outcome != identity.CommitOutcomeCommitted || again.result.Binding != original.result.Binding || again.owner.applied != 0 {
			t.Fatalf("exact retry was not an original-command replay: %T %v (native %v)", err, err, again.native)
		}
		if got := f.activationCounts(t); got != (securityKeyActivationCounts{confirmed: 1, credentials: 1, consumed: 1, active: 1, authority: "3"}) {
			t.Fatalf("exact retry repeated activation effects: %+v", got)
		}
	})

	t.Run("cross-pending-binding", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		ceremonyA, challengeA := f.enroll(t)
		f.parent.authority = 2
		ceremonyB, _ := f.enroll(t)
		f.parent.activation.AuthorityVersion = 3
		f.parent.activation.FactorID = f.parent.retained[identity.CommandID(ceremonyB)].FactorID
		request, verified, err := f.verify(t, ceremonyA, securityKeyRegistrationResponse(t, signer, keyID, challengeA, 1))
		if _, ok := verified.Credential(); err == nil || ok {
			t.Fatal("ceremony A confirmed pending factor B", err)
		}
		var forbidden identity.ForbiddenError
		if run := f.parent.activations[request.Context.CommandID]; !errors.As(run.native, &forbidden) || run.owner.applied != 0 {
			t.Fatal("cross-pending binding was not refused in Apply", run.native)
		}
		if got := f.activationCounts(t); got != (securityKeyActivationCounts{authority: "3"}) {
			t.Fatalf("cross-pending binding left effects: %+v", got)
		}
	})

	initial := securityKeyActivationCounts{authority: "2"}
	for _, c := range []struct {
		name  string
		setup func(*securityKeyEnrollmentFixture)
		want  securityKeyActivationCounts
	}{
		{"final-check-denial", func(f *securityKeyEnrollmentFixture) { f.parent.denyActivation = true }, initial},
		{"original-session-revoked", func(f *securityKeyEnrollmentFixture) { f.parent.activationPrimary.denyAdmit = true }, initial},
		{"original-session-revoked-before-final-check", func(f *securityKeyEnrollmentFixture) { f.parent.activationPrimary.denyCheck = true }, initial},
		{"stale-generation", func(f *securityKeyEnrollmentFixture) { f.parent.activation.AuthorityVersion = 1 }, initial},
		{"foreign-pending-factor", func(f *securityKeyEnrollmentFixture) {
			other, err := identity.NewCommandID()
			if err != nil {
				panic(err)
			}
			f.parent.activation.FactorID = string(other)
		}, initial},
		{"expires-before-final-check", func(f *securityKeyEnrollmentFixture) {
			f.parent.afterApply = func() { time.Sleep(time.Until(f.parent.expiry) + 200*time.Millisecond) }
		}, initial},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyEnrollmentFixture(t)
			if c.name == "expires-before-final-check" {
				f.parent.ttl = 2 * time.Second
				f.parent.created = func(now time.Time) time.Time { f.parent.expiry = now.Add(2 * time.Second); return now }
			}
			ceremonyID, challenge := f.enroll(t)
			f.parent.activation.AuthorityVersion = 2
			c.setup(f)
			request, verified, err := f.verify(t, ceremonyID, securityKeyRegistrationResponse(t, signer, keyID, challenge, 1))
			if _, ok := verified.Credential(); err == nil || ok {
				t.Fatal("denied activation verified a credential", err)
			}
			if run, ok := f.parent.activations[request.Context.CommandID]; !ok || run.native == nil {
				t.Fatalf("activation was not refused by the native writer: %v", err)
			}
			if got := f.activationCounts(t); got != c.want {
				t.Fatalf("denied activation left effects: %+v want %+v", got, c.want)
			}
		})
	}

	t.Run("second-key-after-active", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		first, firstChallenge := f.enroll(t)
		f.parent.authority = 2
		second, secondChallenge := f.enroll(t)
		f.parent.activation.AuthorityVersion = 3
		if _, _, err := f.verify(t, first, securityKeyRegistrationResponse(t, signer, keyID, firstChallenge, 1)); err != nil {
			t.Fatal("first activation denied", err)
		}
		f.parent.activation.AuthorityVersion = 4
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		request, _, err := f.verify(t, second, securityKeyRegistrationResponse(t, other, []byte("second-security-key"), secondChallenge, 1))
		var forbidden identity.ForbiddenError
		if run := f.parent.activations[request.Context.CommandID]; err == nil || !errors.As(run.native, &forbidden) {
			t.Fatal("second key activated over an active factor", err, run.native)
		}
		if got := f.activationCounts(t); got != (securityKeyActivationCounts{confirmed: 1, credentials: 1, consumed: 1, active: 1, authority: "4"}) {
			t.Fatalf("second activation left effects: %+v", got)
		}
	})
}
