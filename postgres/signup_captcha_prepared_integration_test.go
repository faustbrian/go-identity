//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

// This contributor keeps the existing risk SQL fixture's one-use state shape,
// but explicitly reads password joint custody instead of generic Feature().
// Its synthetic proof establishes coordinator ordering, not provider truth.
type signupCaptchaRiskSQL struct {
	riskReservationProbe
	reservations, checks, finalizations int
	failFinalization                    bool
}

func (*signupCaptchaRiskSQL) ValidateCaptchaUseCommand(c identity.Command, _ CaptchaEvidencePlan) error {
	if _, ok := c.PasswordSignupFeature(); !ok {
		return invalidWork()
	}
	return nil
}

func (p *signupCaptchaRiskSQL) ReserveCaptchaEvidence(ctx context.Context, w CaptchaUseReservationWork) error {
	p.reservations++
	b, err := w.Binding(p)
	if err != nil || b.PreviousGeneration != 0 {
		return invalidWork()
	}
	c, err := w.NativeCommand(p)
	s, ok := c.PasswordSignupFeature()
	if err != nil || !ok || s.Binding != b.Command {
		return invalidWork()
	}
	n, err := w.Exec(ctx, `UPDATE identity.captcha_use_fixture SET state='reserved',command_id=$3,fingerprint=$4,generation=$5::numeric WHERE tenant_id=$1 AND digest=$2 AND state='issued' AND expiry=$6 AND expiry>clock_timestamp()`, string(b.Command.TenantID), b.Plan.EvidenceDigest[:], string(b.Command.CommandID), b.Fingerprint[:], strconv.FormatUint(b.Generation, 10), b.Plan.ExpiresAt)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (*signupCaptchaRiskSQL) RebindCaptchaEvidence(context.Context, CaptchaUseReservationWork) error {
	return identity.ForbiddenError{}
}

func (p *signupCaptchaRiskSQL) CheckCaptchaEvidence(ctx context.Context, w CaptchaApplyWork) error {
	p.checks++
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	c, err := w.NativeCommand(p)
	s, ok := c.PasswordSignupFeature()
	if err != nil || !ok || s.Binding != b.Command {
		return invalidWork()
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.captcha_use_fixture WHERE tenant_id=$1 AND digest=$2 AND state='reserved' AND command_id=$3 AND fingerprint=$4 AND generation=$5::numeric AND expiry=$6 AND expiry>clock_timestamp())`, string(b.Command.TenantID), b.Plan.EvidenceDigest[:], string(b.Command.CommandID), b.Fingerprint[:], strconv.FormatUint(b.Generation, 10), b.Plan.ExpiresAt)
	if err != nil {
		return err
	}
	var exact bool
	matched := rows.Next() && rows.Scan(&exact) == nil && exact
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	rows.Close()
	if !matched {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *signupCaptchaRiskSQL) FinalizeCaptchaEvidence(ctx context.Context, w CaptchaFinalizeWork) error {
	p.finalizations++
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE identity.captcha_use_fixture SET state='finalized' WHERE tenant_id=$1 AND digest=$2 AND state='reserved' AND command_id=$3 AND fingerprint=$4 AND generation=$5::numeric AND expiry=$6 AND expiry>clock_timestamp()`, string(b.Command.TenantID), b.Plan.EvidenceDigest[:], string(b.Command.CommandID), b.Fingerprint[:], strconv.FormatUint(b.Generation, 10), b.Plan.ExpiresAt)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	if p.failFinalization {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *signupCaptchaRiskSQL) ReleaseCaptchaEvidence(ctx context.Context, w CaptchaReleaseWork) error {
	b, err := w.Binding(p)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE identity.captcha_use_fixture SET state='released',generation=$6::numeric WHERE tenant_id=$1 AND digest=$2 AND state='reserved' AND command_id=$3 AND fingerprint=$4 AND generation=$5::numeric`, string(b.Command.TenantID), b.Plan.EvidenceDigest[:], string(b.Command.CommandID), b.Fingerprint[:], strconv.FormatUint(b.PreviousGeneration, 10), strconv.FormatUint(b.Generation, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// The existing journal owns encrypted preparation and the generated command.
// This test owner substitutes bounded synthetic material, never a second journal.
type signupCaptchaPreparationSQL struct {
	registrationTestPhase
	original  identity.Command
	final     CommandPlan
	verifier  string
	cookie    auth.BearerCredential
	generated int
	applied   int
}

func (p *signupCaptchaPreparationSQL) ValidateFeaturePreparation(c identity.Command, _ CommandPlan) error {
	if c != p.original {
		return invalidPreparation()
	}
	return nil
}

func (p *signupCaptchaPreparationSQL) AdmitFeaturePreparation(ctx context.Context, w Work, c identity.Command) error {
	b, _, _, err := w.FeatureScope(p)
	s, ok := c.PasswordSignupInputFeature()
	if err != nil || !ok || c != p.original || b != s.Binding {
		return invalidPreparation()
	}
	_, err = w.DatabaseTime(ctx)
	return err
}

func (*signupCaptchaPreparationSQL) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, invalidPreparation()
}

type signupCaptchaPreparationAdmission struct{ owner *signupCaptchaPreparationSQL }

func (*signupCaptchaPreparationAdmission) Check(ctx context.Context) error { return ctx.Err() }

func (a *signupCaptchaPreparationAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	p := a.owner
	p.generated++
	aad, err := signupPreparationAAD(p.original, generation)
	if err != nil {
		return nil, err
	}
	aead, err := signupPreparationAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	plain := []byte(p.verifier + "\x00" + p.cookie.Token())
	defer clear(plain)
	return aead.Seal(nonce, nonce, plain, aad), ctx.Err()
}

func (p *signupCaptchaPreparationSQL) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (FeaturePreparationAdmission, error) {
	if c != p.original || ctx.Err() != nil {
		return nil, invalidPreparation()
	}
	return &signupCaptchaPreparationAdmission{owner: p}, nil
}

func (p *signupCaptchaPreparationSQL) restore(c identity.Command, generation uint64, wire []byte) error {
	if c != p.original {
		return invalidPreparation()
	}
	aad, err := signupPreparationAAD(c, generation)
	if err != nil {
		return err
	}
	aead, err := signupPreparationAEAD()
	if err != nil || len(wire) < aead.NonceSize()+aead.Overhead() {
		return invalidPreparation()
	}
	plain, err := aead.Open(nil, wire[:aead.NonceSize()], wire[aead.NonceSize():], aad)
	if err != nil {
		return invalidPreparation()
	}
	defer clear(plain)
	if !bytes.Equal(plain, []byte(p.verifier+"\x00"+p.cookie.Token())) {
		return invalidPreparation()
	}
	return nil
}

func (p *signupCaptchaPreparationSQL) RestoreFeatureAdmission(_ context.Context, c identity.Command, generation uint64, wire []byte) (FeaturePreparationAdmission, error) {
	if err := p.restore(c, generation, wire); err != nil {
		return nil, err
	}
	return &signupCaptchaPreparationAdmission{owner: p}, nil
}

func (p *signupCaptchaPreparationSQL) RestoreFeaturePreparation(_ context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, CommandPlan, error) {
	if err := p.restore(c, generation, wire); err != nil {
		return identity.Command{}, CommandPlan{}, err
	}
	return p.expected, p.final, nil
}

func (p *signupCaptchaPreparationSQL) ApplyFeature(ctx context.Context, w Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applied++
	if _, generation, err := w.FeaturePreparationOutput(p); err != nil || generation == 0 {
		return identity.FeatureReceipt{}, invalidPreparation()
	}
	u, accepted, err := p.domain.ApplyOrAccept(ctx, w, p, c, p.intent)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if accepted || u.ID != p.intent.Creation.Binding.UserID {
		return identity.FeatureReceipt{}, invalidPreparation()
	}
	s, _ := c.PasswordSignupFeature()
	if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_registration_material(command_id,user_id) VALUES($1,$2)`, string(s.Binding.CommandID), string(u.ID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: s.Operation}, nil
}

func TestSignupCaptchaPreparedTransaction(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	registration := PasswordRegistrationMigrationSource{Base: MigrationSource{}, Version: 16}
	acceptance := PasswordSignupAcceptanceMigrationSource{Base: registration, Version: 17}
	preparation := PreparationMigrationSource{Base: acceptance, Version: 18}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 19}
	history, err := (CounterPreparationMigrationSource{Base: admission, Version: 20}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(history)-5:] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("signup preparation history", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, requestKeySQL+requestKeyPreparationSQL); err != nil {
		t.Fatal("signup original-input query history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_registration_material(command_id text PRIMARY KEY,user_id text NOT NULL);
CREATE TABLE identity.captcha_use_fixture(tenant_id text NOT NULL,digest bytea NOT NULL,state text NOT NULL,command_id text,fingerprint bytea,generation numeric,expiry timestamptz NOT NULL,PRIMARY KEY(tenant_id,digest));
CREATE TABLE identity.captcha_domain_audit(command_id text NOT NULL,event_id text PRIMARY KEY,outcome text NOT NULL);
CREATE TABLE identity.captcha_domain_outbox(command_id text PRIMARY KEY,event_id text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	domain, err := NewPasswordRegistrationDomain(repo, PasswordRegistrationDomainConfig{ComparisonProfile: "email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"commit", "final-fence-rollback", "wrong-generated-issuance", "wrong-proof-issuance"} {
		t.Run(mode, func(t *testing.T) {
			b := codecBinding()
			b.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			u, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			b.UserID, b.SchemaID = identity.UserID(u), "fields"
			intent := PasswordRegistrationIntent{Creation: identity.CreateUserCommand{Binding: b, Status: identity.StatusActive, Attributes: storageValues()}, Identifier: identity.Identifier{ID: identity.IdentifierID(u), UserID: identity.UserID(u), Kind: identity.IdentifierEmail, CanonicalValue: string(u) + "@example.test", Version: 1}, Credential: identity.CredentialRef{ID: "password", TenantID: b.TenantID, UserID: identity.UserID(u), Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, ComparisonProfile: "email-v1"}
			fields, err := PasswordRegistrationFields(intent)
			if err != nil {
				t.Fatal(err)
			}
			s := passwordSignupCodecSpec(true)
			b.UserID, b.AnonymousFlowID = "", string(b.CommandID)
			b.OperationID, b.SchemaID, b.SchemaVersion = s.Operation.OperationID, s.Operation.SchemaID, s.Operation.SchemaVersion
			s.Binding, s.Fields = b, fields
			issuance, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			s.Fields = append(s.Fields, identity.FeatureField{Name: signupCaptchaIssuanceField, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(issuance)}})
			owner := &signupCaptchaPreparationSQL{registrationTestPhase: registrationTestPhase{domain: domain, intent: intent}, verifier: "$synthetic$signup-verifier", cookie: auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))}
			secret, err := primitive.NewSecret([]byte("synthetic original signup password"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(secret.Destroy)
			owner.original, err = identity.NewFeaturePasswordSignupInputCommand(s, secret, owner.cookie)
			if err != nil {
				t.Fatal(err)
			}
			generatedSpec := s
			generatedSpec.Fields = append([]identity.FeatureField(nil), s.Fields...)
			if mode == "wrong-generated-issuance" {
				other, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				generatedSpec.Fields[len(generatedSpec.Fields)-1].Value.Text = string(other)
			}
			owner.expected, err = identity.NewFeaturePasswordSignupCommand(generatedSpec, owner.verifier, owner.cookie)
			if err != nil {
				t.Fatal(err)
			}
			riskOwner := &signupCaptchaRiskSQL{failFinalization: mode == "final-fence-rollback"}
			registry, err := NewContributorRegistry([]Contributor{repo, &captchaDomainAudit{}, &captchaDomainOutbox{}, owner, riskOwner})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			_, declaration, _ := signupPreparationPlanFixture(t)
			declaration.Contributors = append([]ContributorDescriptor(nil), registry.Descriptors()[:4]...)
			declaration.SignupAcceptance, declaration.SignupCaptchaRequired = true, true
			declaration.Audits[0].EventType, declaration.Audits[0].RetentionClass = s.Operation.OperationID, "protected"
			declaration.Audits[0].BindingDigest = securityAuditScopeDigest(b, &s.Operation, "user", b.AnonymousFlowID, audit.ActorHuman, "identity-feature-audit-binding-v1")
			final := declaration
			final.Contributors = registry.Descriptors()
			_, proof := captchaUsePlanFixture(t)
			final.CaptchaEvidence = cloneCaptchaEvidencePlan(proof.CaptchaEvidence)
			now := time.Now().UTC().Truncate(time.Microsecond)
			final.CaptchaEvidence.IssuanceCommandID = string(issuance)
			final.CaptchaEvidence.IssuedAt, final.CaptchaEvidence.CheckedAt, final.CaptchaEvidence.ExpiresAt = now.Add(-time.Second), now, now.Add(time.Minute)
			final.CaptchaEvidence.EvidenceDigest = sha256.Sum256([]byte(b.CommandID))
			if mode == "wrong-proof-issuance" {
				other, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				final.CaptchaEvidence.IssuanceCommandID = string(other)
			}
			owner.final, err = coordinator.PrepareCommandPlan(b, owner.expected, final)
			if err != nil {
				t.Fatal("generated signup plan", err)
			}
			declaration, err = coordinator.PrepareFeaturePreparationPlan(owner.original, declaration)
			if err != nil {
				t.Fatal("original signup declaration", err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.captcha_use_fixture(tenant_id,digest,state,expiry) VALUES($1,$2,'issued',$3)`, string(b.TenantID), final.CaptchaEvidence.EvidenceDigest[:], final.CaptchaEvidence.ExpiresAt); err != nil {
				t.Fatal(err)
			}
			reservation, ordinary, err := coordinator.ReserveCommand(ctx, b, owner.expected, owner.final)
			if err == nil || reservation.state != nil || ordinary != (identity.CommandResult{}) || riskOwner.reservations != 0 {
				t.Fatal("ordinary reservation substituted for selected signup preparation")
			}
			result, executeErr := coordinator.ExecutePreparedFeature(ctx, owner.original, declaration)
			if owner.generated != 1 {
				t.Fatal("selected preparation did not generate exactly once", executeErr)
			}
			var state string
			var users, registrations, materials, outbox int
			raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
			if err := pool.Raw().QueryRow(ctx, `SELECT state,(SELECT count(*) FROM identity.users WHERE tenant_id=$3 AND user_id=$4),(SELECT count(*) FROM identity.registration_bindings WHERE command_id=$2),(SELECT count(*) FROM public.identity_test_registration_material WHERE command_id=$5),(SELECT count(*) FROM identity.captcha_domain_outbox WHERE command_id=$5) FROM identity.captcha_use_fixture WHERE digest=$1`, final.CaptchaEvidence.EvidenceDigest[:], raw, string(b.TenantID), string(u), string(b.CommandID)).Scan(&state, &users, &registrations, &materials, &outbox); err != nil {
				t.Fatal(err)
			}
			if mode == "commit" {
				if executeErr != nil || result.Outcome != identity.CommitOutcomeCommitted || state != "finalized" || users != 1 || registrations != 1 || materials != 1 || outbox != 1 || riskOwner.reservations != 1 || riskOwner.checks != 2 || riskOwner.finalizations != 1 || owner.applied != 1 {
					t.Fatal("prepared signup did not commit one atomic registration and use", executeErr, result.Outcome, state, users, registrations, materials, outbox, riskOwner.reservations, riskOwner.checks, riskOwner.finalizations, owner.applied)
				}
				replay, err := coordinator.ExecutePreparedFeature(ctx, owner.original, declaration)
				if err != nil || !reflect.DeepEqual(replay, result) || owner.generated != 1 || owner.applied != 1 || riskOwner.reservations != 1 || riskOwner.checks != 2 || riskOwner.finalizations != 1 {
					t.Fatal("terminal prepared replay regenerated or reused CAPTCHA", err)
				}
				assertSignupCaptchaPreparedQuery(t, ctx, coordinator, b, owner, riskOwner)
			} else if mode == "final-fence-rollback" {
				if executeErr == nil || result.Outcome == identity.CommitOutcomeCommitted || state != "released" || users != 0 || registrations != 0 || materials != 0 || outbox != 0 || riskOwner.reservations != 1 || riskOwner.checks != 2 || riskOwner.finalizations != 1 || owner.applied != 1 {
					t.Fatal("final fence did not roll back registration and CAPTCHA finalization", executeErr, state, users, registrations, materials, outbox)
				}
			} else if executeErr == nil || result.Outcome == identity.CommitOutcomeCommitted || state != "issued" || users != 0 || registrations != 0 || materials != 0 || outbox != 0 || riskOwner.reservations != 0 || riskOwner.checks != 0 || riskOwner.finalizations != 0 || owner.applied != 0 {
				t.Fatal("wrong prepared issuance reserved evidence or mutated signup", executeErr, state, riskOwner.reservations, owner.applied)
			}
		})
	}
}

func assertSignupCaptchaPreparedQuery(t *testing.T, ctx context.Context, coordinator *Coordinator, binding identity.CommandBinding, owner *signupCaptchaPreparationSQL, riskOwner *signupCaptchaRiskSQL) {
	t.Helper()
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	config, err := NewRequestKeyConfig("signup-original", [32]byte{2}, policy)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.requestKeys, coordinator.queryPolicy = &config, &policy
	coordinator.commandRead = coordinator.readCommand
	query, caller := queryInputs(binding)
	scope := RequestKeyScope{TenantID: query.TenantID, ActorID: query.ActorID, ActorKind: query.ActorKind, Method: "POST", RouteID: query.OperationID}
	fields := []identity.FeatureField{{Name: signupCaptchaIssuanceField, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: owner.final.CaptchaEvidence.IssuanceCommandID}}}
	digest, safe, err := requestIntentFingerprint(scope, fields, 7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte{0x91, 0x82, 0x73}
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	namespace := requestNamespaceIdentity(config.Namespace, [32]byte{2})
	preparationIdentity := requestPreparationIdentity(*owner.final.Feature)
	if _, err := coordinator.pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces VALUES($1,$2)`, config.Namespace, namespace[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext) VALUES($1,$2,$3,$4,'POST',$5,$6,$7,$8,1,$9,$10,$11)`, config.Namespace, string(scope.TenantID), string(scope.ActorID), string(scope.ActorKind), scope.RouteID, bytes.Repeat([]byte{2}, 32), raw, digest[:], safe, preparationIdentity[:], input); err != nil {
		t.Fatal(err)
	}
	var output []byte
	var generation string
	var profile int16
	if err := coordinator.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,preparation_ciphertext_generation::text,preparation_profile FROM identity.commands WHERE command_id=$1`, raw).Scan(&output, &generation, &profile); err != nil || generation != "1" || profile != 4 || owner.final.CommandCounters != nil {
		t.Fatal("committed signup did not retain the selected no-counter profile-4 output", err)
	}
	snapshot := func() string {
		var value string
		if err := coordinator.pool.Raw().QueryRow(ctx, `SELECT json_build_object('command',(SELECT row_to_json(c) FROM identity.commands c WHERE command_id=$1),'mapping',(SELECT row_to_json(r) FROM identity.request_key_mappings r WHERE command_id=$1),'risk',(SELECT row_to_json(e) FROM identity.captcha_use_fixture e WHERE digest=$2),'registration',(SELECT row_to_json(b) FROM identity.registration_bindings b WHERE command_id=$1),'material',(SELECT row_to_json(m) FROM public.identity_test_registration_material m WHERE command_id=$3),'outbox',(SELECT row_to_json(o) FROM identity.captcha_domain_outbox o WHERE command_id=$3))::text`, raw, owner.final.CaptchaEvidence.EvidenceDigest[:], string(binding.CommandID)).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := snapshot()
	calls := [5]int{owner.generated, owner.applied, riskOwner.reservations, riskOwner.checks, riskOwner.finalizations}
	record, err := coordinator.QueryPreparedFeature(ctx, query, caller, *owner.final.Feature, owner)
	if err != nil || record.InputBinding.Namespace != config.Namespace || record.InputBinding.Scope != scope || record.InputBinding.Feature != *owner.final.Feature || record.InputBinding.PolicyVersion != 7 || record.InputBinding.IntentDigest != digest || record.InputBinding.Admission.CommandID != binding.CommandID || record.InputBinding.Admission.FingerprintKeyVersion != 1 || !bytes.Equal(record.InputCiphertext, input) || record.OutputGeneration != 1 || !bytes.Equal(record.OutputCiphertext, output) {
		t.Fatal("committed CAPTCHA signup lost original input/output provenance on native query", err)
	}
	if snapshot() != before || calls != ([5]int{owner.generated, owner.applied, riskOwner.reservations, riskOwner.checks, riskOwner.finalizations}) {
		t.Fatal("prepared signup query regenerated, consumed CAPTCHA or mutated retained effects")
	}
}
