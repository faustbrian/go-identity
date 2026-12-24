package risk

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func subjectlessRequest() PhoneEvidenceRequest {
	r := issuanceRequest()
	r.Recovery.Binding.Subject = ""
	return r
}

// A suppressed initiation runs the same velocity evaluation and carrier
// readers as a registered one and commits same-shape evidence; a denial is
// denied the same way.
func TestEvidenceSubjectlessInitiationRunsSameWork(t *testing.T) {
	now := testContext().Now
	executor := evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, issue EvidenceIssue) (EvidenceExecution, error) {
		r, err := issue.Materialize(now)
		if err != nil {
			t.Fatal(err)
		}
		return NewEvidenceExecution(issue.Intent(), EvidenceCommitted, r)
	}}
	cfg := issuerConfig(t, &now, executor)
	reads, wantSubject := 0, true
	cc := carrierConfig(t, &now)
	for i := range cc.Sources {
		read := cc.Sources[i].Read
		cc.Sources[i].Read = func(ctx context.Context, r CarrierRequest) (CarrierObservation, error) {
			reads++
			if (r.Binding.Subject != "") != wantSubject {
				t.Error("carrier read changed the request's subject")
			}
			return read(ctx, r)
		}
	}
	var err error
	if cfg.Carrier, err = NewCarrierEvaluator(cc); err != nil {
		t.Fatal(err)
	}
	issuer, err := NewPhoneEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := issuer.Evaluate(context.Background(), issuanceRequest())
	if err != nil || registered.Outcome != EvidenceCommitted {
		t.Fatal("registered issuance", err)
	}
	registeredReads := reads
	reads, wantSubject = 0, false
	suppressed, err := issuer.Evaluate(context.Background(), subjectlessRequest())
	if err != nil || suppressed.Outcome != EvidenceCommitted || reads != registeredReads {
		t.Fatal("suppressed issuance skipped work or failed", err, reads, registeredReads)
	}
	if suppressed.Evidence.Purpose != registered.Evidence.Purpose || suppressed.Evidence.MaxUses != registered.Evidence.MaxUses ||
		len(suppressed.Evidence.Reference.Reveal()) != len(registered.Evidence.Reference.Reveal()) ||
		suppressed.Evidence.ExpiresAt.Sub(suppressed.Evidence.IssuedAt) != registered.Evidence.ExpiresAt.Sub(registered.Evidence.IssuedAt) {
		t.Fatal("suppressed evidence shape differs from registered")
	}
	// A carrier-negative suppressed initiation is denied like a registered one.
	cc = carrierConfig(t, &now)
	original := cc.Sources[0].Read
	cc.Sources[0].Read = func(ctx context.Context, r CarrierRequest) (CarrierObservation, error) {
		f, err := original(ctx, r)
		f.State = CarrierPositive
		return f, err
	}
	denying := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(context.Context, EvidenceIssue) (EvidenceExecution, error) {
		t.Fatal("denied suppressed initiation issued evidence")
		return EvidenceExecution{}, nil
	}})
	denying.Carrier, _ = NewCarrierEvaluator(cc)
	issuer, _ = NewPhoneEvidenceIssuer(denying)
	for _, r := range []PhoneEvidenceRequest{issuanceRequest(), subjectlessRequest()} {
		if got, err := issuer.Evaluate(context.Background(), r); err != nil || got.Outcome != EvidenceDenied || got.Evidence != (RiskEvidence{}) {
			t.Fatal("carrier denial differs by subject", err)
		}
	}
}

// Completion never accepts a missing subject, and an empty subject is framed
// apart from every non-empty one.
func TestEvidenceSubjectlessOnlyForInitiation(t *testing.T) {
	now := testContext().Now
	issuer, _ := NewPhoneEvidenceIssuer(issuerConfig(t, &now, evidenceExecutor{resolve: func(context.Context, EvidenceIntent) (EvidenceExecution, error) {
		t.Fatal("subjectless completion reached state")
		return EvidenceExecution{}, nil
	}}))
	r := subjectlessRequest()
	r.Recovery.Phase = PhoneResetCompletion
	r.Recovery.Binding.RecoveryOperation = "identity.phone.password-reset-complete"
	if _, err := issuer.Evaluate(context.Background(), r); err == nil {
		t.Fatal("subjectless completion admitted")
	}
	// Length framing: moving bytes between the empty subject and the actor
	// changes the intent digest.
	a, b := subjectlessRequest(), subjectlessRequest()
	a.Actor = "xphone-service"
	b.Recovery.Binding.Subject, b.Actor = "x", "phone-service"
	ia, err := issuer.intent(a, now)
	if err != nil {
		t.Fatal(err)
	}
	ib, err := issuer.intent(b, now)
	if err != nil {
		t.Fatal(err)
	}
	k := ia.state.keys[0]
	if intentDigest(ia, k) == intentDigest(ib, k) {
		t.Fatal("empty subject collides with a shifted field")
	}
}

func TestEvidenceNativeRestoreSubjectlessOnlyForInitiation(t *testing.T) {
	now := testContext().Now
	cfg := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence})
	issuer, err := NewPhoneEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b := EvidenceIntentBinding{CommandID: issuanceRequest().CommandID, Tenant: "tenant", Actor: "phone-service", Purpose: "phone-password-reset-initiate", Phase: PhoneResetInitiation, RecoveryOperation: "identity.phone.password-reset-request", PolicyVersion: 3, KeyVersion: 1, IntentDigest: [32]byte{1}}
	p := PreparedEvidence{Binding: b, PreparedAt: now, ExpiresAt: now.Add(time.Minute), ProofDigest: [32]byte{2}, Nonce: [32]byte{3}}
	p.Signature = preparedEvidenceSignature(cfg.Keys[0], p)
	if _, err := issuer.RestoreIssue(p); err != nil {
		t.Fatal("signed subjectless initiation refused", err)
	}
	completion := p
	completion.Binding.Phase, completion.Binding.Purpose, completion.Binding.RecoveryOperation = PhoneResetCompletion, "phone-password-reset-complete", "identity.phone.password-reset-complete"
	completion.Signature = preparedEvidenceSignature(cfg.Keys[0], completion)
	if _, err := issuer.RestoreIssue(completion); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("signed subjectless completion admitted", err)
	}
}

// Initiation velocity is structurally anonymous: no request may name a user or
// session, so registered and suppressed requests charge the same counters.
// With a subject-keyed profile both kinds are refused alike.
func TestEvidenceInitiationVelocityIsAnonymous(t *testing.T) {
	now := testContext().Now
	issuer, _ := NewPhoneEvidenceIssuer(issuerConfig(t, &now, evidenceExecutor{resolve: func(context.Context, EvidenceIntent) (EvidenceExecution, error) {
		t.Fatal("named velocity subject reached state")
		return EvidenceExecution{}, nil
	}}))
	for _, base := range []PhoneEvidenceRequest{issuanceRequest(), subjectlessRequest()} {
		for name, mutate := range map[string]func(*Subject){
			"user":    func(s *Subject) { s.User = "recipient" },
			"session": func(s *Subject) { s.Session = "session" },
		} {
			r := base
			mutate(&r.Subject)
			if _, err := issuer.Evaluate(context.Background(), r); !errors.Is(err, ErrInvalidEvidenceRequest) {
				t.Fatal("initiation velocity named a", name, err)
			}
		}
	}
	// The initiation (Authentication) profile cannot be subject-keyed at all:
	// policy construction refuses a subject or subject-or-network dimension.
	for _, d := range []Dimension{SubjectDimension, SubjectOrNetworkDimension} {
		pc := testPolicyConfig()
		for j := range pc.Profiles {
			if pc.Profiles[j].Class == Authentication {
				pc.Profiles[j].Dimensions = []Dimension{TenantDimension, d, DeviceDimension, IdentifierDimension}
			}
		}
		if _, err := NewPolicy(pc); err == nil {
			t.Fatal("subject-keyed initiation velocity profile accepted", d)
		}
	}
	// Under the anonymous profile both kinds charge identical counter keys.
	var keys [2][]string
	for i, r := range []PhoneEvidenceRequest{issuanceRequest(), subjectlessRequest()} {
		cfg := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, issue EvidenceIssue) (EvidenceExecution, error) {
			record, err := issue.Materialize(now)
			if err != nil {
				t.Fatal(err)
			}
			return NewEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
		}})
		ec := countedConfig(t, &now, counterStoreFunc(func(_ context.Context, c CounterCommand) (CounterResult, error) {
			for _, target := range c.Bindings().Targets {
				for _, key := range target.Keys {
					keys[i] = append(keys[i], string(target.Dimension)+"="+key.Encoded)
				}
			}
			return NewCounterResult(c, CounterCommitted, snapshotFor(c, 1))
		}))
		for j := range ec.Sources {
			ec.Sources[j].Version = "v1"
		}
		var err error
		if cfg.Evaluation, err = NewEvaluator(ec); err != nil {
			t.Fatal(err)
		}
		issuer, err := NewPhoneEvidenceIssuer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := issuer.Evaluate(context.Background(), r); err != nil || got.Outcome != EvidenceCommitted {
			t.Fatal("velocity evaluation", i, err)
		}
	}
	if len(keys[0]) == 0 || !slices.Equal(keys[0], keys[1]) {
		t.Fatal("registered and suppressed initiations charged different counters")
	}
}

func TestEvidenceIntentRecoveryFlow(t *testing.T) {
	now := testContext().Now
	cfg := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence})
	issuer, err := NewPhoneEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := subjectlessRequest()
	i, err := issuer.intent(r, now)
	if err != nil || i.RecoveryFlow() != r.Recovery.Binding.PreAuthTransaction || i.RecoveryFlow() == "" {
		t.Fatal("evaluated intent lost its recovery flow", err)
	}
	if (EvidenceIntent{}).RecoveryFlow() != "" {
		t.Fatal("zero intent reported a flow")
	}
	b := EvidenceIntentBinding{CommandID: r.CommandID, Tenant: "tenant", Actor: "phone-service", Purpose: "phone-password-reset-initiate", Phase: PhoneResetInitiation, RecoveryOperation: "identity.phone.password-reset-request", PolicyVersion: 3, KeyVersion: 1, IntentDigest: [32]byte{1}}
	p := PreparedEvidence{Binding: b, PreparedAt: now, ExpiresAt: now.Add(time.Minute), ProofDigest: [32]byte{2}, Nonce: [32]byte{3}}
	p.Signature = preparedEvidenceSignature(cfg.Keys[0], p)
	restored, err := issuer.RestoreIssue(p)
	if err != nil || restored.Intent().RecoveryFlow() != "" {
		t.Fatal("restored intent reported a flow", err)
	}
}
