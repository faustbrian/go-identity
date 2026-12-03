package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

const privacyProofAudience = "backend"

func TestPrivacyExportPreparationRequiresOriginalProofAndReplayVersion(t *testing.T) {
	command, service := captureOriginalPrivacyCommand(t)
	spec, _ := command.RequestPrivacyExport()
	metadataOnly, err := identity.NewPrivacyExportRequestCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	signed := spec.Proof.Payload()
	plan := CapabilityPlan{CapabilityID: signed.ID, Purpose: privacyExportRequestOperation, ReplayKeyVersion: 7,
		ReplayDigest: [32]byte{4}, ProofFingerprint: spec.Proof.EnvelopeDigest(), ExpiresAt: signed.ExpiresAt, MaxUses: 1}
	for _, variant := range []struct {
		name            string
		metadataOnly    bool
		foreignJournal  bool
		change          func(*privacyProofSourceProbe)
		reads, prepares int
		permitted       bool
	}{
		{name: "original issued proof", reads: 1, prepares: 1, permitted: true},
		{name: "generic user creation origin", foreignJournal: true, reads: 1},
		{name: "metadata only", metadataOnly: true},
		{name: "foreign issuance owner", change: func(p *privacyProofSourceProbe) { p.foreign = true }},
		{name: "missing durable origin", reads: 1, change: func(p *privacyProofSourceProbe) { p.readError = identity.ForbiddenError{} }},
		{name: "same origin and consumer command", reads: 1, change: func(p *privacyProofSourceProbe) { p.origin = spec.Binding.CommandID }},
		{name: "missing replay version", reads: 1, change: func(p *privacyProofSourceProbe) { p.version = 0 }},
		{name: "different issuance envelope", reads: 1, change: func(p *privacyProofSourceProbe) {
			other := recordPrivacy(p.t, nil, nil, "different-privacy-signing-key")
			changed, _ := other.RequestPrivacyExport()
			p.overrideGrant = &changed.Proof
		}},
		{name: "substituted replay version", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.plan.ReplayKeyVersion++ }},
		{name: "substituted proof", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.plan.ProofFingerprint = [32]byte{6} }},
		{name: "renewed expiry", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.plan.ExpiresAt = p.plan.ExpiresAt.Add(time.Second) }},
		{name: "wrong purpose", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.plan.Purpose = "identity.magic-link.consume" }},
		{name: "wrong capability ID", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.plan.CapabilityID = "other-proof" }},
		{name: "adapter failure", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.prepareError = errors.New("private SQL diagnostic") }},
		{name: "adapter panic", reads: 1, prepares: 1, change: func(p *privacyProofSourceProbe) { p.panicOnPrepare = true }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			pool := &database.Pool{}
			probe := &privacyProofSourceProbe{t: t, pool: pool, service: service, plan: plan, version: 7, origin: "AwMDAwMDAwMDAwMDAwMDAw"}
			if variant.change != nil {
				variant.change(probe)
			}
			input := command
			if variant.metadataOnly {
				input = metadataOnly
			}
			registry, err := NewContributorRegistry([]Contributor{probe})
			if err != nil {
				t.Fatal(err)
			}
			observed := privacyPasswordOriginObservation(t, spec, "AwMDAwMDAwMDAwMDAwMDAw", nil)
			if variant.foreignJournal {
				observed.purpose = "identity.user.create"
			}
			coordinator := &Coordinator{pool: pool, registry: registry, maximumDuration: time.Second, commandRead: func(_ context.Context, id identity.CommandID) (commandObservation, error) {
				if id != probe.origin {
					t.Fatal("foreign origin read")
				}
				return observed, nil
			}}
			got, err := coordinator.preparePrivacyExportCapability(t.Context(), input)
			if variant.permitted {
				if err != nil || got != plan || validateCapabilityPlan(spec.Binding, &got) != nil {
					t.Fatal("original proof did not produce the native frozen plan", err)
				}
			} else if err == nil || got != (CapabilityPlan{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid proof custody survived preparation")
			}
			if probe.reads != variant.reads || probe.prepares != variant.prepares {
				t.Fatal("preparation skipped, retried or tried a different issuance authority")
			}
		})
	}
	// This proof plan is not a generic reservation or public execution API.
	coordinator, _, generic := coordinatorFixture(t)
	generic.Capability = &plan
	if _, err := coordinator.PrepareCommandPlan(spec.Binding, command, generic); err == nil {
		t.Fatal("native privacy preparation enabled generic execution")
	}
}

func TestPrivacyExportPreparationCancellationStopsBetweenOwnerCalls(t *testing.T) {
	command, service := captureOriginalPrivacyCommand(t)
	pool := &database.Pool{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe := &privacyProofSourceProbe{t: t, pool: pool, service: service, version: 7, origin: "AwMDAwMDAwMDAwMDAwMDAw", afterRead: cancel}
	registry, err := NewContributorRegistry([]Contributor{probe})
	if err != nil {
		t.Fatal(err)
	}
	c := &Coordinator{pool: pool, registry: registry, maximumDuration: time.Second}
	got, err := c.preparePrivacyExportCapability(ctx, command)
	if !errors.Is(err, context.Canceled) || got != (CapabilityPlan{}) || probe.reads != 1 || probe.prepares != 0 {
		t.Fatal("cancelled provenance read continued to proof preparation", err)
	}
}

// The probe models durable replay-version lookup rather than minting a root
// command or bypassing signature verification. The real root service below is
// the sole fixture producer of the original request-memory proof custody.
type privacyProofSourceProbe struct {
	t               *testing.T
	pool            *database.Pool
	service         capability.Service
	plan            CapabilityPlan
	version         uint32
	origin          identity.CommandID
	overrideGrant   *capability.Grant
	readError       error
	prepareError    error
	panicOnPrepare  bool
	foreign         bool
	afterRead       func()
	reads, prepares int
}

func (p *privacyProofSourceProbe) Descriptor() ContributorDescriptor {
	owner := "capability/postgres"
	if p.foreign {
		owner = "foreign"
	}
	return ContributorDescriptor{Owner: owner, ContractID: "capability.issuance", Version: 1}
}

func (p *privacyProofSourceProbe) ReadIssuanceOrigin(ctx context.Context, pool *database.Pool, proof capability.Proof, purpose capability.Purpose) (capability.Grant, identity.CommandID, uint32, error) {
	p.t.Helper()
	p.reads++
	deadline, bounded := ctx.Deadline()
	if pool != p.pool || purpose != privacyExportRequestOperation || !bounded || time.Until(deadline) > time.Second {
		p.t.Fatal("native origin lookup received a replaced authority or deadline")
	}
	grant, err := p.service.Verify(ctx, proof, purpose, privacyProofAudience)
	if err != nil {
		p.t.Fatal("adapter did not receive the original usable proof", err)
	}
	if p.overrideGrant != nil {
		grant = *p.overrideGrant
	}
	if p.afterRead != nil {
		p.afterRead()
	}
	return grant, p.origin, p.version, p.readError
}

func (p *privacyProofSourceProbe) PreparePrivacyExportConsumption(ctx context.Context, command identity.Command, proof capability.Proof, version uint32) (CapabilityPlan, error) {
	p.t.Helper()
	p.prepares++
	if p.panicOnPrepare {
		panic("private adapter diagnostic")
	}
	grant, err := p.service.Verify(ctx, proof, privacyExportRequestOperation, privacyProofAudience)
	spec, ok := command.RequestPrivacyExport()
	if err != nil || !ok || grant.EnvelopeDigest() != spec.Proof.EnvelopeDigest() || version != p.version {
		p.t.Fatal("adapter received substituted proof or replay version")
	}
	return p.plan, p.prepareError
}

type originalPrivacyTestOwner struct{ command identity.Command }

func (o *originalPrivacyTestOwner) Execute(_ context.Context, command identity.Command) (identity.CommandResult, error) {
	o.command = command
	spec, _ := command.RequestPrivacyExport()
	return identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeNotCommitted}, nil
}

func (*originalPrivacyTestOwner) Recover(context.Context, identity.RecoveryQuery) (identity.CommandResult, error) {
	return identity.CommandResult{}, identity.UnavailableError{}
}

type privacyTestClock struct{ now time.Time }

func (clock privacyTestClock) Now() time.Time { return clock.now }

type privacyProofTestAuthorizer struct{}

func (privacyProofTestAuthorizer) Decide(context.Context, authorization.Request) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
}

func captureOriginalPrivacyCommand(t *testing.T) (identity.Command, capability.Service) {
	t.Helper()
	input := recordPrivacy(t, nil, nil, "metadata-only")
	intent, _ := input.RequestPrivacyExport()
	intent.Proof = capability.Grant{}
	now := time.Unix(1000, 0).UTC()
	const issuer = "https://identity.example.test"
	keyBytes := []byte("0123456789abcdef0123456789abcdef")
	signer, err := capability.NewHMACSHA256Signer("privacy-key", keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: issuer, ID: "privacy-key", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := capability.NewService(capability.ServiceConfig{Issuer: issuer, Signer: signer, Resolver: keys, Clock: func() time.Time { return now }, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := identity.BuildPrivacyExportProofPayload(identity.PrivacyExportProofSpec{Command: intent, Issuer: issuer, Audience: privacyProofAudience, ID: "original-proof", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	proof, _, err := caps.Issue(t.Context(), payload)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := authorization.NewDecisionService(privacyProofTestAuthorizer{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	owner := &originalPrivacyTestOwner{}
	redact := func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: intent.Binding.PolicyID, PolicyVersion: 1, Reason: "visible"}, nil
	}
	query := identity.UserQueryConfig{Clock: privacyTestClock{now}, MaximumDuration: time.Second, PolicyID: intent.Binding.PolicyID,
		PolicyVersion: 1, RedactionReasons: []identity.PolicyReason{"visible"}, ValidateCanonicalUserID: func(context.Context, identity.UserID) error { return nil }}
	root, err := identity.NewPrivacyExportService(owner, caps, policy, redact, identity.PrivacyExportConfig{Query: query, ProofIssuer: issuer,
		ProofAudience: privacyProofAudience, MaximumProofAge: time.Minute, EvidenceKeys: []identity.PrivacyExportEvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	binding := intent.Binding
	scope := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(binding.UserID)},
		Action: authorization.Action(binding.OperationID), Tenant: authorization.TenantID(binding.TenantID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)}}}
	root.Request(t.Context(), identity.PrivacyExportRequest{Intent: intent, Proof: proof, ActorScope: scope})
	if _, ok := owner.command.PrivacyExportProof(); !ok {
		t.Fatal("root service did not lend the original opaque proof")
	}
	return owner.command, caps
}
