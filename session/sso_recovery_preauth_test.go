package session

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func ssoRecoveryFlowFixture(t *testing.T) (Token, DigestKey, SSORecoveryPreAuthTransactionSpec) {
	t.Helper()
	token, key, ordinary := preAuthFixture(t)
	b := &ordinary.Binding
	b.Intent.Purpose, b.Intent.Action = PreAuthSSORecovery, SSORecoveryPreAuthAction
	b.Intent.Origin, b.Intent.CallbackURL = "https://recovery.example.test", ""
	b.Intent.Remember, b.Intent.IdentifierBinding = RememberPolicy{}, [32]byte{}
	b.ExpiresAt = b.IssuedAt.Add(5 * time.Minute)
	scope := SSORecoveryPreAuthScope{OrganizationID: "organization-a", RecipientID: "recipient-a", PolicyVersion: 3, CapabilityID: "capability-a"}
	digest, err := token.SSORecoveryPreAuthDigest(key, ordinary.Binding, scope)
	if err != nil {
		t.Fatal(err)
	}
	ordinary.Cookie = digest
	return token, key, SSORecoveryPreAuthTransactionSpec{Transaction: ordinary, Scope: scope}
}

func TestSSORecoveryPreAuthBindsExactDedicatedScope(t *testing.T) {
	token, key, fixture := ssoRecoveryFlowFixture(t)
	s, b := fixture.Transaction, fixture.Transaction.Binding
	recovery, err := NewSSORecoveryPreAuthTransaction(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.Bindings(); err == nil || recovery.Check(b.IssuedAt, b, s.Cookie) == nil {
		t.Fatal("ordinary pre-auth accepted recovery")
	}
	if _, err := NewPreAuthTransaction(s); err == nil {
		t.Fatal("ordinary constructor accepted recovery")
	}
	if _, err := token.PreAuthDigest(key, b); err == nil {
		t.Fatal("ordinary digest accepted recovery")
	}
	if got, err := recovery.SSORecoveryBindings(); err != nil || got != fixture {
		t.Fatal("original recovery scope not retained", err)
	}
	if recovery.CheckSSORecovery(b.IssuedAt, b, fixture.Scope, s.Cookie) != nil ||
		recovery.CheckSSORecovery(b.ExpiresAt, b, fixture.Scope, s.Cookie) == nil {
		t.Fatal("original exclusive lifetime not enforced")
	}
	for _, change := range []func(*SSORecoveryPreAuthScope){
		func(scope *SSORecoveryPreAuthScope) { scope.OrganizationID += "-other" },
		func(scope *SSORecoveryPreAuthScope) { scope.RecipientID += "-other" },
		func(scope *SSORecoveryPreAuthScope) { scope.PolicyVersion++ },
		func(scope *SSORecoveryPreAuthScope) { scope.CapabilityID += "-other" },
	} {
		scope := fixture.Scope
		change(&scope)
		got, err := token.SSORecoveryPreAuthDigest(key, b, scope)
		if err != nil || got == s.Cookie || recovery.CheckSSORecovery(b.IssuedAt, b, scope, s.Cookie) == nil {
			t.Fatal("cookie custody allowed scope substitution", err)
		}
	}
}

func TestSSORecoveryPreAuthRejectsLoginAndWrongRecoveryProfiles(t *testing.T) {
	_, _, fixture := ssoRecoveryFlowFixture(t)
	_, _, ordinary := preAuthFixture(t)
	for name, alter := range map[string]func(*SSORecoveryPreAuthTransactionSpec){
		"ordinary purpose": func(s *SSORecoveryPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.Purpose = PreAuthSessionIssuance
		},
		"ordinary action": func(s *SSORecoveryPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.Action = ordinary.Binding.Intent.Action
		},
		"remember choice": func(s *SSORecoveryPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.Remember = ordinary.Binding.Intent.Remember
		},
		"identifier commitment": func(s *SSORecoveryPreAuthTransactionSpec) { s.Transaction.Binding.Intent.IdentifierBinding[0] = 1 },
		"callback": func(s *SSORecoveryPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.CallbackURL = "https://recovery.example.test/unsafe"
		},
		"loopback HTTP": func(s *SSORecoveryPreAuthTransactionSpec) { s.Transaction.Binding.Intent.Origin = "http://localhost" },
		"different TTL": func(s *SSORecoveryPreAuthTransactionSpec) {
			s.Transaction.Binding.ExpiresAt = s.Transaction.Binding.ExpiresAt.Add(time.Second)
		},
		"empty capability": func(s *SSORecoveryPreAuthTransactionSpec) { s.Scope.CapabilityID = "" },
		"terminal policy":  func(s *SSORecoveryPreAuthTransactionSpec) { s.Scope.PolicyVersion = ^uint64(0) },
	} {
		t.Run(name, func(t *testing.T) {
			s := fixture
			alter(&s)
			if _, err := NewSSORecoveryPreAuthTransaction(s); !errors.Is(err, ErrInvalidPreAuthTransaction) {
				t.Fatal("mixed or malformed recovery profile accepted", err)
			}
		})
	}
	ordinary.Binding.Intent.Action = SSORecoveryPreAuthAction
	if _, err := NewPreAuthTransaction(ordinary); err == nil {
		t.Fatal("ordinary login accepted the dedicated recovery action")
	}
}

func TestSSORecoveryPreAuthSelectedIssuerOnlyDeliversFreshCommit(t *testing.T) {
	_, key, fixture := ssoRecoveryFlowFixture(t)
	b := fixture.Transaction.Binding
	stub := &preAuthIssueStub{}
	stub.execute = func(_ context.Context, c PreAuthIssueCommand) (PreAuthIssueExecution, error) {
		p, err := c.Record.SSORecoveryBindings()
		if err != nil || p.Scope != fixture.Scope || p.Transaction.Binding.Intent.Remember != (RememberPolicy{}) {
			t.Fatal("executor received a substituted original scope", err)
		}
		b := p.Transaction.Binding
		op := PreAuthIssueOperation()
		command := identity.CommandBinding{CommandID: c.CommandID, TenantID: b.Intent.TenantID, AnonymousFlowID: string(b.ID),
			ActorID: "preauth-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: string(b.ID),
			PolicyID: b.Intent.PolicyID, PolicyVersion: b.Intent.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: c.CorrelationID}
		return PreAuthIssueExecution{Receipt: identity.CommandResult{Binding: command, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1}}}, nil
	}
	config := PreAuthIssuerConfig{ActorID: "preauth-service", Purpose: PreAuthSSORecovery, Action: SSORecoveryPreAuthAction, Origin: b.Intent.Origin,
		PolicyID: b.Intent.PolicyID, PolicyVersion: b.Intent.PolicyVersion, Clock: &preAuthIssuerClock{now: b.IssuedAt},
		MaximumDuration: time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32}
	issuer, err := NewSSORecoveryPreAuthIssuer(stub, config)
	if err != nil {
		t.Fatal(err)
	}
	input := PreAuthPrepareInput{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: b.Intent.TenantID, CorrelationID: "recovery-flow"}
	if _, err := issuer.Prepare(input); err == nil {
		t.Fatal("recovery issuer accepted ordinary preparation")
	}
	p, err := issuer.PrepareSSORecovery(input, fixture.Scope)
	if err != nil {
		t.Fatal(err)
	}
	out, err := issuer.Issue(t.Context(), p)
	if err != nil || out.Replayed || out.Cookie.Name != "__Host-identity_sso_recovery_flow" ||
		out.Cookie.SameSite != http.SameSiteStrictMode || !out.Cookie.HttpOnly || !out.Cookie.Secure || out.Cookie.MaxAge != 300 {
		t.Fatal("recovery cookie not delivered through its own strict profile", err)
	}
	if _, err := out.Token.Reveal(); err != nil {
		t.Fatal("new commit has no token", err)
	}
	if again, err := issuer.Issue(t.Context(), p); !errors.Is(err, ErrIssuanceAlreadyAttempted) {
		t.Fatal("same preparation reissued", err)
	} else {
		noPreAuthDelivery(t, again)
	}
}
