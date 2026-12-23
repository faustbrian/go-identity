package session

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func oneTapLinkIssuerFixture(t *testing.T) (*PreAuthIssuer, *PreAuthIssuer, PreAuthIssuerConfig, PreAuthProviderBinding, identity.CommandBinding, PreAuthIntent, *preAuthIssueStub) {
	t.Helper()
	legacy, _, executor, _ := preAuthIssuerFixture(t)
	config := legacy.config
	config.Action, config.CallbackURL = oneTapStartAction, ""
	provider := PreAuthProviderBinding{ProviderID: "test-issuer", ProviderVersion: 7, ClientID: "fixture-client", Mode: PreAuthProviderCallback}
	link, err := NewAssertionOneTapLinkStartPreAuthIssuer(executor, config, provider)
	if err != nil {
		t.Fatal("signed-in link issuer was not admitted", err)
	}
	anonymous, err := NewAssertionOneTapStartPreAuthIssuer(executor, config, provider)
	if err != nil {
		t.Fatal(err)
	}
	_, _, existing := preAuthFixture(t)
	intent := existing.Binding.Intent
	op := OneTapLinkStartPreAuthOperation()
	binding := identity.CommandBinding{
		CommandID: "AgICAgICAgICAgICAgICAg", TenantID: intent.TenantID, RecordID: "AwMDAwMDAwMDAwMDAwMDAw",
		ActorID: "member-a", ActorKind: authorization.SubjectUser, UserID: "member-a", OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion,
		CorrelationID: "AgICAgICAgICAgICAgICAg",
	}
	return link, anonymous, config, provider, binding, intent, executor
}

func TestOneTapLinkStartBindsTheFlowToTheInitiatingUser(t *testing.T) {
	link, anonymous, config, provider, binding, intent, executor := oneTapLinkIssuerFixture(t)
	prepared, err := link.PrepareOneTapLinkStart(binding, intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	original, ok := prepared.Command()
	profile, profileErr := original.Record.ProviderBindings()
	flow := profile.Transaction.Binding
	want := OneTapLinkSubjectCommitment(binding.TenantID, binding.UserID, identity.PreAuthTransactionID(binding.RecordID))
	if !ok || profileErr != nil || string(flow.ID) != binding.RecordID || flow.Intent.InitiatingSubject != want || flow.Intent.IdentifierBinding != ([32]byte{}) ||
		original.UserID != binding.UserID || link.binding(original) != binding || profile.Provider != provider {
		t.Fatal("link preparation lost the initiating user or changed the exact binding", profileErr)
	}
	for name, other := range map[string][32]byte{
		"other user":   OneTapLinkSubjectCommitment(binding.TenantID, "member-b", identity.PreAuthTransactionID(binding.RecordID)),
		"other tenant": OneTapLinkSubjectCommitment("other-tenant", binding.UserID, identity.PreAuthTransactionID(binding.RecordID)),
		"other flow":   OneTapLinkSubjectCommitment(binding.TenantID, binding.UserID, "BAQEBAQEBAQEBAQEBAQEBA"),
	} {
		if other == want {
			t.Fatal("subject commitment ignores", name)
		}
	}
	executor.execute = func(_ context.Context, command PreAuthIssueCommand) (PreAuthIssueExecution, error) {
		if command != original {
			t.Fatal("execution changed the one prepared link record")
		}
		ordinary, err := NewPreAuthTransaction(profile.Transaction)
		if err != nil {
			t.Fatal(err)
		}
		confirmed := preAuthCommitted(PreAuthIssueCommand{CommandID: original.CommandID, CorrelationID: original.CorrelationID, Record: ordinary})
		confirmed.Receipt.Binding = binding
		confirmed.Receipt.Feature = &identity.FeatureReceipt{Operation: OneTapLinkStartPreAuthOperation(), AfterVersion: 1}
		return confirmed, nil
	}
	issued, err := link.Issue(t.Context(), prepared)
	if err != nil || issued.Flow != original.Record {
		t.Fatal("exact link commitment did not release its flow cookie", err)
	}
	wire, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	token, err := ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.ProviderPreAuthDigest(config.LookupKey, flow, provider)
	if err != nil || digest != profile.Transaction.Cookie {
		t.Fatal("cookie was not bound to the link flow", err)
	}
	cleared := flow
	cleared.Intent.InitiatingSubject = [32]byte{}
	if legacy, err := token.ProviderPreAuthDigest(config.LookupKey, cleared, provider); err != nil || legacy == digest {
		t.Fatal("clearing the initiating subject preserved a valid link cookie", err)
	}
	if prepared, err := anonymous.PrepareOneTapLinkStart(binding, intent.Remember); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("anonymous issuer prepared a signed-in link", prepared, err)
	}
}

func TestOneTapLinkStartRejectsAnonymousOrForeignBindings(t *testing.T) {
	link, _, _, _, binding, intent, _ := oneTapLinkIssuerFixture(t)
	for name, alter := range map[string]func(*identity.CommandBinding){
		"anonymous flow":  func(b *identity.CommandBinding) { b.AnonymousFlowID = b.RecordID },
		"no user":         func(b *identity.CommandBinding) { b.UserID = "" },
		"other actor":     func(b *identity.CommandBinding) { b.ActorID = "member-b" },
		"service actor":   func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"wrong schema":    func(b *identity.CommandBinding) { b.SchemaID = OneTapStartPreAuthOperation().SchemaID },
		"noncanonical":    func(b *identity.CommandBinding) { b.RecordID = "noncanonical" },
		"wrong policy":    func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"other operation": func(b *identity.CommandBinding) { b.OperationID = PreAuthIssueOperation().OperationID },
	} {
		t.Run(name, func(t *testing.T) {
			bad := binding
			alter(&bad)
			prepared, err := link.PrepareOneTapLinkStart(bad, intent.Remember)
			if _, ok := prepared.Command(); ok || !errors.Is(err, ErrInvalidIssuance) {
				t.Fatal("invalid link selection produced a deliverable preparation", err)
			}
		})
	}
	anonymous := binding
	anonymous.AnonymousFlowID, anonymous.UserID, anonymous.ActorKind = binding.RecordID, "", authorization.SubjectServiceAccount
	if _, err := link.PrepareOneTapStart(anonymous, intent.Remember); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("link issuer prepared an anonymous start", err)
	}
	if _, err := link.Prepare(PreAuthPrepareInput{CommandID: binding.CommandID, TenantID: binding.TenantID, CorrelationID: "x", Remember: intent.Remember, UserID: "member-a"}); err == nil {
		t.Fatal("generic Prepare accepted a link")
	}
}

func TestInitiatingSubjectIsOnlyAOneTapStartBinding(t *testing.T) {
	_, _, existing := preAuthFixture(t)
	provider := PreAuthProviderBinding{ProviderID: "test-issuer", ProviderVersion: 7, ClientID: "fixture-client", Mode: PreAuthProviderCallback}
	onetap := existing
	onetap.Binding.Intent.Action, onetap.Binding.Intent.CallbackURL = oneTapStartAction, ""
	onetap.Binding.Intent.InitiatingSubject = [32]byte{9}
	if _, err := NewProviderPreAuthTransaction(ProviderPreAuthTransactionSpec{Transaction: onetap, Provider: provider}); err != nil {
		t.Fatal("One Tap start could not carry an initiating subject", err)
	}
	for name, alter := range map[string]func(*PreAuthTransactionSpec){
		"other action":          func(s *PreAuthTransactionSpec) { s.Binding.Intent.Action = "identity.otp.signin" },
		"identifier substitute": func(s *PreAuthTransactionSpec) { s.Binding.Intent.IdentifierBinding = [32]byte{1} },
		"other purpose":         func(s *PreAuthTransactionSpec) { s.Binding.Intent.Purpose = PreAuthSessionTransfer },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := onetap
			alter(&candidate)
			if _, err := NewPreAuthTransaction(candidate); err == nil {
				t.Fatal("initiating subject accepted outside the One Tap start")
			}
		})
	}
}

// These digests were computed at 4b7a2831, before the initiating subject
// existed. Every flow without a subject must keep its framing byte-for-byte.
func TestPreAuthDigestsWithoutSubjectAreUnchanged(t *testing.T) {
	token, key, spec := preAuthFixture(t)
	generic, err := token.PreAuthDigest(key, spec.Binding)
	if err != nil || hex.EncodeToString(generic.Sum[:]) != "6600d7f35317d5efa981c5be8b670e5fda6fc74effb6fdfcb76f8ca00eb814df" {
		t.Fatal("generic digest changed", err)
	}
	identifier := spec.Binding
	identifier.Intent.IdentifierBinding = [32]byte{5}
	bound, err := token.PreAuthDigest(key, identifier)
	if err != nil || hex.EncodeToString(bound.Sum[:]) != "5461ec765d44c0f64e25d92a8bfd54fb58e0b1b3870b8f32fc513c27db194b3a" {
		t.Fatal("identifier-bound digest changed", err)
	}
	provider := spec.Binding
	provider.Intent.Action, provider.Intent.CallbackURL = oneTapStartAction, ""
	selected := PreAuthProviderBinding{ProviderID: "test-issuer", ProviderVersion: 7, ClientID: "fixture-client", Mode: PreAuthProviderCallback}
	anonymous, err := token.ProviderPreAuthDigest(key, provider, selected)
	if err != nil || hex.EncodeToString(anonymous.Sum[:]) != "470b5dc0e108188c17eda5ca5079d2b1ee7b987697ba8d3f8c77cad22d22c799" {
		t.Fatal("anonymous provider digest changed", err)
	}
	withSubject := provider
	withSubject.Intent.InitiatingSubject = [32]byte{3}
	if _, err := token.PreAuthDigest(key, withSubject); err == nil {
		t.Fatal("generic digest accepted an initiating subject")
	}
	linked, err := token.ProviderPreAuthDigest(key, withSubject, selected)
	if err != nil || linked == anonymous {
		t.Fatal("subject-bound provider digest did not separate from the anonymous one", err)
	}
}

func TestOneTapLinkIssuerRejectsAMismatchedSubject(t *testing.T) {
	link, _, _, _, binding, intent, _ := oneTapLinkIssuerFixture(t)
	prepared, err := link.PrepareOneTapLinkStart(binding, intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := prepared.Command()
	if !link.originalProfile(original) {
		t.Fatal("the exact link original failed its own profile")
	}
	other := original
	other.UserID = "member-b"
	if link.originalProfile(other) {
		t.Fatal("a link command for another user matched the flow's subject")
	}
	none := original
	none.UserID = ""
	if link.originalProfile(none) {
		t.Fatal("a link command without a user matched")
	}
}

// Recovery of a signed-in link start queries the initiating user's own
// command namespace; without the user the kernel cannot select or authorize it.
func TestOneTapLinkStartRecoveryQueriesTheInitiatingUser(t *testing.T) {
	link, _, _, _, binding, intent, executor := oneTapLinkIssuerFixture(t)
	prepared, err := link.PrepareOneTapLinkStart(binding, intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := prepared.Command()
	op := OneTapLinkStartPreAuthOperation()
	expected := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1}}
	var asked identity.RecoveryQuery
	executor.recover = func(_ context.Context, q identity.RecoveryQuery) (identity.CommandResult, error) {
		asked = q
		return expected, nil
	}
	out, err := link.Recover(context.Background(), original)
	want := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID, LinkMode: binding.LinkMode}
	if asked != want {
		t.Fatal("link start recovery did not query the initiating user's command", asked)
	}
	if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || !out.Replayed {
		t.Fatal("the committed link start was not recovered", err)
	}
	noPreAuthDelivery(t, out)
}

// The anonymous One Tap start's recovery query is unchanged: the flow's own
// namespace, no user and no link mode.
func TestOneTapStartRecoveryQueryStaysAnonymous(t *testing.T) {
	_, anonymous, _, _, binding, intent, executor := oneTapLinkIssuerFixture(t)
	op := OneTapStartPreAuthOperation()
	start := binding
	start.UserID, start.ActorID, start.ActorKind = "", anonymous.config.ActorID, authorization.SubjectServiceAccount
	start.AnonymousFlowID, start.SchemaID, start.SchemaVersion = start.RecordID, op.SchemaID, op.SchemaVersion
	prepared, err := anonymous.PrepareOneTapStart(start, intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := prepared.Command()
	var asked identity.RecoveryQuery
	executor.recover = func(_ context.Context, q identity.RecoveryQuery) (identity.CommandResult, error) {
		asked = q
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	_, _ = anonymous.Recover(context.Background(), original)
	want := identity.RecoveryQuery{CommandID: start.CommandID, TenantID: start.TenantID, AnonymousFlowID: start.RecordID, ActorID: start.ActorID,
		ActorKind: authorization.SubjectServiceAccount, OperationID: start.OperationID, RecordID: start.RecordID}
	if asked != want || asked.UserID != "" || asked.LinkMode != 0 {
		t.Fatal("the anonymous start's recovery query changed", asked)
	}
}
