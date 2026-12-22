package postgres

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// oneTapLinkPreAuthFixture returns a signed-in link flow for member-a and the
// user's own link callback use.
func oneTapLinkPreAuthFixture(t *testing.T) (identity.CommandBinding, session.PreAuthTransaction, session.PreAuthProviderBinding, PreAuthUse) {
	t.Helper()
	_, original, record, provider := oneTapRetirementPreAuthFixture(t)
	bound, err := record.ProviderBindings()
	if err != nil {
		t.Fatal(err)
	}
	const user identity.UserID = "member-a"
	flow := bound.Transaction.Binding.ID
	bound.Transaction.Binding.Intent.InitiatingSubject = session.OneTapLinkSubjectCommitment(original.TenantID, user, flow)
	link, err := session.NewProviderPreAuthTransaction(bound)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.OneTapLinkStartOperation()
	start := original
	start.OperationID, start.SchemaID, start.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	start.AnonymousFlowID, start.ActorKind, start.ActorID, start.UserID = "", authorization.SubjectUser, identity.ActorID(user), user
	callbackID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	cb := kernel.OneTapLinkCallbackOperation()
	callback := start
	callback.CommandID, callback.OperationID, callback.SchemaID, callback.SchemaVersion, callback.CorrelationID = callbackID, cb.OperationID, cb.SchemaID, cb.SchemaVersion, string(start.CommandID)
	return start, link, provider, PreAuthUse{Command: callback, Fingerprint: [32]byte{31}, Generation: 1}
}

func TestOneTapLinkPreAuthBindsOnlyItsOwnUser(t *testing.T) {
	start, link, provider, use := oneTapLinkPreAuthFixture(t)
	bound, err := link.ProviderBindings()
	if err != nil || !validOneTapLinkStartRecord(bound.Transaction, provider.Mode) || validOneTapStartRecord(bound.Transaction, provider.Mode) {
		t.Fatal("link and anonymous start records admit each other", err)
	}
	if !validOneTapLinkPreAuthUse(use, bound.Transaction) || validOneTapPreAuthUse(use, bound.Transaction) {
		t.Fatal("link callback use is not exactly the link profile")
	}
	for name, alter := range map[string]func(*PreAuthUse){
		"other user":       func(u *PreAuthUse) { u.Command.UserID, u.Command.ActorID = "member-b", "member-b" },
		"service actor":    func(u *PreAuthUse) { u.Command.ActorKind = authorization.SubjectServiceAccount },
		"other flow":       func(u *PreAuthUse) { u.Command.RecordID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"anonymous schema": func(u *PreAuthUse) { u.Command.SchemaID = kernel.OneTapCallbackOperation().SchemaID },
		"no fingerprint":   func(u *PreAuthUse) { u.Fingerprint = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := use
			alter(&candidate)
			if validOneTapLinkPreAuthUse(candidate, bound.Transaction) {
				t.Fatal("link flow admitted another user's or a foreign callback")
			}
		})
	}
	if _, err := OneTapLinkStartPreAuthField(link); err != nil {
		t.Fatal("link field rejected its own flow", err)
	}
	_, _, anonymous, _ := oneTapRetirementPreAuthFixture(t)
	if _, err := OneTapLinkStartPreAuthField(anonymous); err == nil {
		t.Fatal("anonymous flow produced a link field")
	}
	if _, err := AssertionOneTapStartPreAuthField(link); err == nil {
		t.Fatal("link flow produced an anonymous start field")
	}
	if err := StageOneTapLinkStartPreAuth(t.Context(), kernel.Work{}, nil, identity.Command{}, Config{}, link, provider); err == nil {
		t.Fatal("structural Work staged a link flow")
	}
	if !isOneTapLinkStartPreAuthScope(start, kernel.FeatureRegistration{Operation: kernel.OneTapLinkStartOperation()}, kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}) {
		t.Fatal("the user's own link start scope is invalid")
	}
	if result, err := RecoverOneTapLinkStartPreAuth(t.Context(), kernel.RecoveryWork{}, nil, Config{}); err == nil || result != kernel.RecoveryUnknown {
		t.Fatal("empty recovery Work disclosed link flow state")
	}
	if isOneTapStartPreAuthScope(start, kernel.FeatureRegistration{Operation: kernel.OneTapLinkStartOperation()}, kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}) {
		t.Fatal("the anonymous start's recovery scope admitted a link start")
	}
	_, anonymousStart, _, _ := oneTapRetirementPreAuthFixture(t)
	issued := kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}
	for _, op := range []identity.FeatureOperation{kernel.OneTapStartOperation(), kernel.OneTapLinkStartOperation()} {
		if isOneTapLinkStartPreAuthScope(anonymousStart, kernel.FeatureRegistration{Operation: op}, issued) {
			t.Fatal("the link start scope admitted an anonymous start binding", op.SchemaID)
		}
	}
	encoded, err := encodePreAuth(link)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodePreAuth(encoded)
	again, _ := restored.ProviderBindings()
	if err != nil || again.Transaction.Binding.Intent.InitiatingSubject != bound.Transaction.Binding.Intent.InitiatingSubject {
		t.Fatal("storage lost the initiating subject", err)
	}
	anonymousEncoded, err := encodePreAuth(anonymous)
	if err != nil || bytesContain(anonymousEncoded, "InitiatingSubject") {
		t.Fatal("anonymous record bytes changed", err)
	}
}

func bytesContain(b []byte, s string) bool {
	for i := 0; i+len(s) <= len(b); i++ {
		if string(b[i:i+len(s)]) == s {
			return true
		}
	}
	return false
}

// Encodings computed with the codec before InitiatingSubject existed: a record
// without a subject keeps its exact stored bytes.
func TestPreAuthEncodingsWithoutSubjectAreUnchanged(t *testing.T) {
	now := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	generic := testPreAuth(t, now)
	spec, _ := generic.Bindings()
	spec.Binding.Intent.Action, spec.Binding.Intent.CallbackURL = kernel.OneTapStartOperation().OperationID, ""
	selected := session.PreAuthProviderBinding{ProviderID: "test-issuer", ClientID: "fixture-client", ProviderVersion: 7, Mode: session.PreAuthProviderCallback}
	provider, err := session.NewProviderPreAuthTransaction(session.ProviderPreAuthTransactionSpec{Transaction: spec, Provider: selected})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"generic":  "d101141469bc52df454420a7d127255fc356eb13f675b897e935732a35879f87",
		"provider": "9744816fa3eb5c84a845056a5830f00420dd2dbf45ce12a5ffb767445958667b",
	} {
		record := generic
		if name == "provider" {
			record = provider
		}
		b, err := encodePreAuth(record)
		sum := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(sum[:]) != want {
			t.Fatal("encoding without a subject changed", name, err)
		}
	}
	spec.Binding.Intent.InitiatingSubject = session.OneTapLinkSubjectCommitment(spec.Binding.Intent.TenantID, "member-a", spec.Binding.ID)
	linked, err := session.NewProviderPreAuthTransaction(session.ProviderPreAuthTransactionSpec{Transaction: spec, Provider: selected})
	if err != nil {
		t.Fatal(err)
	}
	b, err := encodePreAuth(linked)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodePreAuth(b)
	again, _ := restored.ProviderBindings()
	if err != nil || again.Transaction.Binding.Intent.InitiatingSubject != spec.Binding.Intent.InitiatingSubject {
		t.Fatal("nonzero subject did not round-trip", err)
	}
	if _, err := mapPreAuthIssue(identity.CommandBinding{}, linked); err == nil {
		t.Fatal("the generic issuance journaled a link flow")
	}
}
