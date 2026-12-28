package anonymous_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	"github.com/faustbrian/go-identity/session"
)

// deletionRecovery is a deletion recovery request for the guest's own
// original delete command, with the deletion fixture's possession.
func deletionRecovery(t *testing.T) anonymous.DeletionRecoveryRequest {
	t.Helper()
	r := deletionRequest(t)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	user := identity.UserID("anonymous-guest")
	return anonymous.DeletionRecoveryRequest{
		Recovery:   identity.RecoveryQuery{CommandID: command, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: "identity.anonymous.delete", RecordID: string(user)},
		Credential: r.Credential, CSRFToken: r.CSRFToken, Origin: r.Origin, Network: r.Network, Device: r.Device,
	}
}

// TestDeletionRecoveryRequiresTheGuestsOwnDeleteCommand admits recovery only
// for the guest's own delete command with intact possession, and refuses
// every other correlation or possession defect with ErrInvalidInput.
func TestDeletionRecoveryRequiresTheGuestsOwnDeleteCommand(t *testing.T) {
	if err := deletionRecovery(t).Validate(); err != nil {
		t.Fatal("the guest's own delete recovery was refused", err)
	}
	for name, change := range map[string]func(*anonymous.DeletionRecoveryRequest){
		"malformed command":     func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.CommandID = "short" },
		"another operation":     func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.OperationID = "identity.anonymous.upgrade" },
		"empty user":            func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.UserID, r.Recovery.ActorID, r.Recovery.RecordID = "", "", "" },
		"another actor":         func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.ActorID = "administrator" },
		"service actor":         func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.ActorKind = authorization.SubjectServiceAccount },
		"another record":        func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.RecordID = "other-guest" },
		"anonymous flow scope":  func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.AnonymousFlowID = "flow" },
		"account link mode":     func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.LinkMode = identity.AccountLinkExplicit },
		"no credential":         func(r *anonymous.DeletionRecoveryRequest) { r.Credential = session.Credential{} },
		"no CSRF token":         func(r *anonymous.DeletionRecoveryRequest) { r.CSRFToken = session.CSRFToken{} },
		"empty tenant":          func(r *anonymous.DeletionRecoveryRequest) { r.Recovery.TenantID = "" },
		"non-canonical network": func(r *anonymous.DeletionRecoveryRequest) { r.Network = "192.0.2.001" },
	} {
		r := deletionRecovery(t)
		change(&r)
		if err := r.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
			t.Fatal("an invalid deletion recovery was admitted", name, err)
		}
	}
}

// TestSubjectQueryRequiresAnExactScopedSubject admits a generated subject in
// a tenant and refuses malformed subjects and tenants.
func TestSubjectQueryRequiresAnExactScopedSubject(t *testing.T) {
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	valid := anonymous.SubjectQuery{TenantID: "tenant", UserID: identity.UserID(subject)}
	if err := valid.Validate(); err != nil {
		t.Fatal("a scoped subject was refused", err)
	}
	for name, q := range map[string]anonymous.SubjectQuery{
		"malformed subject": {TenantID: "tenant", UserID: "not-a-subject"},
		"empty subject":     {TenantID: "tenant"},
		"empty tenant":      {UserID: identity.UserID(subject)},
	} {
		if err := q.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
			t.Fatal("an unscoped subject query was admitted", name, err)
		}
	}
}
