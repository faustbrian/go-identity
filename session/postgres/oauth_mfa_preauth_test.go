package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestOAuthMFAChallengePreAuthRequiresTheProtectedChallenge(t *testing.T) {
	canceled, stop := context.WithCancel(t.Context())
	stop()
	for _, ctx := range []context.Context{nil, t.Context(), canceled} {
		if err := ReserveOAuthMFAChallengePreAuth(ctx, kernel.Work{}, nil, identity.Command{}, Config{}, session.PreAuthTransaction{}); err == nil {
			t.Fatal("unowned challenge reserved a browser")
		}
		if err := FinalizeOAuthMFAChallengePreAuth(ctx, kernel.Work{}, nil, identity.Command{}, Config{}, session.PreAuthTransaction{}); err == nil {
			t.Fatal("unowned challenge consumed a browser")
		}
	}
}

func TestOAuthMFAChallengePreAuthRelationDoesNotWidenGenericConsumption(t *testing.T) {
	op := kernel.OAuthMFAChallengeOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", AnonymousFlowID: "AgICAgICAgICAgICAgICAg", ActorKind: authorization.SubjectServiceAccount, ActorID: "ingress", OperationID: op.OperationID, RecordID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyID: "oauth-policy", PolicyVersion: 4, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "correlation"}
	if err := b.ValidateFor(op); err != nil {
		t.Fatal("invalid fixture", err)
	}
	f, _ := testPreAuth(t, time.Now().UTC()).Bindings()
	f.Binding.ID = identity.PreAuthTransactionID(b.AnonymousFlowID)
	f.Binding.Intent.TenantID, f.Binding.Intent.PolicyID, f.Binding.Intent.PolicyVersion = b.TenantID, b.PolicyID, b.PolicyVersion
	f.Binding.Intent.Action, f.Binding.Intent.Purpose = "identity.oauth.callback", session.PreAuthSessionIssuance
	use := PreAuthUse{Command: b, Fingerprint: [32]byte{1}, Generation: 1}
	if !validOAuthMFAChallengePreAuthUse(use, f) || use.valid(f) {
		t.Fatal("explicit OAuth challenge relation was absent or widened generic admission")
	}
	if !(preAuthTransitionSelection{oauthMFAChallenge: true}).allows(use, f) || (preAuthTransitionSelection{}).allows(use, f) {
		t.Fatal("OAuth challenge selection does not choose its relation")
	}
	for name, mutate := range map[string]func(*PreAuthUse, *session.PreAuthTransactionSpec){
		"callback command": func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) {
			u.Command.OperationID = "identity.oauth.callback"
		},
		"selected user":   func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) { u.Command.UserID = "user-a" },
		"other tenant":    func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) { u.Command.TenantID = "tenant-b" },
		"other policy":    func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) { u.Command.PolicyVersion++ },
		"other policy id": func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) { u.Command.PolicyID = "other" },
		"other browser": func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) {
			u.Command.AnonymousFlowID = "BAQEBAQEBAQEBAQEBAQEBA"
		},
		"no generation":  func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) { u.Generation = 0 },
		"no fingerprint": func(u *PreAuthUse, _ *session.PreAuthTransactionSpec) { u.Fingerprint = [32]byte{} },
		"password flow": func(_ *PreAuthUse, f *session.PreAuthTransactionSpec) {
			f.Binding.Intent.Action = "identity.password.signin"
		},
		"recovery flow": func(_ *PreAuthUse, f *session.PreAuthTransactionSpec) {
			f.Binding.Intent.Purpose = session.PreAuthPhonePasswordRecovery
		},
	} {
		candidate, flow := use, f
		mutate(&candidate, &flow)
		if validOAuthMFAChallengePreAuthUse(candidate, flow) {
			t.Fatal(name, "admitted browser consumption")
		}
	}
}
