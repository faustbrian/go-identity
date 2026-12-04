package passwordpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
)

func anonymizeVerificationSpec() identity.UserAnonymizeCommandSpec {
	return identity.UserAnonymizeCommandSpec{
		Binding: identity.CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "target-a",
			ActorID: "administrator-a", ActorKind: authorization.SubjectUser,
			OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema,
			SchemaVersion: 1, PolicyID: "privacy-policy", PolicyVersion: 4, CorrelationID: "privacy-request",
		},
		ExpectedUserVersion: 1<<63 + 1, ExpectedAuthorityVersion: 1<<63 + 3,
		ExpectedPrivacyEpoch: 1<<63 + 5, ExpectedLegalHoldVersion: 7,
		RetentionPolicyVersion: 9, Reason: "privacy-request", ConsumerManifestSHA256: [32]byte{1},
	}
}

func anonymizeVerificationCommand(t *testing.T, spec identity.UserAnonymizeCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatalf("construct structural anonymization intent: %v", err)
	}
	return command
}

// These tests cover deterministic signed-audience framing, not authenticated
// password comparison, target authority or actual proof issuance.
func TestUserAnonymizeReauthenticationAudienceBindsTypedIntent(t *testing.T) {
	spec := anonymizeVerificationSpec()
	original, err := newUserAnonymizeVerification(anonymizeVerificationCommand(t, spec), "privacy-backend")
	if err != nil {
		t.Fatal(err)
	}
	if original.digest == ([32]byte{}) || !strings.HasPrefix(original.audience, "privacy-backend.") || len(original.audience) > 256 {
		t.Fatal("derived audience lost its base or bounded nonzero intent digest")
	}
	for name, change := range map[string]func(*identity.UserAnonymizeCommandSpec){
		"target":            func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "target-b" },
		"actor":             func(s *identity.UserAnonymizeCommandSpec) { s.Binding.ActorID = "administrator-b" },
		"user version":      func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedUserVersion++ },
		"authority version": func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedAuthorityVersion++ },
		"privacy epoch":     func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedPrivacyEpoch++ },
		"hold version":      func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion++ },
		"retention":         func(s *identity.UserAnonymizeCommandSpec) { s.RetentionPolicyVersion++ },
		"manifest":          func(s *identity.UserAnonymizeCommandSpec) { s.ConsumerManifestSHA256[0]++ },
		"reason":            func(s *identity.UserAnonymizeCommandSpec) { s.Reason = "another-request" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := spec
			change(&changed)
			selected, err := newUserAnonymizeVerification(anonymizeVerificationCommand(t, changed), "privacy-backend")
			if err != nil || selected.audience == original.audience {
				t.Fatal("different typed intent did not produce a different bounded signed audience")
			}
		})
	}
}

func TestUserAnonymizeReauthenticationAudienceRejectsUnboundScope(t *testing.T) {
	command := anonymizeVerificationCommand(t, anonymizeVerificationSpec())
	for _, base := range []string{"", strings.Repeat("a", 213), "privacy backend"} {
		if _, err := newUserAnonymizeVerification(command, base); err == nil {
			t.Fatal("invalid base audience admitted")
		}
	}
	selected, err := newUserAnonymizeVerification(command, strings.Repeat("a", 212))
	if err != nil || len(selected.audience) != 256 {
		t.Fatal("maximum supported base audience did not preserve the exact signed bound")
	}
	if _, err := newUserAnonymizeVerification(identity.Command{}, "privacy-backend"); err == nil {
		t.Fatal("untyped command admitted")
	}
	self := anonymizeVerificationSpec()
	self.Binding.UserID = identity.UserID(self.Binding.ActorID)
	if _, err := newUserAnonymizeVerification(anonymizeVerificationCommand(t, self), "privacy-backend"); err == nil {
		t.Fatal("self-target admitted by the administrative issuance profile")
	}
}

func TestUserAnonymizeReauthenticationRejectsGenericIssuance(t *testing.T) {
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: identity.UserAnonymizeOperation, Audience: "privacy-backend"}
	s := &ReauthenticationService{repository: &Repository{}, c: ReauthenticationConfig{
		Repository: Config{MaximumDuration: time.Second}, Targets: []ReauthenticationTarget{target},
	}}
	result, err := s.Verify(context.Background(), ReauthenticationRequest{Target: target})
	var denied identity.ForbiddenError
	if !errors.As(err, &denied) || result.Proof != (auth.ReauthenticationProof{}) {
		t.Fatal("generic verification did not deny its configured but unbound anonymization target")
	}
	for _, workflow := range []*CookieVerificationWorkflow{nil, {}} {
		result, err := workflow.VerifyUserAnonymize(context.Background(), password.CookieVerificationRequest{}, identity.Command{})
		if !errors.Is(err, password.ErrPasswordWork) || result != (password.VerificationResult{}) {
			t.Fatal("unconfigured cookie workflow returned a selected proof result")
		}
	}
}
