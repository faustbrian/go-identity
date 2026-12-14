package identity_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func oauthFirstPasswordSpec() identity.FeatureCommandSpec {
	s := passwordFirstSetSpec()
	s.Operation = identity.OAuthFirstPasswordOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	return s
}

func oauthFirstPasswordProof(s identity.FeatureCommandSpec) authproof.ReauthenticationProof {
	p := passwordChangeProof(s)
	p.Proof.Method, p.Proof.Purpose = "oauth", "identity.password.set"
	return p
}

func TestOAuthFirstPasswordExactOperation(t *testing.T) {
	want := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set.oauth-reauth-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	if identity.OAuthFirstPasswordOperation() != want {
		t.Fatal("OAuth first-password descriptor changed")
	}
}

func TestOAuthFirstPasswordRetainsJointCustodyAndClosesLegacyPaths(t *testing.T) {
	s := oauthFirstPasswordSpec()
	wantBinding := s.Binding
	hash, cookie, proof := firstSetHash(t), firstSetBearer(32), oauthFirstPasswordProof(s)
	originalProof := proof
	c, err := identity.NewFeatureOAuthFirstPasswordCommand(s, hash, cookie, proof)
	if err != nil {
		t.Fatal(err)
	}
	s.Binding.ActorID, s.Fields[0].Name, proof.SessionID = "changed", "changed", "changed"
	metadata, ok := c.OAuthFirstPasswordFeature()
	if !ok || metadata.Binding != wantBinding {
		t.Fatal("original self-user metadata lost")
	}
	metadata.Fields[0].Name = "projection-mutation"
	for i := range metadata.Fields {
		if metadata.Fields[i].Value.Bytes != nil {
			metadata.Fields[i].Value.Bytes[0] = 99
		}
	}
	metadata, _ = c.OAuthFirstPasswordFeature()
	if metadata.Fields[0].Name == "projection-mutation" {
		t.Fatal("metadata projection aliases original")
	}
	for _, field := range metadata.Fields {
		if field.Value.Bytes != nil && field.Value.Bytes[0] == 99 {
			t.Fatal("metadata byte projection aliases original")
		}
	}
	borrow := func() {
		h, b, p, admitted := c.OAuthFirstPasswordCustody()
		if !admitted || h.String() != hash.String() || h.Algorithm() != hash.Algorithm() || b.Token() != cookie.Token() || p != originalProof {
			t.Error("original verifier, cookie or proof changed")
		}
		p.SessionID, p.Proof.Subject = "projection-mutation", "projection-mutation"
	}
	borrow()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(borrow)
	}
	wg.Wait()
	assertSigninLegacyClosed(t, c)
	if _, ok := c.PasswordFirstSetFeature(); ok {
		t.Fatal("OAuth custody entered OTP first-password metadata")
	}
	if h, code, b, ok := c.PasswordFirstSetCustody(); ok || h.String() != "" || b.Token() != "" {
		t.Fatal("OAuth custody entered OTP first-password custody")
	} else if _, err := code.CommandDigest([32]byte{1}, "identity.command.validation"); err == nil {
		t.Fatal("OAuth command fabricated OTP custody")
	}
	for _, feature := range []func() (identity.FeatureCommandSpec, bool){c.PasswordSigninFeature, c.PasswordSignupFeature, c.PasswordSignupInputFeature, c.PasswordResetFeature, c.PasswordResetInputFeature, c.OAuthReauthenticationFeature} {
		if _, ok := feature(); ok {
			t.Fatal("OAuth first-password selected another feature")
		}
	}
}

func TestOAuthFirstPasswordRejectsDescriptorAndProofSubstitution(t *testing.T) {
	hash, cookie := firstSetHash(t), firstSetBearer(32)
	for _, test := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec, *authproof.ReauthenticationProof)
	}{
		{"other owner", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Operation.Owner = "identity/oauth"
		}},
		{"OTP schema", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Operation.SchemaID = "password-set"
			s.Binding.SchemaID = "password-set"
		}},
		{"change action", func(s *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			s.Operation.OperationID = "identity.password.change"
			s.Binding.OperationID = s.Operation.OperationID
			p.Action = s.Operation.OperationID
		}},
		{"other schema version", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Operation.SchemaVersion = 2
			s.Binding.SchemaVersion = 2
		}},
		{"record omitted", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Operation.RecordRequirement = identity.FeatureRecordOmitted
			s.Binding.RecordID = ""
		}},
		{"anonymous target", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
			s.Binding.UserID = ""
			s.Binding.AnonymousFlowID = "other-flow"
		}},
		{"missing tenant", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) { s.Binding.TenantID = "" }},
		{"other actor", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Binding.ActorID = "other-user"
		}},
		{"non-user actor", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Binding.ActorKind = authorization.SubjectServiceAccount
		}},
		{"password method", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) { p.Proof.Method = "password" }},
		{"multifactor proof", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Proof.Assurance = authproof.AssuranceMultiFactor
		}},
		{"other purpose", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Proof.Purpose = "identity.password.verify"
		}},
		{"issuer operation as purpose", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Proof.Purpose = "identity.oauth.reauthenticate"
		}},
		{"other action", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Action = "identity.password.change"
		}},
		{"other tenant", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Proof.Tenant = "other-tenant"
		}},
		{"other user", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Proof.Subject = "other-user"
		}},
		{"missing audience", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) { p.Proof.Audience = "" }},
		{"missing source session", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) { p.SessionID = "" }},
		{"missing source version", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) { p.SessionVersion = 0 }},
		{"empty lifetime", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			p.Proof.ExpiresAt = p.Proof.IssuedAt
		}},
		{"zero proof", func(_ *identity.FeatureCommandSpec, p *authproof.ReauthenticationProof) {
			*p = authproof.ReauthenticationProof{}
		}},
		{"duplicate metadata", func(s *identity.FeatureCommandSpec, _ *authproof.ReauthenticationProof) {
			s.Fields = append(s.Fields, s.Fields[0])
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := oauthFirstPasswordSpec()
			p := oauthFirstPasswordProof(s)
			test.change(&s, &p)
			assertOAuthFirstPasswordDenied(t, s, hash, cookie, p)
		})
	}
	assertOAuthFirstPasswordDenied(t, oauthFirstPasswordSpec(), primitive.EncodedHash{}, cookie, oauthFirstPasswordProof(oauthFirstPasswordSpec()))
	for _, cookie := range []auth.BearerCredential{{}, firstSetBearer(31), firstSetBearer(65), auth.NewBearerCredential(firstSetBearer(32).Token() + "="), auth.NewBearerCredential(" " + firstSetBearer(32).Token())} {
		assertOAuthFirstPasswordDenied(t, oauthFirstPasswordSpec(), hash, cookie, oauthFirstPasswordProof(oauthFirstPasswordSpec()))
	}
	for _, n := range []int{32, 64} {
		if _, err := identity.NewFeatureOAuthFirstPasswordCommand(oauthFirstPasswordSpec(), hash, firstSetBearer(n), oauthFirstPasswordProof(oauthFirstPasswordSpec())); err != nil {
			t.Fatal("canonical cookie boundary denied", err)
		}
	}
}

func assertOAuthFirstPasswordDenied(t testing.TB, s identity.FeatureCommandSpec, hash primitive.EncodedHash, cookie auth.BearerCredential, p authproof.ReauthenticationProof) {
	t.Helper()
	c, err := identity.NewFeatureOAuthFirstPasswordCommand(s, hash, cookie, p)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || c != (identity.Command{}) {
		t.Fatal("invalid OAuth first-password retained or misclassified")
	}
	if h, b, p, ok := c.OAuthFirstPasswordCustody(); ok || h.String() != "" || b.Token() != "" || p != (authproof.ReauthenticationProof{}) {
		t.Fatal("denied command retained custody")
	}
}

func TestOAuthFirstPasswordSeparatesLegacyOTPAndGenericCommands(t *testing.T) {
	code, _ := authproof.NewOneTimeCode("193847")
	legacy, err := identity.NewFeaturePasswordFirstSetCommand(passwordFirstSetSpec(), firstSetHash(t), code, firstSetBearer(32))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := identity.NewFeatureCommand(oauthFirstPasswordSpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []identity.Command{{}, legacy, plain} {
		if _, ok := c.OAuthFirstPasswordFeature(); ok {
			t.Fatal("another command selected OAuth first-password")
		}
		if h, b, p, ok := c.OAuthFirstPasswordCustody(); ok || h.String() != "" || b.Token() != "" || p != (authproof.ReauthenticationProof{}) {
			t.Fatal("another command borrowed OAuth first-password custody")
		}
	}
	if _, ok := legacy.PasswordFirstSetFeature(); !ok {
		t.Fatal("existing OTP first-password behavior changed")
	}
	if c, err := identity.NewFeaturePasswordFirstSetCommand(oauthFirstPasswordSpec(), firstSetHash(t), code, firstSetBearer(32)); err == nil || c != (identity.Command{}) {
		t.Fatal("OTP constructor accepted OAuth descriptor")
	}
}

func TestOAuthFirstPasswordRedactsJointCustody(t *testing.T) {
	s := oauthFirstPasswordSpec()
	hash, cookie, proof := firstSetHash(t), firstSetBearer(32), oauthFirstPasswordProof(s)
	c, err := identity.NewFeatureOAuthFirstPasswordCommand(s, hash, cookie, proof)
	if err != nil {
		t.Fatal(err)
	}
	type wrapper struct{ command identity.Command }
	for _, value := range []any{c, &c, wrapper{c}, &wrapper{c}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%s", "%d", "%x"} {
			formatted := fmt.Sprintf(verb, value)
			for i, secret := range []string{hash.String(), cookie.Token(), string(proof.Proof.ID), proof.SessionID} {
				if strings.Contains(formatted, secret) {
					t.Fatalf("diagnostic disclosed custody item %d through %s", i, verb)
				}
			}
		}
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("OAuth first-password command serialized")
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("command", "value", c)
	for i, secret := range []string{hash.String(), cookie.Token(), string(proof.Proof.ID), proof.SessionID} {
		if strings.Contains(logged.String(), secret) {
			t.Fatalf("structured log disclosed custody item %d", i)
		}
	}
}
