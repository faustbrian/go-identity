package identity_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func passwordFirstSetSpec() identity.FeatureCommandSpec {
	s := featureCommandSpec()
	s.Operation = identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.RecordID = s.Operation.OperationID, s.Operation.SchemaID, "initial-password"
	s.Binding.ActorID = identity.ActorID(s.Binding.UserID)
	return s
}

func firstSetHash(t testing.TB) primitive.EncodedHash {
	t.Helper()
	h, err := primitive.ParseEncodedHash("$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5", primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func firstSetBearer(n int) auth.BearerCredential {
	return auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{17}, n)))
}

func TestPasswordFirstSetPreservesJointTypedCustodyAndScope(t *testing.T) {
	spec := passwordFirstSetSpec()
	hash := firstSetHash(t)
	code, _ := authproof.NewOneTimeCode("193847")
	bearer := firstSetBearer(32)
	c, err := identity.NewFeaturePasswordFirstSetCommand(spec, hash, code, bearer)
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.ActorID, spec.Fields[0].Name = "changed", "changed"
	meta, ok := c.PasswordFirstSetFeature()
	if !ok || meta.Binding != passwordFirstSetSpec().Binding {
		t.Fatal("original first-set scope lost")
	}
	meta.Fields[0].Name = "changed-projection"
	for i := range meta.Fields {
		if meta.Fields[i].Value.Bytes != nil {
			meta.Fields[i].Value.Bytes[0] = 99
		}
	}
	meta, _ = c.PasswordFirstSetFeature()
	if meta.Fields[0].Name == "changed-projection" {
		t.Fatal("projection aliases retained metadata")
	}
	for _, f := range meta.Fields {
		if f.Value.Bytes != nil && f.Value.Bytes[0] == 99 {
			t.Fatal("projection aliases retained bytes")
		}
	}
	gotHash, gotCode, gotBearer, ok := c.PasswordFirstSetCustody()
	wantDigest, _ := code.CommandDigest([32]byte{7}, "identity.command.first-set")
	gotDigest, err := gotCode.CommandDigest([32]byte{7}, "identity.command.first-set")
	if !ok || err != nil || gotHash.String() != hash.String() || gotHash.Algorithm() != hash.Algorithm() || gotDigest != wantDigest || gotBearer.Token() != bearer.Token() {
		t.Fatal("joint original custody changed")
	}
	assertSigninLegacyClosed(t, c)
	if _, ok := c.PasswordSigninFeature(); ok {
		t.Fatal("first-set selected signin")
	}
	if _, ok := c.PasswordResetFeature(); ok {
		t.Fatal("first-set selected reset")
	}
	if _, ok := c.PasswordSignupFeature(); ok {
		t.Fatal("first-set selected signup")
	}
	if _, ok := c.PasswordSignupInputFeature(); ok {
		t.Fatal("first-set selected signup input")
	}
	if _, ok := c.PasswordResetInputFeature(); ok {
		t.Fatal("first-set selected reset input")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				h, v, b, ok := c.PasswordFirstSetCustody()
				d, e := v.CommandDigest([32]byte{7}, "identity.command.first-set")
				if !ok || h.String() != hash.String() || b.Token() != bearer.Token() || e != nil || d != wantDigest {
					t.Error("concurrent custody changed")
				}
			}
		})
	}
	wg.Wait()
}

func TestPasswordFirstSetRejectsInvalidTransportAndOtherProfiles(t *testing.T) {
	hash, code := firstSetHash(t), authproof.OneTimeCode{}
	code, _ = authproof.NewOneTimeCode("193847")
	deny := func(s identity.FeatureCommandSpec, h primitive.EncodedHash, v authproof.OneTimeCode, b auth.BearerCredential) {
		t.Helper()
		c, err := identity.NewFeaturePasswordFirstSetCommand(s, h, v, b)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || c != (identity.Command{}) {
			t.Fatal("invalid first-set custody retained or misclassified")
		}
		gh, gc, gb, ok := c.PasswordFirstSetCustody()
		if _, e := gc.CommandDigest([32]byte{7}, "identity.command.first-set"); ok || gh.String() != "" || gb.Token() != "" || e == nil {
			t.Fatal("denial borrowed custody")
		}
	}
	for _, n := range []int{32, 64} {
		if _, e := identity.NewFeaturePasswordFirstSetCommand(passwordFirstSetSpec(), hash, code, firstSetBearer(n)); e != nil {
			t.Fatal("bearer boundary denied", e)
		}
	}
	deny(passwordFirstSetSpec(), primitive.EncodedHash{}, code, firstSetBearer(32))
	deny(passwordFirstSetSpec(), hash, authproof.OneTimeCode{}, firstSetBearer(32))
	for _, b := range []auth.BearerCredential{{}, firstSetBearer(31), firstSetBearer(65), auth.NewBearerCredential(firstSetBearer(32).Token() + "="), auth.NewBearerCredential(" " + firstSetBearer(32).Token())} {
		deny(passwordFirstSetSpec(), hash, code, b)
	}
	for _, change := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "identity/other" },
		func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID = "identity.password.change"
			s.Binding.OperationID = s.Operation.OperationID
		},
		func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID = "identity.password.signup"
			s.Binding.OperationID = s.Operation.OperationID
		},
		func(s *identity.FeatureCommandSpec) {
			s.Operation.SchemaID = "other"
			s.Binding.SchemaID = s.Operation.SchemaID
		},
		func(s *identity.FeatureCommandSpec) { s.Operation.SchemaVersion = 2; s.Binding.SchemaVersion = 2 },
		func(s *identity.FeatureCommandSpec) {
			s.Operation.RecordRequirement = identity.FeatureRecordOmitted
			s.Binding.RecordID = ""
		},
		func(s *identity.FeatureCommandSpec) {
			s.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
			s.Binding.AnonymousFlowID = "flow"
			s.Binding.UserID = ""
		},
	} {
		s := passwordFirstSetSpec()
		change(&s)
		if _, err := identity.NewFeatureCommand(s); err != nil {
			t.Fatal("invalid rejection fixture", err)
		}
		deny(s, hash, code, firstSetBearer(32))
	}
	s := passwordFirstSetSpec()
	s.Binding.TenantID = ""
	deny(s, hash, code, firstSetBearer(32))
	for _, c := range []identity.Command{{}, func() identity.Command { c, _ := identity.NewFeatureCommand(passwordFirstSetSpec()); return c }()} {
		if _, ok := c.PasswordFirstSetFeature(); ok {
			t.Fatal("legacy command selected first-set")
		}
	}
}

func TestPasswordFirstSetRedactsAllCustody(t *testing.T) {
	hash, bearer := firstSetHash(t), firstSetBearer(32)
	code, _ := authproof.NewOneTimeCode("193847")
	c, err := identity.NewFeaturePasswordFirstSetCommand(passwordFirstSetSpec(), hash, code, bearer)
	if err != nil {
		t.Fatal(err)
	}
	type wrapper struct{ command identity.Command }
	for _, value := range []any{c, &c, wrapper{c}, &wrapper{c}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%s", "%d", "%x"} {
			text := fmt.Sprintf(verb, value)
			for i, secret := range []string{hash.String(), bearer.Token(), "193847"} {
				if strings.Contains(text, secret) {
					t.Fatalf("diagnostic disclosed first-set custody item %d through %s", i, verb)
				}
			}
		}
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("command serialized")
	}
}

func FuzzPasswordFirstSetBearerTransport(f *testing.F) {
	f.Add(firstSetBearer(32).Token(), "193847")
	f.Add(firstSetBearer(64).Token(), "000000")
	f.Add("malformed", "")
	hash := firstSetHash(f)
	f.Fuzz(func(t *testing.T, wire, submission string) {
		code, _ := authproof.NewOneTimeCode(submission)
		c, err := identity.NewFeaturePasswordFirstSetCommand(passwordFirstSetSpec(), hash, code, auth.NewBearerCredential(wire))
		if err != nil {
			if c != (identity.Command{}) {
				t.Fatal("invalid transport retained command")
			}
			return
		}
		h, v, b, ok := c.PasswordFirstSetCustody()
		want, e1 := code.CommandDigest([32]byte{7}, "identity.command.first-set")
		got, e2 := v.CommandDigest([32]byte{7}, "identity.command.first-set")
		if !ok || h.String() != hash.String() || b.Token() != wire || e1 != nil || e2 != nil || got != want {
			t.Fatal("accepted transport changed custody")
		}
		raw, e := base64.RawURLEncoding.Strict().DecodeString(wire)
		defer clear(raw)
		if e != nil || len(raw) < 32 || len(raw) > 64 || base64.RawURLEncoding.EncodeToString(raw) != wire {
			t.Fatal("noncanonical bearer admitted")
		}
		assertSigninLegacyClosed(t, c)
	})
}
