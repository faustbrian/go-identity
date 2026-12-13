package postgres

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
)

func firstSetCounterCommand(t *testing.T) (identity.Command, identity.FeatureCommandSpec, primitive.EncodedHash, authproof.OneTimeCode, auth.BearerCredential) {
	t.Helper()
	s, _ := protectedCommand(t, "counter-tenant").Feature()
	s.Operation = identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	hash, err := primitive.ParseEncodedHash("$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5", primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	code, err := authproof.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32))))
	c, err := identity.NewFeaturePasswordFirstSetCommand(s, hash, code, bearer)
	if err != nil {
		t.Fatal(err)
	}
	return c, s, hash, code, bearer
}

func TestProtectedPasswordFirstSetCountersPreserveOriginalTypedCustody(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	original, spec, hash, code, bearer := firstSetCounterCommand(t)
	at := time.Date(2026, 12, 13, 4, 0, 0, 123456000, time.UTC)
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "2001:db8::1"}
	mapped, plan, err := r.PrepareCommandCounters(original, subject, at)
	if err != nil {
		t.Fatal("typed first-password custody rejected", err)
	}
	h, v, b, ok := mapped.PasswordFirstSetCustody()
	wantCode, codeErr := code.CommandDigest([32]byte{7}, "identity.command.first-set")
	gotCode, gotCodeErr := v.CommandDigest([32]byte{7}, "identity.command.first-set")
	if !ok || h.String() != hash.String() || h.Algorithm() != hash.Algorithm() || codeErr != nil || gotCodeErr != nil || wantCode != gotCode || b.Token() != bearer.Token() {
		t.Fatal("original typed verifier, OTP or bearer custody changed")
	}
	metadata, ok := mapped.PasswordFirstSetFeature()
	if !ok || metadata.Binding != spec.Binding || metadata.Operation != spec.Operation || len(metadata.Fields) != len(spec.Fields)+4 {
		t.Fatal("original first-set descriptor or binding changed")
	}
	if !reflect.DeepEqual(metadata.Fields[:len(spec.Fields)], spec.Fields) {
		t.Fatal("original first-set fields changed")
	}
	if _, ok := mapped.Feature(); ok {
		t.Fatal("first-set custody selected a generic borrower")
	}
	if _, ok := mapped.PasswordHashFeature(); ok {
		t.Fatal("first-set custody selected a hash-only borrower")
	}
	if _, ok := mapped.PasswordChangeFeature(); ok {
		t.Fatal("first-set custody selected a password-change borrower")
	}
	if _, ok := mapped.OneTimeCode(); ok {
		t.Fatal("first-set custody selected a standalone OTP borrower")
	}
	if _, ok := mapped.SessionToken(); ok {
		t.Fatal("first-set custody selected a standalone bearer borrower")
	}
	if err := r.ValidateCommandCounters(mapped, plan); err != nil {
		t.Fatal("typed first-password counter restoration rejected", err)
	}
	scalar, err := identity.NewFeatureCommand(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ValidateCommandCounters(scalar, plan); err == nil {
		t.Fatal("copied first-set metadata restored without joint typed custody")
	}
	restored, err := r.restoreCounter(mapped, plan)
	if err != nil || !restored.command.Bindings().PreparedAt.Equal(at) || restored.subject != subject {
		t.Fatal("original counter subject or preparation time changed", err)
	}
	native, err := r.counterPolicy.Prepare(risk.Context{Tenant: string(spec.Binding.TenantID), Operation: "identity.password.set", Attempt: string(spec.Binding.CommandID)}, subject, at)
	if err != nil {
		t.Fatal(err)
	}
	wantPlan, err := counterPlan(native.Bindings())
	if err != nil || plan != wantPlan {
		t.Fatal("existing canonical first-set counter derivation changed", err)
	}
	if err := restored.validateAt(at.Add(15 * time.Minute)); err == nil {
		t.Fatal("expired original counter evidence renewed")
	}
	if err := r.ValidateCommandCounters(original, plan); err == nil {
		t.Fatal("unprepared first-set command admitted")
	}
	if _, _, err := r.PrepareCommandCounters(mapped, subject, at); err == nil {
		t.Fatal("reserved first-set fields admitted twice")
	}
	wrong := subject
	wrong.User = "other"
	if _, _, err := r.PrepareCommandCounters(original, wrong, at); err == nil {
		t.Fatal("first-set counters accepted a different subject")
	}
	foreign := plan
	foreign.Fingerprint[0] ^= 1
	if err := r.ValidateCommandCounters(mapped, foreign); err == nil {
		t.Fatal("first-set counters accepted a foreign plan")
	}
	for _, name := range []string{"counter.network", "counter.session", "counter.key-versions"} {
		t.Run(name, func(t *testing.T) {
			changed, _ := mapped.PasswordFirstSetFeature()
			for i := range changed.Fields {
				f := &changed.Fields[i]
				if f.Name != name {
					continue
				}
				switch name {
				case "counter.network":
					f.Value.Text = "192.0.2.1"
				case "counter.session":
					f.Value.Text = "other-session"
				case "counter.key-versions":
					f.Value.Bytes[3]++
				}
			}
			altered, err := identity.NewFeaturePasswordFirstSetCommand(changed, hash, code, bearer)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ValidateCommandCounters(altered, plan); err == nil {
				t.Fatal("changed original first-set counter projection admitted")
			}
		})
	}
}

func TestProtectedPasswordFirstSetCountersRejectGenericAndLegacyCustody(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	_, spec, _, code, bearer := firstSetCounterCommand(t)
	at := time.Date(2026, 12, 13, 4, 0, 0, 123456000, time.UTC)
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "2001:db8::1"}
	for name, construct := range map[string]func(identity.FeatureCommandSpec) (identity.Command, error){
		"generic": func(s identity.FeatureCommandSpec) (identity.Command, error) { return identity.NewFeatureCommand(s) },
		"session-only": func(s identity.FeatureCommandSpec) (identity.Command, error) {
			return identity.NewFeatureSessionCommand(s, bearer)
		},
		"otp-only": func(s identity.FeatureCommandSpec) (identity.Command, error) {
			return identity.NewFeatureOneTimeCodeCommand(s, code)
		},
	} {
		t.Run(name, func(t *testing.T) {
			command, err := construct(spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.PrepareCommandCounters(command, subject, at); err == nil {
				t.Fatal("first-set counters admitted missing joint typed custody")
			}
		})
	}
	for _, schema := range []string{"password-set", "password-change", "other-schema"} {
		t.Run(schema, func(t *testing.T) {
			legacy := spec
			legacy.Operation.SchemaID, legacy.Binding.SchemaID = schema, schema
			command, err := identity.NewFeatureCommand(legacy)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.PrepareCommandCounters(command, subject, at); err == nil {
				t.Fatal("scalar first-set schema selected protected counters")
			}
		})
	}
}
