package postgres

import (
	"encoding/base64"
	"math"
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

func oauthFirstPasswordCounterCommand(t *testing.T) (identity.Command, identity.FeatureCommandSpec, primitive.EncodedHash, auth.BearerCredential, authproof.ReauthenticationProof) {
	t.Helper()
	_, spec, hash, _, cookie := firstSetCounterCommand(t)
	spec.Operation = identity.OAuthFirstPasswordOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	issued := time.Date(2026, 12, 14, 4, 0, 0, 123456789, time.UTC)
	proof := authproof.ReauthenticationProof{Proof: authproof.Proof{
		ID: authproof.ProofID(strings.Repeat("o", 22)), Tenant: string(spec.Binding.TenantID), Subject: string(spec.Binding.UserID),
		Method: "oauth", Assurance: authproof.AssuranceSingleFactor, Purpose: "identity.password.set", Audience: "identity-platform",
		IssuedAt: issued, ExpiresAt: issued.Add(time.Minute),
	}, SessionID: "original-session", SessionVersion: math.MaxUint64, Action: spec.Operation.OperationID}
	command, err := identity.NewFeatureOAuthFirstPasswordCommand(spec, hash, cookie, proof)
	if err != nil {
		t.Fatal(err)
	}
	return command, spec, hash, cookie, proof
}

func TestOAuthFirstPasswordCountersPreserveOriginalJointCustody(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	original, spec, hash, cookie, proof := oauthFirstPasswordCounterCommand(t)
	at := time.Date(2026, 12, 14, 4, 0, 1, 123456000, time.UTC)
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "2001:db8::1"}
	mapped, plan, err := r.PrepareCommandCounters(original, subject, at)
	if err != nil {
		t.Fatal("OAuth first-password joint custody rejected", err)
	}
	h, b, p, ok := mapped.OAuthFirstPasswordCustody()
	if !ok || h.String() != hash.String() || h.Algorithm() != hash.Algorithm() || b.Token() != cookie.Token() || p != proof {
		t.Fatal("counter mapping changed original verifier, cookie or OAuth proof")
	}
	metadata, ok := mapped.OAuthFirstPasswordFeature()
	if !ok || metadata.Binding != spec.Binding || metadata.Operation != spec.Operation || len(metadata.Fields) != len(spec.Fields)+4 || !reflect.DeepEqual(metadata.Fields[:len(spec.Fields)], spec.Fields) {
		t.Fatal("counter mapping changed original descriptor, binding or fields")
	}
	for _, accessor := range []func() (identity.FeatureCommandSpec, bool){mapped.Feature, mapped.PasswordHashFeature, mapped.PasswordChangeFeature, mapped.PasswordFirstSetFeature, mapped.OAuthReauthenticationFeature} {
		if _, ok := accessor(); ok {
			t.Fatal("OAuth first-password mapping selected another custody variant")
		}
	}
	if _, ok := mapped.OneTimeCode(); ok {
		t.Fatal("OAuth first-password mapping fabricated standalone OTP custody")
	}
	if _, ok := mapped.SessionToken(); ok {
		t.Fatal("OAuth first-password mapping exposed standalone session custody")
	}
	if err := r.ValidateCommandCounters(mapped, plan); err != nil {
		t.Fatal("OAuth first-password counter restoration rejected", err)
	}
	restored, err := r.restoreCounter(mapped, plan)
	if err != nil || restored.subject != subject || !restored.command.Bindings().PreparedAt.Equal(at) {
		t.Fatal("counter restoration changed original subject or preparation time", err)
	}
	native, err := r.counterPolicy.Prepare(risk.Context{Tenant: string(spec.Binding.TenantID), Operation: "identity.password.set", Attempt: string(spec.Binding.CommandID)}, subject, at)
	if err != nil {
		t.Fatal(err)
	}
	wantPlan, err := counterPlan(native.Bindings())
	if err != nil || plan != wantPlan {
		t.Fatal("OAuth first-password changed existing canonical counter policy", err)
	}
	if err := restored.validateAt(at.Add(15 * time.Minute)); err == nil {
		t.Fatal("counter restoration renewed expired evidence")
	}
	if err := r.ValidateCommandCounters(original, plan); err == nil {
		t.Fatal("unprepared OAuth first-password command restored a counter plan")
	}
	if _, _, err := r.PrepareCommandCounters(mapped, subject, at); err == nil {
		t.Fatal("OAuth first-password counter fields prepared twice")
	}
	wrong := subject
	wrong.User = "other"
	if _, _, err := r.PrepareCommandCounters(original, wrong, at); err == nil {
		t.Fatal("OAuth first-password counters accepted another user")
	}
	foreign := plan
	foreign.Fingerprint[0] ^= 1
	if err := r.ValidateCommandCounters(mapped, foreign); err == nil {
		t.Fatal("OAuth first-password counters accepted another plan")
	}
	for _, name := range []string{"counter.network", "counter.session", "counter.key-versions"} {
		t.Run(name, func(t *testing.T) {
			changed, _ := mapped.OAuthFirstPasswordFeature()
			for i := range changed.Fields {
				field := &changed.Fields[i]
				if field.Name != name {
					continue
				}
				switch name {
				case "counter.network":
					field.Value.Text = "192.0.2.1"
				case "counter.session":
					field.Value.Text = "another-session"
				case "counter.key-versions":
					field.Value.Bytes[3]++
				}
			}
			altered, err := identity.NewFeatureOAuthFirstPasswordCommand(changed, hash, cookie, proof)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ValidateCommandCounters(altered, plan); err == nil {
				t.Fatal("altered original counter projection restored")
			}
		})
	}
}

func TestOAuthFirstPasswordCountersRejectWeakerCustody(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	original, spec, _, cookie, _ := oauthFirstPasswordCounterCommand(t)
	_, _, _, code, _ := firstSetCounterCommand(t)
	at := time.Date(2026, 12, 14, 4, 0, 1, 123456000, time.UTC)
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "2001:db8::1"}
	mapped, plan, err := r.PrepareCommandCounters(original, subject, at)
	if err != nil {
		t.Fatal(err)
	}
	prepared, _ := mapped.OAuthFirstPasswordFeature()
	for name, construct := range map[string]func(identity.FeatureCommandSpec) (identity.Command, error){
		"generic": identity.NewFeatureCommand,
		"session-only": func(s identity.FeatureCommandSpec) (identity.Command, error) {
			return identity.NewFeatureSessionCommand(s, cookie)
		},
		"OTP-only": func(s identity.FeatureCommandSpec) (identity.Command, error) {
			return identity.NewFeatureOneTimeCodeCommand(s, code)
		},
	} {
		t.Run(name, func(t *testing.T) {
			command, err := construct(spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.PrepareCommandCounters(command, subject, at); err == nil {
				t.Fatal("weaker custody prepared OAuth first-password counters")
			}
			command, err = construct(prepared)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ValidateCommandCounters(command, plan); err == nil {
				t.Fatal("copied metadata restored OAuth first-password counters without original joint custody")
			}
		})
	}
	legacy, _, hash, _, _ := firstSetCounterCommand(t)
	if _, ok := legacy.OAuthFirstPasswordFeature(); ok {
		t.Fatal("OTP first-password selected OAuth first-password counters")
	}
	if _, _, err := r.PrepareCommandCounters(legacy, subject, at); err != nil {
		t.Fatal("existing OTP first-password counters regressed", err)
	}
	if command, err := identity.NewFeaturePasswordFirstSetCommand(spec, hash, code, cookie); err == nil || command != (identity.Command{}) {
		t.Fatal("legacy OTP custody admitted the OAuth first-password descriptor")
	}
	if _, ok := original.OAuthReauthenticationFeature(); ok {
		t.Fatal("OAuth first-password selected callback reauthentication custody")
	}
}

func TestOAuthFirstPasswordCountersKeepCallbackReauthenticationDistinct(t *testing.T) {
	cfg := protectedConfig(t)
	var err error
	cfg.CommandCounters.Policy, err = cfg.CommandCounters.Policy.WithOAuthReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, spec, _, cookie, _ := oauthFirstPasswordCounterCommand(t)
	spec.Operation = identity.OAuthReauthenticationOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.RecordID = spec.Operation.OperationID, spec.Operation.SchemaID, string(spec.Binding.CommandID)
	at := time.Date(2026, 12, 14, 4, 0, 1, 123456000, time.UTC)
	input, err := identity.NewOAuthCallbackInput([]byte("synthetic-counter-code"), base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32))), identity.OAuthCallbackLimits{MaxCodeBytes: 64, StateBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer input.Destroy()
	original, err := identity.NewFeatureOAuthReauthenticationCommand(spec, input, cookie, oauthReauthenticationCounterProof(t, spec.Binding, at))
	if err != nil {
		t.Fatal(err)
	}
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "2001:db8::1"}
	mapped, plan, err := r.PrepareCommandCounters(original, subject, at)
	if err != nil {
		t.Fatal("existing OAuth callback counters regressed", err)
	}
	if _, ok := mapped.OAuthFirstPasswordFeature(); ok {
		t.Fatal("OAuth callback selected first-password custody")
	}
	if _, _, _, ok := mapped.OAuthFirstPasswordCustody(); ok {
		t.Fatal("OAuth callback borrowed first-password custody")
	}
	if _, ok := mapped.OAuthReauthenticationFeature(); !ok {
		t.Fatal("OAuth callback lost its original custody variant")
	}
	if err := r.ValidateCommandCounters(mapped, plan); err != nil {
		t.Fatal("existing OAuth callback counter restoration regressed", err)
	}
}
