package risk

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestPasskeyCaptchaBridgeAuthenticatesOriginalUseAndExactVerifiedCommand(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil || bridge.Validate(f.command, f.now) != nil {
		t.Fatal("original anonymous CAPTCHA could not bind verified self-user command", err)
	}
	p := bridge.Prepared()
	use := f.use.Prepared()
	if p.Use.Signature != use.Signature || p.Use.Original.Signature != use.Original.Signature || p.Use.IssuedAt != use.IssuedAt || p.Use.CheckedAt != use.CheckedAt || p.Use.ExpiresAt != use.ExpiresAt {
		t.Fatal("bridge changed original CAPTCHA custody or validity")
	}
	m, err := f.assertion.Mutation()
	if err != nil || p.Context != m.Context || p.CeremonyContext != m.Ceremony.Intent.Context || p.UserID != m.Before.UserID || p.CeremonyID != m.Ceremony.ID || p.RPID != m.Ceremony.Intent.RPID || p.RPVersion != m.Ceremony.Intent.RPVersion || p.ResponseDigest != m.ResponseDigest || p.BeforeVersion != m.Before.Version || p.AfterVersion != m.After.Version {
		t.Fatal("bridge discarded original verified protocol scope", err)
	}
	if p.FinalBinding.ActorKind != authorization.SubjectUser || string(p.FinalBinding.ActorID) != string(p.UserID) || p.Signature == ([32]byte{}) || p.Signature == p.Use.Signature {
		t.Fatal("bridge did not separately authenticate the self-user transition")
	}
	repeated, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil || repeated.Prepared().Signature != p.Signature {
		t.Fatal("same verified facts did not yield deterministic bridge", err)
	}
	restored, err := f.key.RestorePasskeySigninCaptchaBridge(p)
	if err != nil || restored.Validate(f.command, f.now) != nil || restored.Prepared().Signature != p.Signature {
		t.Fatal("authenticated original bridge did not restore", err)
	}
	for _, now := range []time.Time{f.now.Add(-time.Nanosecond), p.Use.ExpiresAt, p.Use.ExpiresAt.Add(time.Microsecond), f.now.Add(time.Nanosecond), f.now.In(time.FixedZone("nonprimary", 3600))} {
		if restored.Validate(f.command, now) == nil {
			t.Fatal("historical or nonprimary time admitted use")
		}
	}
	if restored.MatchCommand(f.command) != nil {
		t.Fatal("authenticated historical association was rejected")
	}
	if _, err := f.key.RestorePasskeySigninCaptchaBridge(p); err != nil {
		t.Fatal("historical custody restoration incorrectly requires fresh issuance", err)
	}
}

func TestPasskeyCaptchaBridgeRejectsMissingCustodyAndForeignOriginalScope(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	for _, scenario := range []string{"zero-custody", "zero-use", "zero-flow", "zero-assertion", "unselected", "configuration", "tenant", "anonymous-flow", "preauth", "challenge", "response", "purpose", "subject"} {
		t.Run(scenario, func(t *testing.T) {
			custody, use, flow, assertion := f.custody, f.use, f.flow, f.assertion
			input, _ := flow.Bindings()
			switch scenario {
			case "zero-custody":
				custody = CaptchaEvidenceCustody{}
			case "zero-use":
				use = CaptchaEvidenceUse{}
			case "zero-flow":
				flow = FlowContext{}
			case "zero-assertion":
				assertion = webauthn.AssertionTransition{}
			case "unselected", "configuration":
				config := f.config
				if scenario == "unselected" {
					state := *config.Replay.state.config.Policy.state
					state.passkeySigninCaptcha = false
					replay := config.Replay.state.config
					replay.Policy = Policy{state: &state}
					config.Replay, _ = NewCaptchaReplayPolicy(replay)
				} else {
					config.Tier = "foreign"
				}
				var err error
				custody, err = NewCaptchaEvidenceCustody(config)
				if err != nil {
					t.Fatal(err)
				}
			case "tenant":
				input.Tenant = "foreign"
			case "anonymous-flow":
				input.AnonymousFlow = "foreign"
			case "preauth":
				input.PreAuthTransaction = "foreign"
			case "challenge":
				input.ChallengeID = "foreign"
			case "response":
				input.RequestFingerprint = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
			case "purpose":
				input.Operation = "identity.passkey.signin-options"
			case "subject":
				input.Subject, input.AnonymousFlow = "user", ""
			}
			if scenario != "zero-flow" {
				var err error
				flow, err = NewFlowContext(input)
				if err != nil {
					t.Fatal(err)
				}
			}
			bridge, err := custody.BindPasskeySigninCaptcha(use, flow, f.command, assertion)
			if !errors.Is(err, ErrInvalidEvidenceExecution) || bridge.Prepared().Signature != ([32]byte{}) {
				t.Fatal("missing or foreign original custody acquired bridge", err)
			}
		})
	}
}

func TestPasskeyCaptchaBridgeRejectsForeignNativeCommand(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"zero", "command", "tenant", "user", "actor", "service-actor", "anonymous", "options", "registration", "security-key", "owner", "schema", "record", "policy", "correlation", "assertion", "missing-assertion", "new-field", "captcha", "captcha-existing", "bridge-existing"} {
		t.Run(scenario, func(t *testing.T) {
			spec, _ := f.command.Feature()
			switch scenario {
			case "zero":
			case "command":
				spec.Binding.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "tenant":
				spec.Binding.TenantID = "foreign"
			case "user":
				spec.Binding.UserID = "other"
			case "actor":
				spec.Binding.ActorID = "other"
			case "service-actor":
				spec.Binding.ActorKind = authorization.SubjectServiceAccount
			case "anonymous":
				spec.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
				spec.Binding.UserID, spec.Binding.AnonymousFlowID = "", "flow"
			case "options", "registration", "security-key":
				switch scenario {
				case "options":
					spec.Operation.OperationID = "identity.passkey.signin-options"
				case "registration":
					spec.Operation.OperationID = "identity.passkey.register-verify"
				case "security-key":
					spec.Operation.OperationID = "identity.mfa.security-key-assert-verify"
				}
				spec.Binding.OperationID = spec.Operation.OperationID
			case "owner":
				spec.Operation.Owner = "foreign"
			case "schema":
				spec.Binding.SchemaID, spec.Operation.SchemaID = "foreign", "foreign"
			case "record":
				spec.Binding.RecordID = "foreign"
			case "policy":
				spec.Binding.PolicyVersion++
			case "correlation":
				spec.Binding.CorrelationID = "foreign"
			case "assertion":
				spec.Fields[0].Value.Bytes[0] ^= 1
			case "missing-assertion":
				spec.Fields = nil
			case "new-field":
				spec.Fields = append(spec.Fields, identity.FeatureField{Name: "passkey.changed", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
			case "captcha", "captcha-existing", "bridge-existing":
				name := "captcha"
				if scenario == "captcha-existing" {
					name = "captcha.unrelated"
				} else if scenario == "bridge-existing" {
					name = "captcha.passkey-bridge"
				}
				spec.Fields = append(spec.Fields, identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}})
			}
			command := identity.Command{}
			if scenario != "zero" {
				var err error
				command, err = identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal("fixture command malformed", err)
				}
			}
			if bridge.Validate(command, f.now) == nil {
				t.Fatal("restored bridge admitted foreign final command")
			}
			if bridge.MatchCommand(command) == nil {
				t.Fatal("historical association admitted foreign final command")
			}
			if scenario != "new-field" && scenario != "policy" {
				if _, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, command, f.assertion); !errors.Is(err, ErrInvalidEvidenceExecution) {
					t.Fatal("foreign native command acquired bridge", err)
				}
			}
		})
	}
}

func TestPasskeyCaptchaBridgeRejectsAuthenticatedButUnrelatedCaptchaUse(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	for _, scenario := range []string{"consumer-command", "consumer-actor", "tenant", "anonymous-flow", "preauth-subject", "challenge", "response", "purpose", "authenticated"} {
		t.Run(scenario, func(t *testing.T) {
			input, _ := f.flow.Bindings()
			command, actor := string(f.use.Prepared().ConsumerCommandID), f.use.Prepared().ConsumerActor
			switch scenario {
			case "consumer-command":
				command = "BAQEBAQEBAQEBAQEBAQEBA"
			case "consumer-actor":
				actor = "other-service"
			case "tenant":
				input.Tenant = "foreign"
			case "anonymous-flow":
				input.AnonymousFlow = "foreign"
			case "preauth-subject":
				input.Subject, input.AnonymousFlow = "user", ""
			case "challenge":
				input.ChallengeID = "foreign"
			case "response":
				input.RequestFingerprint = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
			case "purpose":
				input.Operation = "identity.passkey.signin-options"
			case "authenticated":
				input.Kind, input.Subject, input.AnonymousFlow, input.PreAuthTransaction, input.Session = FlowAuthenticated, "user", "", "", "session"
			}
			flow, err := NewFlowContext(input)
			if err != nil {
				t.Fatal(err)
			}
			use := issuePasskeyCaptchaBridgeUse(t, f.config, flow, command, actor)
			if _, err := f.custody.BindPasskeySigninCaptcha(use, flow, f.command, f.assertion); !errors.Is(err, ErrInvalidEvidenceExecution) {
				t.Fatal("authentic but unrelated original CAPTCHA acquired bridge", err)
			}
		})
	}
}

func TestPasskeyCaptchaBridgePreservesOriginalKeysAndUnroundedCheckedTime(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	newKey, err := NewEvidenceKey(2, bytes.Repeat([]byte{0x47}, 32), bytes.Repeat([]byte{0x48}, 32))
	if err != nil {
		t.Fatal(err)
	}
	rotatedConfig := f.config
	rotatedConfig.Keys = append([]EvidenceKey{newKey}, rotatedConfig.Keys...)
	rotated, err := NewCaptchaEvidenceCustody(rotatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	original, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := rotated.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil || bridge.Prepared().Signature != original.Prepared().Signature || bridge.Prepared().Use.Original.Binding.KeyVersion != f.key.version {
		t.Fatal("retained-key rotation rewrote original custody", err)
	}
	if _, err := newKey.RestorePasskeySigninCaptchaBridge(bridge.Prepared()); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("new key restored old bridge", err)
	}
	config := f.config
	checked := f.now.Add(time.Nanosecond)
	config.Clock = func() time.Time { return checked }
	use := issuePasskeyCaptchaBridgeUse(t, config, f.flow, f.use.Prepared().ConsumerCommandID, f.use.Prepared().ConsumerActor)
	bridge, err = f.custody.BindPasskeySigninCaptcha(use, f.flow, f.command, f.assertion)
	if err != nil || bridge.Prepared().Use.CheckedAt != checked {
		t.Fatal("bridge rounded original checked time", err)
	}
	if bridge.Validate(f.command, f.now.Add(-identity.MaximumStampLead)) == nil || bridge.Validate(f.command, f.now.Add(time.Microsecond-identity.MaximumStampLead)) != nil || bridge.Validate(f.command, f.now) != nil {
		t.Fatal("native time rounded away original exclusive validity")
	}
}

func TestPasskeyCaptchaBridgeRestorationRejectsTamperingAndForeignKeys(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*PreparedPasskeySigninCaptchaBridge){
		func(p *PreparedPasskeySigninCaptchaBridge) { p.Use.Signature[0] ^= 1 },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.Use.ExpiresAt = p.Use.ExpiresAt.Add(time.Microsecond) },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.Use.ConsumerActor = "foreign" },
		func(p *PreparedPasskeySigninCaptchaBridge) {
			p.Use.Original.Binding.Replay.Keys[0].Fingerprint = strings.Repeat("A", 43)
		},
		func(p *PreparedPasskeySigninCaptchaBridge) { p.FinalBinding.PolicyVersion++ },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.FinalBinding.UserID = "foreign" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.Context.ActorID = "foreign" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.CeremonyContext.AnonymousFlowID = "foreign" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.CeremonyID = "foreign" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.RPID = "foreign.example" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.RPVersion++ },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.CeremonyVersion++ },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.Origin = "https://foreign.example" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.UserID = "foreign" },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.BeforeVersion++ },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.AfterVersion++ },
		func(p *PreparedPasskeySigninCaptchaBridge) {
			p.CeremonyExpiresAt = p.CeremonyExpiresAt.Add(time.Microsecond)
		},
		func(p *PreparedPasskeySigninCaptchaBridge) { p.ResponseDigest[0] ^= 1 },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.AssertionDigest[0] ^= 1 },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.CommandDigest[0] ^= 1 },
		func(p *PreparedPasskeySigninCaptchaBridge) { p.Signature[0] ^= 1 },
	} {
		p := bridge.Prepared()
		mutate(&p)
		if _, err := f.key.RestorePasskeySigninCaptchaBridge(p); !errors.Is(err, ErrInvalidEvidenceExecution) {
			t.Fatal("tampered retained bridge restored", err)
		}
	}
	for _, input := range []struct {
		version         uint32
		signing, digest byte
	}{{1, 0x45, 0x42}, {1, 0x41, 0x46}, {2, 0x41, 0x42}} {
		key, err := NewEvidenceKey(input.version, bytes.Repeat([]byte{input.signing}, 32), bytes.Repeat([]byte{input.digest}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := key.RestorePasskeySigninCaptchaBridge(bridge.Prepared()); !errors.Is(err, ErrInvalidEvidenceExecution) {
			t.Fatal("foreign retained key restored bridge", err)
		}
	}
	p := bridge.Prepared()
	p.Use.Original.Binding.Replay.Keys[0].Fingerprint = "changed"
	if bridge.Validate(f.command, f.now) != nil || bridge.Prepared().Use.Original.Binding.Replay.Keys[0].Fingerprint == "changed" {
		t.Fatal("returned projection mutated opaque bridge")
	}
	for _, value := range []any{bridge, bridge.Prepared()} {
		if !strings.Contains(fmt.Sprintf("%#v", value), "redacted") {
			t.Fatal("bridge formatting exposed retained custody")
		}
		if _, err := json.Marshal(value); !errors.Is(err, ErrSensitiveSerialization) {
			t.Fatal("bridge allowed automatic serialization", err)
		}
	}
}

func TestPasskeyCaptchaBridgeRequiresOriginalCeremonyDeadline(t *testing.T) {
	f := passkeyCaptchaBridgeFixtureWithCeremonyAge(t, 4*time.Minute)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	p := bridge.Prepared()
	if !p.CeremonyExpiresAt.Before(p.Use.ExpiresAt) {
		t.Fatal("fixture did not preserve the earlier original ceremony deadline")
	}
	if bridge.Validate(f.command, p.CeremonyExpiresAt.Add(-time.Microsecond)) != nil || bridge.Validate(f.command, p.CeremonyExpiresAt) == nil {
		t.Fatal("bridge renewed the original ceremony validity")
	}
	if bridge.MatchCommand(f.command) != nil {
		t.Fatal("ceremony expiry discarded authenticated historical association")
	}
}

func TestPasskeyCaptchaBridgeLiveRecheckRequiresCurrentSelectedCustody(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	original := bridge.Prepared()
	if err := f.custody.RecheckPasskeySigninCaptchaBridge(bridge, f.command, f.now); err != nil {
		t.Fatal("current selected original custody rejected live bridge", err)
	}
	for _, scenario := range []string{"off", "configuration", "zero-custody", "zero-bridge", "foreign-command", "expired", "before-checked", "nonprimary"} {
		t.Run(scenario, func(t *testing.T) {
			current, input, command, now := f.custody, bridge, f.command, f.now
			if scenario == "off" || scenario == "configuration" {
				config := f.config
				if scenario == "off" {
					state := *config.Replay.state.config.Policy.state
					state.passkeySigninCaptcha = false
					replay := config.Replay.state.config
					replay.Policy = Policy{state: &state}
					config.Replay, err = NewCaptchaReplayPolicy(replay)
				} else {
					config.Tier = "foreign"
				}
				if err != nil {
					t.Fatal(err)
				}
				current, err = NewCaptchaEvidenceCustody(config)
				if err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "zero-custody":
				current = CaptchaEvidenceCustody{}
			case "zero-bridge":
				input = PasskeySigninCaptchaBridge{}
			case "foreign-command":
				command = identity.Command{}
			case "expired":
				now = original.Use.ExpiresAt
			case "before-checked":
				now = original.Use.CheckedAt.Add(-identity.MaximumStampLead - time.Microsecond)
			case "nonprimary":
				now = now.Add(time.Nanosecond)
			}
			if err := current.RecheckPasskeySigninCaptchaBridge(input, command, now); !errors.Is(err, ErrInvalidEvidenceExecution) {
				t.Fatal("live bridge recheck admitted foreign, disabled or stale custody", err)
			}
			if scenario == "off" || scenario == "configuration" || scenario == "expired" {
				historical, err := f.key.RestorePasskeySigninCaptchaBridge(original)
				if err != nil || historical.MatchCommand(f.command) != nil {
					t.Fatal("live policy or time invalidated authenticated historical association", err)
				}
			}
		})
	}
	unchanged := bridge.Prepared()
	if unchanged.Signature != original.Signature || unchanged.Use.Signature != original.Use.Signature || unchanged.Use.CheckedAt != original.Use.CheckedAt || unchanged.Use.ExpiresAt != original.Use.ExpiresAt {
		t.Fatal("live recheck changed original signed custody or validity")
	}
}

type passkeyCaptchaBridgeFixture struct {
	now       time.Time
	key       EvidenceKey
	config    CaptchaEvidenceIssuerConfig
	custody   CaptchaEvidenceCustody
	use       CaptchaEvidenceUse
	flow      FlowContext
	command   identity.Command
	assertion webauthn.AssertionTransition
}

func issuePasskeyCaptchaBridgeUse(t *testing.T, config CaptchaEvidenceIssuerConfig, flow FlowContext, consumer, actor string) CaptchaEvidenceUse {
	t.Helper()
	checkedClock := config.Clock
	issuedAt := checkedClock().UTC().Truncate(time.Microsecond)
	config.Clock = func() time.Time { return issuedAt }
	var issued CaptchaEvidenceIssue
	var record CaptchaEvidenceRecord
	config.Executor = captchaExecutor{resolve: captchaMissing, execute: func(_ context.Context, issue CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
		issued = issue
		var err error
		record, err = issue.Materialize(config.Clock().UTC().Truncate(time.Microsecond))
		if err != nil {
			return CaptchaEvidenceExecution{}, err
		}
		return NewCaptchaEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
	}}
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Flow: flow}, []byte("provider-token"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := issuer.Issue(t.Context(), intent, []byte("provider-token")); err != nil || result.Outcome != EvidenceCommitted {
		t.Fatal("CAPTCHA fixture did not issue", err)
	}
	config.Clock = checkedClock
	issuer, err = NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	use, err := issuer.PrecheckUse(t.Context(), issued, CaptchaEvidenceUseRequest{CommandID: consumer, Actor: actor, Flow: flow, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	return use
}

func newPasskeyCaptchaBridgeFixture(t *testing.T) passkeyCaptchaBridgeFixture {
	t.Helper()
	return passkeyCaptchaBridgeFixtureWithCeremonyAge(t, 0)
}

func passkeyCaptchaBridgeFixtureWithCeremonyAge(t *testing.T, age time.Duration) passkeyCaptchaBridgeFixture {
	t.Helper()
	return passkeyCaptchaBridgeFixtureWithCeremonyAt(t, testContext().Now.Add(-age))
}

// passkeyCaptchaBridgeFixtureWithCeremonyAt creates the ceremony at the
// primary time ceremonyAt; everything else uses the fixture's own time.
func passkeyCaptchaBridgeFixtureWithCeremonyAt(t *testing.T, ceremonyAt time.Time) passkeyCaptchaBridgeFixture {
	t.Helper()
	now := testContext().Now
	store := &passkeyCaptchaVerifierStore{now: ceremonyAt}
	challengeKey, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	service, err := webauthn.NewDiscoverable(webauthn.Config{TenantID: "tenant", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Example", Origins: []string{"https://example.com"}, Version: 1}, Algorithms: []webauthn.Algorithm{webauthn.EdDSA}, ChallengeKey: challengeKey, MaximumDuration: time.Second}, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	creation := webauthn.CeremonyContext{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", AnonymousFlowID: "flow", ActorID: "signin-service", CorrelationID: "creation"}
	options, err := service.BeginDiscoverableAssertion(t.Context(), webauthn.BeginDiscoverableAssertionRequest{Context: creation, Origin: "https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var challenge string
	if err := options.TransferJSON(t.Context(), func(_ context.Context, wire []byte) error {
		var value struct{ PublicKey struct{ Challenge string } }
		if err := json.Unmarshal(wire, &value); err != nil {
			return err
		}
		challenge = value.PublicKey.Challenge
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	store.credential = webauthn.Credential{TenantID: "tenant", UserID: "user", RPID: "example.com", ID: []byte("credential"), UserHandle: bytes.Repeat([]byte{13}, 32), PublicKey: append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, public...), Algorithm: -8, Version: 1}
	client, err := json.Marshal(struct{ Type, Challenge, Origin string }{Type: "webauthn.get", Challenge: challenge, Origin: "https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	rpDigest, clientDigest := sha256.Sum256([]byte("example.com")), sha256.Sum256(client)
	authData := append(bytes.Clone(rpDigest[:]), 0x05, 0, 0, 0, 1)
	signature := ed25519.Sign(private, append(bytes.Clone(authData), clientDigest[:]...))
	response, err := json.Marshal(map[string]any{"id": base64.RawURLEncoding.EncodeToString(store.credential.ID), "rawId": base64.RawURLEncoding.EncodeToString(store.credential.ID), "type": "public-key", "response": map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(client), "authenticatorData": base64.RawURLEncoding.EncodeToString(authData), "signature": base64.RawURLEncoding.EncodeToString(signature), "userHandle": base64.RawURLEncoding.EncodeToString(store.credential.UserHandle)}})
	if err != nil {
		t.Fatal(err)
	}
	verify := creation
	verify.CommandID, verify.CorrelationID = "AwMDAwMDAwMDAwMDAwMDAw", "verification"
	// The seam captures a real verifier-issued transition without claiming a
	// durable effect or a successful authentication in this unit fixture.
	_, _ = service.VerifyDiscoverableAssertion(t.Context(), webauthn.VerifyDiscoverableAssertionRequest{Context: verify, CeremonyID: store.ceremony.ID, Origin: "https://example.com", Response: response, ExpectedVersion: 1})
	mutation, err := store.assertion.Mutation()
	if err != nil {
		t.Fatal("real protocol verifier did not issue assertion transition", err)
	}
	input := captchaFlowInput()
	input.Operation, input.AnonymousFlow, input.ChallengeID = "identity.passkey.signin-verify", "flow", store.ceremony.ID
	input.RequestFingerprint = base64.RawURLEncoding.EncodeToString(mutation.ResponseDigest[:])
	flow, err := NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	var issued CaptchaEvidenceIssue
	var record CaptchaEvidenceRecord
	executor := captchaExecutor{resolve: captchaMissing, execute: func(_ context.Context, issue CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
		issued = issue
		var err error
		record, err = issue.Materialize(now)
		if err != nil {
			return CaptchaEvidenceExecution{}, err
		}
		return NewCaptchaEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
	}}
	config := captchaIssuerConfig(t, &now, executor)
	replayConfig := config.Replay.state.config
	replayConfig.Policy, err = replayConfig.Policy.WithPasskeySigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	config.Replay, err = NewCaptchaReplayPolicy(replayConfig)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Flow: flow}, []byte("provider-token"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := issuer.Issue(t.Context(), intent, []byte("provider-token")); err != nil || result.Outcome != EvidenceCommitted {
		t.Fatal("CAPTCHA fixture did not issue", err)
	}
	now = now.Add(time.Microsecond)
	use, err := issuer.PrecheckUse(t.Context(), issued, CaptchaEvidenceUseRequest{CommandID: string(verify.CommandID), Actor: string(verify.ActorID), Flow: flow, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := NewCaptchaEvidenceCustody(config)
	if err != nil {
		t.Fatal(err)
	}
	// A mutation whose ceremony expiry JSON cannot encode has no digest; the
	// command then carries a placeholder the bridge never reaches.
	assertionDigest := sha256.Sum256([]byte("unencodable assertion mutation"))
	if wire, err := json.Marshal(mutation); err == nil {
		assertionDigest = sha256.Sum256(wire)
	} else if ceremonyAt.Year() < 9999 {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.signin-verify", SchemaID: "identity.passkey.signin-verify.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	binding := identity.CommandBinding{CommandID: verify.CommandID, TenantID: verify.TenantID, UserID: mutation.Before.UserID, ActorID: identity.ActorID(mutation.Before.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(verify.CommandID), PolicyID: "signin", PolicyVersion: 1, CorrelationID: verify.CorrelationID}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{{Name: "webauthn.assertion.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: assertionDigest[:]}}}})
	if err != nil {
		t.Fatal(err)
	}
	return passkeyCaptchaBridgeFixture{now: now, key: config.Keys[0], config: config, custody: custody, use: use, flow: flow, command: command, assertion: store.assertion}
}

// This protocol-store double owns no database and acknowledges no assertion
// commit. It exists solely to obtain the opaque public verifier output.
type passkeyCaptchaVerifierStore struct {
	now        time.Time
	ceremony   webauthn.CeremonyRecord
	credential webauthn.Credential
	assertion  webauthn.AssertionTransition
}

func (s *passkeyCaptchaVerifierStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	record, challenge, err := input.Generate(ctx, s.now)
	s.ceremony = record
	return record, challenge, identity.CommitOutcomeCommitted, err
}
func (s *passkeyCaptchaVerifierStore) LoadCeremony(context.Context, webauthn.Lookup) (webauthn.CeremonyRecord, error) {
	return s.ceremony, nil
}
func (s *passkeyCaptchaVerifierStore) LoadCredential(context.Context, webauthn.Lookup, []byte) (webauthn.Credential, error) {
	return webauthn.Credential{}, webauthn.Denied{}
}
func (s *passkeyCaptchaVerifierStore) LoadDiscoverableCredential(context.Context, webauthn.Lookup, []byte, []byte) (webauthn.Credential, error) {
	return s.credential, nil
}
func (s *passkeyCaptchaVerifierStore) FinalizeRegistration(context.Context, webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	return webauthn.Credential{}, identity.CommitOutcomeNotCommitted, webauthn.Denied{}
}
func (s *passkeyCaptchaVerifierStore) FinalizeAssertion(_ context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	s.assertion = input
	return webauthn.Credential{}, identity.CommitOutcomeNotCommitted, nil
}
func (s *passkeyCaptchaVerifierStore) Recover(context.Context, webauthn.RecoveryRequest) (identity.CommitOutcome, error) {
	return identity.CommitOutcomeNotCommitted, nil
}
