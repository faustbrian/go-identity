package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type phoneSignupOriginalFixture struct {
	owner       *Contributor
	policy      *phone.NumberPolicy
	key         [32]byte
	binding     identity.CommandBinding
	destination otp.DestinationInput
	original    session.PreAuthTransaction
	cookie      bearer.BearerCredential
	at          time.Time
}

func phoneSignupSendOriginalFixture(t *testing.T) phoneSignupOriginalFixture {
	t.Helper()
	owner, challenge, spec, cookie, _ := phoneSignupIssuanceFixture(t)
	draft, _ := challenge.Bindings()
	bound, _ := draft.Continuation.Bindings()
	original, _ := bound.Authorization.PreAuthTransaction()
	flow, _ := original.Bindings()
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 128})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{37}
	number, err := policy.Canonicalize(context.Background(), bound.Scope.Destination.Value())
	if err != nil {
		t.Fatal(err)
	}
	flow.Binding.Intent.IdentifierBinding, err = phone.SignupIdentifierBinding(number, spec.Binding.TenantID, key[:])
	if err != nil {
		t.Fatal(err)
	}
	original = phoneSignupOriginalWithCookie(t, flow, cookie)
	templates := preparedSendTemplates("{{.code}}")
	templates[0].Channel, templates[0].Subject = delivery.ChannelSMS, ""
	deliveryOwner := issuanceDeliveryOwner(t)
	owner, err = newPreparedSendContributor(owner, deliveryOwner, preparedSendConfig{preparation: otp.SendPreparationConfig{Policy: draft.Policy, TemplateID: "otp-code", TemplateVersion: 1, LocaleChain: []string{"en"}}, provider: 1, contributors: []kernel.ContributorDescriptor{{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1}, deliveryOwner.Descriptor()}, templates: templates})
	if err != nil {
		t.Fatal(err)
	}
	return phoneSignupOriginalFixture{owner: owner, policy: policy, key: key, binding: spec.Binding, destination: bound.Scope.Destination, original: original, cookie: cookie, at: draft.IssuedAt}
}

func phoneSignupOriginalWithCookie(t *testing.T, flow session.PreAuthTransactionSpec, cookie bearer.BearerCredential) session.PreAuthTransaction {
	t.Helper()
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(flow.Cookie.KeyVersion, bytes.Repeat([]byte{0x56}, 32))
	if err != nil {
		t.Fatal(err)
	}
	flow.Cookie, err = token.PreAuthDigest(key, flow.Binding)
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewPreAuthTransaction(flow)
	if err != nil {
		t.Fatal(err)
	}
	return original
}

func TestPhoneSignupSendOriginalConservesCanonicalFlowAndRemember(t *testing.T) {
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		fixture := phoneSignupSendOriginalFixture(t)
		flow, _ := fixture.original.Bindings()
		remember, _ := flow.Binding.Intent.Remember.Bindings()
		remember.Choice = choice
		flow.Binding.Intent.Remember, _ = session.NewRememberPolicy(remember)
		fixture.original = phoneSignupOriginalWithCookie(t, flow, fixture.cookie)
		profile, err := newPhoneSignupSendProfile(fixture.owner, fixture.policy, fixture.key)
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := profile.prepareOriginal(context.Background(), fixture.binding, fixture.destination, fixture.original, fixture.cookie, fixture.at)
		if err != nil {
			t.Fatal("original canonical phone and browser cannot prepare signup", err)
		}
		state := prepared.state()
		bound, err := state.continuation.Bindings()
		if err != nil || bound.RememberPolicy != flow.Binding.Intent.Remember || state.original != fixture.original || state.issuedAt != fixture.at || state.expiresAt != fixture.at.Add(time.Minute) {
			t.Fatal("preparation changed original flow, remember or absolute timeline", err)
		}
		number, err := state.number.Record()
		if err != nil || number.E164 != fixture.destination.Value() || number.Profile != fixture.policy.Profile() || bound.Scope.SubjectID != "" || bound.Scope.ChallengeID != string(fixture.binding.CommandID) || bound.Scope.TargetID != "identity.phone.verify" {
			t.Fatal("preparation lost canonical prospective target or fabricated subject", err)
		}
		if !phoneSignupSendFlow(fixture.binding, state.continuation, state.issuedAt, state.expiresAt) {
			t.Fatal("preparation does not preserve the exact v11 send profile")
		}
		at := flow.Binding.ExpiresAt.Add(-30 * time.Second).UTC().Truncate(time.Microsecond)
		late, err := profile.prepareOriginal(context.Background(), fixture.binding, fixture.destination, fixture.original, fixture.cookie, at)
		if err != nil || !late.state().expiresAt.Equal(flow.Binding.ExpiresAt.UTC().Truncate(time.Microsecond)) {
			t.Fatal("preparation renewed original pre-auth expiry", err)
		}
	}
}

func TestPhoneSignupSendOriginalRejectsMismatchedPreAuthBeforeDependentWork(t *testing.T) {
	fixture := phoneSignupSendOriginalFixture(t)
	profile, err := newPhoneSignupSendProfile(fixture.owner, fixture.policy, fixture.key)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*phoneSignupOriginalFixture){
		"wrong cookie":               func(f *phoneSignupOriginalFixture) { f.cookie = bearer.NewBearerCredential("not-original") },
		"missing cookie":             func(f *phoneSignupOriginalFixture) { f.cookie = bearer.BearerCredential{} },
		"different canonical number": func(f *phoneSignupOriginalFixture) { f.destination, _ = otp.NewDestinationInput("+358409876543") },
		"noncanonical destination":   func(f *phoneSignupOriginalFixture) { f.destination, _ = otp.NewDestinationInput("+358 40 1234567") },
		"changed tenant":             func(f *phoneSignupOriginalFixture) { f.binding.TenantID = "foreign" },
		"changed pre-auth ID":        func(f *phoneSignupOriginalFixture) { f.binding.AnonymousFlowID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"changed policy":             func(f *phoneSignupOriginalFixture) { f.binding.PolicyVersion++ },
		"existing subject":           func(f *phoneSignupOriginalFixture) { f.binding.UserID = "user"; f.binding.AnonymousFlowID = "" },
		"enrollment schema":          func(f *phoneSignupOriginalFixture) { f.binding.SchemaID = "identity.phone.send-verification.native-v1" },
		"before original issue beyond the maximum stamp lead": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			f.at = flow.Binding.IssuedAt.Add(-identity.MaximumStampLead - time.Second).UTC().Truncate(time.Microsecond)
		},
		"original expired": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			f.at = flow.Binding.ExpiresAt.UTC().Truncate(time.Microsecond).Add(time.Microsecond)
		},
		"wrong original action": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			flow.Binding.Intent.Action = "identity.phone.signin"
			f.original = phoneSignupOriginalWithCookie(t, flow, f.cookie)
		},
		"wrong original commitment": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			flow.Binding.Intent.IdentifierBinding[0]++
			f.original = phoneSignupOriginalWithCookie(t, flow, f.cookie)
		},
		"missing original commitment": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			flow.Binding.Intent.IdentifierBinding = [32]byte{}
			f.original = phoneSignupOriginalWithCookie(t, flow, f.cookie)
		},
		"unknown original cookie key": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			flow.Cookie.KeyVersion = 99
			f.original = phoneSignupOriginalWithCookie(t, flow, f.cookie)
		},
		"recovery original purpose": func(f *phoneSignupOriginalFixture) {
			flow, _ := f.original.Bindings()
			flow.Binding.Intent.Action = "identity.phone.password-reset-request"
			flow.Binding.Intent.Purpose = session.PreAuthPhonePasswordRecovery
			flow.Binding.Intent.Remember = session.RememberPolicy{}
			f.original = phoneSignupOriginalWithCookie(t, flow, f.cookie)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := fixture
			change(&changed)
			result, err := profile.prepareOriginal(context.Background(), changed.binding, changed.destination, changed.original, changed.cookie, changed.at)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || result.read != nil {
				t.Fatal("mismatched signup input returned preparation custody", err)
			}
		})
	}
}

func TestPhoneSignupSendOriginalFreezesPolicyAndKeyWithoutRenewal(t *testing.T) {
	fixture := phoneSignupSendOriginalFixture(t)
	profile, err := newPhoneSignupSendProfile(fixture.owner, fixture.policy, fixture.key)
	if err != nil {
		t.Fatal(err)
	}
	fixture.key[0]++
	*fixture.policy = phone.NumberPolicy{}
	fixture.owner.send = nil
	if _, err := profile.prepareOriginal(context.Background(), fixture.binding, fixture.destination, fixture.original, fixture.cookie, fixture.at); err != nil {
		t.Fatal("caller changed frozen startup policy/key", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := profile.prepareOriginal(ctx, fixture.binding, fixture.destination, fixture.original, fixture.cookie, fixture.at); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation returned usable preparation", err)
	}
}
