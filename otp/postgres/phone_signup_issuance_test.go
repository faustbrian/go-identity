package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Supplier custody only: no availability admission, preparation acknowledgement,
// persistent challenge, account, verification or session is established here.
func phoneSignupIssuanceFixture(t *testing.T) (*Contributor, otp.Challenge, identity.FeatureCommandSpec, bearer.BearerCredential, AttemptAuthority) {
	t.Helper()
	owner, command, _ := nativeContributorFixture(t)
	spec, _ := command.Feature()
	retained, err := owner.codec.restoreRecord(spec)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := retained.Attempt.Continuation.Bindings()
	original, _ := old.Authorization.PreAuthTransaction()
	preauth, _ := original.Bindings()
	preauth.Binding.Intent.Action = "identity.phone.verify"
	preauth.Binding.Intent.IdentifierBinding = [32]byte{19}
	cookie, _ := command.PreAuthCookie()
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(3, bytes.Repeat([]byte{0x56}, 32))
	if err != nil {
		t.Fatal(err)
	}
	preauth.Cookie, err = token.PreAuthDigest(key, preauth.Binding)
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewPreAuthTransaction(preauth)
	if err != nil {
		t.Fatal(err)
	}
	spec.Operation = identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.send-verification", SchemaID: "identity.phone.send-verification.signup.native-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectAnonymousFlow, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = spec.Operation.OperationID, spec.Operation.SchemaID, spec.Operation.SchemaVersion
	spec.Binding.RecordID = string(spec.Binding.CommandID)
	spec.Fields = nil
	destination, err := otp.NewDestinationInput("+358401234567")
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := otp.NewPhoneSignupContinuation(otp.DigestScopeSpec{TenantID: string(spec.Binding.TenantID), Purpose: otp.PurposePhoneVerification, Channel: otp.ChannelSMS, Destination: destination, ChallengeID: string(spec.Binding.CommandID), TargetID: "identity.phone.verify", PolicyVersion: spec.Binding.PolicyVersion, Generation: 1}, original, preauth.Binding.Intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePhoneVerification, Alphabet: "0123456789", Length: 6, TTL: time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 5, Attempts: 5, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.NewOneTimeCode("123456")
	scope, _ := continuation.DigestScope()
	digest, err := owner.codec.verifier.Digest(scope, code)
	if err != nil {
		t.Fatal(err)
	}
	at := preauth.Binding.IssuedAt.UTC().Truncate(time.Microsecond).Add(time.Microsecond)
	challenge, err := otp.NewChallenge(otp.ChallengeSpec{Continuation: continuation, Policy: policy, Digest: digest.Storage(), IssuedAt: at, ExpiresAt: at.Add(time.Minute), State: otp.ChallengeIssued, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := owner.codec.restoreAuthority(func() identity.FeatureCommandSpec { s, _ := command.Feature(); return s }())
	if err != nil {
		t.Fatal(err)
	}
	return owner, challenge, spec, cookie, authority
}

func TestPhoneSignupIssuanceCustodyRoundTrip(t *testing.T) {
	owner, challenge, spec, cookie, authority := phoneSignupIssuanceFixture(t)
	command, err := owner.codec.MapIssuancePreAuth(context.Background(), challenge, spec, cookie, authority)
	if err != nil {
		t.Fatal("legitimate original public phone signup cannot map issuance custody", err)
	}
	if _, ok := command.OneTimeCode(); ok {
		t.Fatal("issuance fabricated a code submission")
	}
	if _, ok := command.SessionToken(); ok {
		t.Fatal("signup borrowed authenticated-session custody")
	}
	frozen, _ := command.Feature()
	restarted, err := NewAttemptCodec(codecConfig())
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := restarted.restoreIssuance(frozen)
	if err != nil || decoded.recipient != nil || decoded.authority != authority {
		t.Fatal("restart lost directory-only signup custody", err)
	}
	want, _ := challenge.Bindings()
	got, _ := decoded.challenge.Bindings()
	wantScope, _ := want.Continuation.Bindings()
	gotScope, _ := got.Continuation.Bindings()
	wantOriginal, _ := wantScope.Authorization.PreAuthTransaction()
	gotOriginal, _ := gotScope.Authorization.PreAuthTransaction()
	wantPreauth, _ := wantOriginal.Bindings()
	gotPreauth, _ := gotOriginal.Bindings()
	if gotScope.Scope != wantScope.Scope || gotScope.RememberPolicy != wantScope.RememberPolicy || gotPreauth != wantPreauth || got.Policy != want.Policy || got.Digest != want.Digest || !got.IssuedAt.Equal(want.IssuedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatal("restart changed v11 scope, remember, original flow, digest or deadline")
	}
	if _, _, err := owner.authenticateIssuance(context.Background(), command); err != nil {
		t.Fatal("original browser possession lost", err)
	}
	if _, err := restarted.restoreRecord(frozen); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("code-free signup issuance became a submitted attempt", err)
	}
	request := sendRequestRecord{continuation: want.Continuation, policy: want.Policy, authority: authority, issuedAt: want.IssuedAt, expiresAt: want.ExpiresAt}
	wire, err := encodeSendRequestRecord(request, spec.Binding)
	if err != nil {
		t.Fatal("signup original code-free input cannot retain", err)
	}
	defer clear(wire)
	restored, err := decodeSendRequestRecord(wire, spec.Binding)
	if err != nil {
		t.Fatal("signup original input cannot restore", err)
	}
	input, _ := restored.continuation.Bindings()
	if input.Scope != wantScope.Scope || input.RememberPolicy != wantScope.RememberPolicy || restored.recipient != nil || restored.authority != authority {
		t.Fatal("original input lost v11 or acquired a recipient")
	}
	for n := range len(wire) {
		if _, err := decodeSendRequestRecord(wire[:n], spec.Binding); err == nil {
			t.Fatal("truncated signup request restored")
		}
	}
	if _, err := decodeSendRequestRecord(append(bytes.Clone(wire), 0), spec.Binding); err == nil {
		t.Fatal("trailing signup request restored")
	}
	ordinary := spec.Binding
	ordinary.OperationID, ordinary.SchemaID = "identity.otp.send", "identity-otp-send-preauth"
	if _, err := decodeSendRequestRecord(wire, ordinary); err == nil {
		t.Fatal("signup request restored under ordinary OTP context")
	}
	issued := encodeIssuanceRecord(challenge)
	if !bytes.HasPrefix(issued, []byte("identity-otp-phone-signup-issuance-v1\x00")) {
		t.Fatal("signup issuance reused a historical wire prefix")
	}
	for n := range len(issued) {
		if _, err := decodeIssuanceRecord(issued[:n]); err == nil {
			t.Fatal("truncated signup issuance restored")
		}
	}
	if _, err := decodeIssuanceRecord(append(bytes.Clone(issued), 0)); err == nil {
		t.Fatal("trailing signup issuance restored")
	}
	oldPrefix := bytes.Replace(issued, []byte("identity-otp-phone-signup-issuance-v1\x00"), []byte(issuanceRecordPrefix), 1)
	if _, err := decodeIssuanceRecord(oldPrefix); err == nil {
		t.Fatal("signup v11 payload restored under ordinary issuance prefix")
	}
}

func TestPhoneSignupPreparedOutputRestoresOriginalSMS(t *testing.T) {
	owner, challenge, spec, cookie, authority := phoneSignupIssuanceFixture(t)
	draft, _ := challenge.Bindings()
	templates := preparedSendTemplates("{{.code}}")
	templates[0].Channel, templates[0].Subject = delivery.ChannelSMS, ""
	deliveryOwner := issuanceDeliveryOwner(t)
	owner, err := newPreparedSendContributor(owner, deliveryOwner, preparedSendConfig{preparation: otp.SendPreparationConfig{Policy: draft.Policy, TemplateID: "otp-code", TemplateVersion: 1, LocaleChain: []string{"en"}}, provider: 1, contributors: []kernel.ContributorDescriptor{{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1}, deliveryOwner.Descriptor()}, templates: templates})
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.NewFeaturePreAuthCommand(spec, cookie)
	if err != nil {
		t.Fatal(err)
	}
	input := sendRequestRecord{continuation: draft.Continuation, policy: draft.Policy, authority: authority, issuedAt: draft.IssuedAt, expiresAt: draft.ExpiresAt}
	aad, err := sendOutputAAD(spec, 1)
	if err != nil {
		t.Fatal("signup output has no closed native profile", err)
	}
	wire, err := owner.generatePreparedSend(context.Background(), root, input, 1, aad)
	if err != nil || len(wire) == 0 || bytes.Contains(wire, []byte(cookie.Token())) {
		t.Fatal("real OTP preparation could not retain encrypted signup SMS", err)
	}
	defer clear(wire)
	first, generated, err := restoreSendOutputContext(context.Background(), owner, deliveryOwner, spec.Binding, 1, cookie, wire, aad)
	if err != nil {
		t.Fatal("original signup SMS cannot restore", err)
	}
	second, again, err := restoreSendOutputContext(context.Background(), owner, deliveryOwner, spec.Binding, 1, cookie, wire, aad)
	if err != nil {
		t.Fatal(err)
	}
	firstPlan, _ := first.prepared.Plan()
	secondPlan, _ := second.prepared.Plan()
	firstCommand, _ := generated.Feature()
	secondCommand, _ := again.Feature()
	if !reflect.DeepEqual(firstPlan, secondPlan) || !reflect.DeepEqual(firstCommand, secondCommand) || len(firstPlan.Intents) != 1 || firstPlan.Intents[0].Purpose != "otp-phone-verification" || firstPlan.Intents[0].SubjectID != spec.Binding.AnonymousFlowID || !firstPlan.Intents[0].ExpiresAt.Equal(draft.ExpiresAt) {
		t.Fatal("exact restore remapped challenge, encrypted SMS, subject or deadline")
	}
	for name, changed := range map[string]bearer.BearerCredential{"missing": {}, "foreign": bearer.NewBearerCredential("not-original")} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := restoreSendOutputContext(context.Background(), owner, deliveryOwner, spec.Binding, 1, changed, wire, aad); err == nil {
				t.Fatal("signup output lost original preauth possession")
			}
		})
	}
	other, err := sendOutputAAD(spec, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := restoreSendOutputContext(context.Background(), owner, deliveryOwner, spec.Binding, 2, cookie, wire, other); err == nil {
		t.Fatal("signup output accepted another acknowledged generation")
	}
	if _, err := first.ApplyFeature(context.Background(), kernel.Work{}, generated); err == nil {
		t.Fatal("supplier custody fabricated protected Work")
	}
}

func TestPhoneSignupIssuanceRejectsOrdinaryAndEnrolledProfiles(t *testing.T) {
	owner, challenge, spec, cookie, authority := phoneSignupIssuanceFixture(t)
	for name, change := range map[string]func(*identity.FeatureCommandSpec){
		"enrollment schema": func(s *identity.FeatureCommandSpec) {
			s.Binding.SchemaID = "identity.phone.send-verification.native-v1"
			s.Operation.SchemaID = s.Binding.SchemaID
		},
		"change schema": func(s *identity.FeatureCommandSpec) {
			s.Binding.SchemaID = "identity.phone.send-verification.change.native-v1"
			s.Operation.SchemaID = s.Binding.SchemaID
		},
		"ordinary OTP": func(s *identity.FeatureCommandSpec) {
			s.Operation = issuanceOperation(identity.FeatureSubjectAnonymousFlow)
			s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
		},
		"current user":          func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "user"; s.Binding.AnonymousFlowID = "" },
		"changed record":        func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other" },
		"changed original flow": func(s *identity.FeatureCommandSpec) { s.Binding.AnonymousFlowID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"changed tenant":        func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := spec
			change(&changed)
			if _, err := owner.codec.MapIssuancePreAuth(context.Background(), challenge, changed, cookie, authority); !errors.Is(err, ErrInvalidCommand) {
				t.Fatal("signup custody crossed closed operation/context", err)
			}
		})
	}
	_, ordinary, _, _, _ := issuanceCustodyFixture(t, false)
	if _, err := owner.codec.MapIssuancePreAuth(context.Background(), ordinary, spec, cookie, authority); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("ordinary signin challenge became signup custody", err)
	}
	ordinaryWire := encodeIssuanceRecord(ordinary)
	ordinaryAsSignup := bytes.Replace(ordinaryWire, []byte(issuanceRecordPrefix), []byte("identity-otp-phone-signup-issuance-v1\x00"), 1)
	if _, err := decodeIssuanceRecord(ordinaryAsSignup); err == nil {
		t.Fatal("ordinary issuance payload restored under signup prefix")
	}
	draft, _ := challenge.Bindings()
	bound, _ := draft.Continuation.Bindings()
	bound.Scope.AuthorizationBinding = [32]byte{}
	draft.Continuation, _ = otp.NewContinuation(bound.Scope, bound.Authorization, session.RememberPolicy{})
	legacyScope, _ := draft.Continuation.DigestScope()
	legacyCode, _ := auth.NewOneTimeCode("123456")
	legacyDigest, err := owner.codec.verifier.Digest(legacyScope, legacyCode)
	if err != nil {
		t.Fatal(err)
	}
	draft.Digest = legacyDigest.Storage()
	legacy, err := otp.NewChallenge(draft)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.codec.MapIssuancePreAuth(context.Background(), legacy, spec, cookie, authority); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("ordinary sessionless phone continuation acquired v11 signup", err)
	}
	_, enrollment, _, _, _ := phoneEnrollmentIssuanceFixture(t)
	if _, err := owner.codec.MapIssuancePreAuth(context.Background(), enrollment, spec, cookie, authority); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("enrolled-user challenge became public signup custody", err)
	}
}
