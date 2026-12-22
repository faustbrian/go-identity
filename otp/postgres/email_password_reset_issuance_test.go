package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestEmailOTPResetIssuerConstructsActualNativeSendOwner(t *testing.T) {
	r, _ := emailOTPResetIssuanceRecordFixture(t)
	store, _, _ := preparedSendFixture(t)
	config := EmailPasswordResetIssuerConfig{Store: ContributorConfig{Schema: store.schema, GlobalAuthorityID: store.global, UserPolicyNamespace: store.namespace, Codec: store.codec, LockoutKey: [32]byte{91}, PreAuth: sessionpg.Config{Schema: "preauth", MaximumDuration: time.Second}, PreAuthCookieKeys: map[uint32][]byte{3: []byte("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV")}}, Delivery: store.send.delivery, Policy: r.policy, TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en"}, Templates: preparedSendTemplates("{{.code}}")}
	issuer, err := NewEmailPasswordResetIssuer(config)
	if err != nil {
		t.Fatal("actual selected native send owner cannot compose", err)
	}
	first, err := issuer.Configuration()
	if err != nil || first == ([32]byte{}) {
		t.Fatal("native selected configuration omitted", err)
	}
	config.Store.LockoutKey = [32]byte{92}
	changed, err := NewEmailPasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := changed.Configuration()
	if first == second {
		t.Fatal("original abuse namespace key change did not change configuration custody")
	}
}

func emailOTPResetIssuanceRecordFixture(t *testing.T) (sendRequestRecord, identity.CommandBinding) {
	t.Helper()
	r, b := phoneResetIssuanceRecordFixture(t)
	original, _ := r.continuation.Bindings()
	phone, _ := original.Authorization.PreAuthTransaction()
	f, _ := phone.Bindings()
	f.Binding.Intent.Purpose = session.PreAuthEmailOTPPasswordRecovery
	f.Binding.Intent.Action = session.EmailOTPPasswordRecoveryAction
	f.Binding.Intent.CallbackURL = ""
	wire := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	token, _ := session.ParseToken(wire)
	key, _ := session.NewDigestKey(3, bytes.Repeat([]byte{0x56}, 32))
	digest, err := token.PreAuthDigest(key, f.Binding)
	if err != nil {
		t.Fatal(err)
	}
	f.Cookie = digest
	flow, err := session.NewPreAuthTransaction(f)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := otp.NewBoundPreAuthAuthorization(flow)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := otp.NewDestinationInput("recipient@example.test")
	scope := original.Scope
	scope.AuthorizationBinding = [32]byte{}
	scope.Channel, scope.Destination = otp.ChannelEmail, destination
	r.continuation, err = otp.NewContinuation(scope, authorization, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	op := identity.OTPPasswordResetRequestOperation()
	b.UserID, b.AnonymousFlowID = "", string(f.Binding.ID)
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.RecordID = ""
	r.authority = AttemptAuthority{Directory: r.authority.Directory}
	r.recipient.Query.UserID = ""
	r.recipient.Query.Kind, r.recipient.Identifier.Kind = identity.IdentifierEmail, identity.IdentifierEmail
	r.recipient.Query.CanonicalValue, r.recipient.Identifier.CanonicalValue = destination.Value(), destination.Value()
	return r, b
}

func emailOTPResetPreparedSendFixture(t *testing.T) PreparedEmailPasswordResetSend {
	t.Helper()
	r, binding := emailOTPResetIssuanceRecordFixture(t)
	browser, _ := r.continuation.Bindings()
	previous, _ := browser.Authorization.PreAuthTransaction()
	current, _ := previous.Bindings()
	at := time.Now().UTC().Truncate(time.Microsecond)
	current.Binding.IssuedAt, current.Binding.ExpiresAt = at.Add(-time.Second), at.Add(4*time.Minute)
	cookieWire := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	token, _ := session.ParseToken(cookieWire)
	key, _ := session.NewDigestKey(3, bytes.Repeat([]byte{0x56}, 32))
	current.Cookie, _ = token.PreAuthDigest(key, current.Binding)
	original, err := session.NewPreAuthTransaction(current)
	if err != nil {
		t.Fatal(err)
	}
	authorization, _ := otp.NewBoundPreAuthAuthorization(original)
	browser.Scope.AuthorizationBinding = [32]byte{}
	r.continuation, err = otp.NewContinuation(browser.Scope, authorization, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	r.issuedAt, r.expiresAt, r.recipient.ObservedAt = at, at.Add(time.Minute), at
	store, _, _ := preparedSendFixture(t)
	config := EmailPasswordResetIssuerConfig{Store: ContributorConfig{Schema: store.schema, GlobalAuthorityID: store.global, UserPolicyNamespace: store.namespace, Codec: store.codec, LockoutKey: [32]byte{91}, PreAuth: sessionpg.Config{Schema: "preauth", MaximumDuration: time.Second}, PreAuthCookieKeys: map[uint32][]byte{3: bytes.Repeat([]byte{0x56}, 32)}}, Delivery: store.send.delivery, Policy: r.policy, TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en"}, Templates: preparedSendTemplates("{{.code}}")}
	issuer, err := NewEmailPasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := r.continuation.Bindings()
	flow, _ := b.Authorization.PreAuthTransaction()
	input, err := issuer.CaptureInput(context.Background(), binding, flow, *r.recipient, r.authority.Directory, identity.CredentialID(b.Scope.TargetID), r.issuedAt, r.expiresAt)
	if err != nil {
		t.Fatal(err)
	}
	cookie := bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32)))
	root, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: identity.OTPPasswordResetRequestOperation()}, cookie)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := issuer.Prepare(context.Background(), root, input, 1)
	if err != nil {
		t.Fatal("actual original code generation failed", err)
	}
	defer clear(wire)
	prepared, err := issuer.Restore(context.Background(), root, input, 1, wire)
	if err != nil {
		t.Fatal("actual original code restoration failed", err)
	}
	return prepared
}

func TestEmailOTPResetIssuerGeneratesAndRestoresOriginalNativeCode(t *testing.T) {
	prepared := emailOTPResetPreparedSendFixture(t)
	plan, err := prepared.Plan()
	state := prepared.state()
	if err != nil || state == nil || len(plan.Intents) != 1 || plan.Intents[0].Purpose != "otp-password-reset" || plan.Intents[0].SubjectID != state.input.binding.AnonymousFlowID {
		t.Fatal("selected code delivery lost original scope", err)
	}
}

type emailOTPResetConfirmationFixture struct {
	prepared          PreparedEmailPasswordResetSend
	input             identity.Command
	authority         AttemptAuthority
	attemptKeyVersion uint32
}

func newEmailOTPResetConfirmationFixture(t *testing.T) emailOTPResetConfirmationFixture {
	t.Helper()
	prepared := emailOTPResetPreparedSendFixture(t)
	source := prepared.state()
	if source == nil {
		t.Fatal("prepared send has no state")
	}
	issued, err := source.custody.challenge.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := issued.Continuation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	profile, _, err := issued.Policy.Bindings()
	if err != nil || profile.Purpose != otp.PurposePasswordReset || profile.Replacement != otp.ReplacePrevious || issued.State != otp.ChallengeIssued {
		t.Fatal("prepared fixture must retain the selected initial issued profile", err)
	}
	sourceID, canonical := ownershipID(string(source.input.binding.CommandID))
	if !canonical || sourceID[0] == 0 {
		t.Fatal("fixture source must be canonical and disjoint from low-range decoy IDs")
	}
	root, rootOK := source.root.Feature()
	generated, generatedOK := source.generated.Feature()
	if !rootOK || !generatedOK || root.Binding != source.input.binding || generated.Binding != source.input.binding || root.Operation != identity.OTPPasswordResetRequestOperation() || issued.Version != 1 || continuation.Scope.ChallengeID != string(root.Binding.CommandID) || continuation.Scope.TenantID != string(root.Binding.TenantID) || continuation.Scope.SubjectID != string(source.custody.recipient.User.ID) {
		t.Fatal("prepared fixture source identities differ")
	}
	_, _, phone, authority, _ := phoneRecoveryCommandFixture(t)
	password, proof, code, _, _ := phone.PhonePasswordResetInputCustody()
	cookie, present := source.root.PreAuthCookie()
	if !present {
		t.Fatal("prepared fixture lost original browser")
	}
	binding := source.input.binding
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.AnonymousFlowID, binding.UserID, binding.RecordID = "", source.custody.recipient.User.ID, continuation.Scope.TargetID
	operation := identity.OTPPasswordResetOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = operation.OperationID, operation.SchemaID, operation.SchemaVersion
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation}, password, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if authority.validate(binding) != nil || authority.Directory != source.input.record.authority.Directory || authority.UserAuthorityVersion != source.custody.recipient.UserAuthorityVersion || authority.IdentifierAuthorityVersion != source.custody.recipient.IdentifierAuthorityVersion || authority.CredentialAuthorityVersion != source.custody.recipient.CredentialAuthorityVersion || string(authority.Credential.ID) != continuation.Scope.TargetID {
		t.Fatal("confirmation fixture primary authorities differ")
	}
	codec := source.phase.store.codec
	var attemptKeyVersion uint32
	for version := range codec.issuers {
		if attemptKeyVersion != 0 {
			t.Fatal("fixture must explicitly select one attempt issuer")
		}
		attemptKeyVersion = version
	}
	issuer, exists := codec.issuers[attemptKeyVersion]
	if !exists {
		t.Fatal("fixture attempt issuer is absent")
	}
	attempt, err := issuer.PrepareForCommand(context.Background(), binding, operation, issued.Continuation, otp.AttemptModeConsume, issued.Version, code)
	if err != nil {
		t.Fatal("fixture compound attempt cannot be prepared", err)
	}
	mapped, plan, err := codec.MapEmailPasswordResetWithAuthority(context.Background(), attempt, issued.Digest.KeyVersion, input, authority)
	if err != nil || plan.ExpectedVersion != issued.Version || plan.DigestKeyVersion != issued.Digest.KeyVersion {
		t.Fatal("fixture compound attempt cannot be mapped", err)
	}
	if _, err := codec.authenticatePreAuth(context.Background(), source.phase.store.preauth, mapped, plan); err != nil {
		t.Fatal("fixture browser differs from retained original", err)
	}
	return emailOTPResetConfirmationFixture{prepared: prepared, input: input, authority: authority, attemptKeyVersion: attemptKeyVersion}
}

func TestEmailOTPResetConfirmationFixtureAuthoritiesMatchPreparedCustody(t *testing.T) {
	_ = newEmailOTPResetConfirmationFixture(t)
}

func TestEmailOTPResetIssuanceKeepsAnonymousBrowserAndExactVerifiedSubject(t *testing.T) {
	r, binding := emailOTPResetIssuanceRecordFixture(t)
	wire, err := encodeSendRequestRecord(r, binding)
	if err != nil {
		t.Fatal("selected original email-code send cannot be retained", err)
	}
	restored, err := decodeSendRequestRecord(wire, binding)
	if err != nil || restored.recipient == nil || restored.recipient.User.ID != r.recipient.User.ID || restored.authority != r.authority {
		t.Fatal("original subject or directory custody changed", err)
	}
	again, err := encodeSendRequestRecord(restored, binding)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatal("selected original send is not canonical", err)
	}
	for name, mutate := range map[string]func(*sendRequestRecord, *identity.CommandBinding){
		"foreign recipient": func(r *sendRequestRecord, _ *identity.CommandBinding) { r.recipient.User.ID = "foreign" },
		"missing recipient": func(r *sendRequestRecord, _ *identity.CommandBinding) { r.recipient = nil },
		"unknown schema":    func(_ *sendRequestRecord, b *identity.CommandBinding) { b.SchemaID = "identity-otp-send" },
		"wrong request":     func(_ *sendRequestRecord, b *identity.CommandBinding) { b.RecordID = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign, b := emailOTPResetIssuanceRecordFixture(t)
			mutate(&foreign, &b)
			if _, err := encodeSendRequestRecord(foreign, b); err == nil {
				t.Fatal("foreign selected code send admitted")
			}
		})
	}
}

func TestEmailOTPResetIssuerCapturesOnlyExactOriginalBrowserAndVerifiedSubject(t *testing.T) {
	r, binding := emailOTPResetIssuanceRecordFixture(t)
	store, _, _ := preparedSendFixture(t)
	copy := *store
	send := *store.send
	send.policy = r.policy
	copy.send = &send
	issuer := &EmailPasswordResetIssuer{read: func() *emailPasswordResetIssuer {
		return &emailPasswordResetIssuer{store: &copy, configuration: [32]byte{71}}
	}}
	b, _ := r.continuation.Bindings()
	flow, _ := b.Authorization.PreAuthTransaction()
	input, err := issuer.CaptureInput(context.Background(), binding, flow, *r.recipient, r.authority.Directory, identity.CredentialID(b.Scope.TargetID), r.issuedAt, r.expiresAt)
	if err != nil {
		t.Fatal("exact original email reset send rejected", err)
	}
	at, until, authBinding, err := input.Timeline()
	if err != nil || at != r.issuedAt || until != r.expiresAt || authBinding == ([32]byte{}) {
		t.Fatal("original browser or deadline omitted", err)
	}
	foreign := *r.recipient
	foreign.Identifier.Verified = false
	if _, err := issuer.CaptureInput(context.Background(), binding, flow, foreign, r.authority.Directory, identity.CredentialID(b.Scope.TargetID), r.issuedAt, r.expiresAt); err == nil {
		t.Fatal("unverified selected mailbox admitted")
	}
	wire, err := issuer.CheckpointInput(context.Background(), input, 1)
	if err != nil {
		t.Fatal("original code-free input cannot enter encrypted native checkpoint", err)
	}
	defer clear(wire)
	restored, err := issuer.RestoreInput(context.Background(), binding, 1, wire)
	if err != nil {
		t.Fatal(err)
	}
	gotAt, gotUntil, gotBinding, err := restored.Timeline()
	if err != nil || gotAt != at || gotUntil != until || gotBinding != authBinding {
		t.Fatal("encrypted original input changed browser or deadline", err)
	}
	if _, err := issuer.RestoreInput(context.Background(), binding, 2, wire); err == nil {
		t.Fatal("source generation was renewed")
	}
}
