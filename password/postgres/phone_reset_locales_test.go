package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/risk"
)

// Structural original input is sufficient for intent tests, not admission or
// issuance. The integration case supplies those actual native owners.
func phoneResetLocaleIntentRequest(t *testing.T) phone.PasswordResetRequestRequestSpec {
	t.Helper()
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	number, err := policy.Canonicalize(context.Background(), "+12025550123")
	if err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewPreAuthSendFlow("AAAAAAAAAAAAAAAAAAAAAQ", auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	part := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	evidence, err := risk.ParseRiskEvidenceRef("re1.1." + part + "." + part)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("synthetic-phone-reset-locales"))
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "reset-locales"}, Action: "identity.phone.password-reset-request", Resource: authorization.Resource{Type: "identity.user"}}}
	return phone.PasswordResetRequestRequestSpec{TenantID: "tenant", CommandID: "AgICAgICAgICAgICAgICAg", RiskIssuanceCommandID: "BAQEBAQEBAQEBAQEBAQEBA", Number: number, Flow: flow, RiskEvidence: evidence, IdempotencyKey: key, Caller: caller, Origin: "https://identity.test", Network: "192.0.2.1", Device: "reset-locales"}
}

func TestPhoneResetDeliveryLocalesPreserveLegacyIntentAndBindEffectiveChain(t *testing.T) {
	r := phoneResetLocaleIntentRequest(t)
	s := &phoneResetRequestService{profile: [32]byte{1}, c: PhonePasswordResetRequestConfig{IntentKey: [32]byte{2}, Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}}
	intent, err := s.requestIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	number, _ := r.Number.Record()
	kind, id, cookie, _ := r.Flow.Bindings()
	legacy, err := json.Marshal(struct {
		Profile                                           [32]byte
		Tenant                                            identity.TenantID
		Command, Issuance                                 identity.CommandID
		Number                                            phone.NumberRecord
		FlowKind                                          uint8
		FlowID, Cookie, Evidence, Origin, Network, Device string
		Actor                                             identity.ActorID
		ActorKind                                         authorization.SubjectKind
		Policy                                            authorization.Revision
	}{s.profile, r.TenantID, r.CommandID, r.RiskIssuanceCommandID, number, uint8(kind), id, cookie.Token(), r.RiskEvidence.Reveal(), r.Origin, r.Network, r.Device, identity.ActorID(r.Caller.Request.Subject.ID), r.Caller.Request.Subject.Kind, r.Caller.PolicyRevision})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, s.c.IntentKey[:])
	_, _ = mac.Write([]byte("identity-phone-password-reset-request-v1\x00"))
	_, _ = mac.Write(legacy)
	want := []identity.FeatureField{{Name: "intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: mac.Sum(nil)}}, {Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(s.profile[:])}}}
	got, _ := intent.Fields()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("disabled policy changed historical HMAC framing")
	}
	r.DeliveryLocales = []string{"fi"}
	if _, err := s.requestIntent(r); err == nil {
		t.Fatal("disabled policy accepted request-selected language")
	}
	s.c.Delivery.RequestLocales = true
	r.DeliveryLocales = nil
	defaults, err := s.requestIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	defaultFields, _ := defaults.Fields()
	r.DeliveryLocales = []string{"en", "fi"}
	explicit, err := s.requestIntent(r)
	explicitFields, _ := explicit.Fields()
	if err != nil || !reflect.DeepEqual(defaultFields, explicitFields) || reflect.DeepEqual(defaultFields, want) {
		t.Fatal("omitted and explicit effective defaults differ or reuse legacy intent", err)
	}
	previous := defaultFields
	for _, locales := range [][]string{{"fi", "en"}, {"fi"}, {"en"}} {
		r.DeliveryLocales = locales
		selected, err := s.requestIntent(r)
		fields, _ := selected.Fields()
		if err != nil || reflect.DeepEqual(fields, defaultFields) || reflect.DeepEqual(fields, previous) {
			t.Fatal("different effective language chain reused request intent", err)
		}
		previous = fields
	}
	for _, locales := range [][]string{{"de"}, {"FI"}, {"fi", "fi"}, {"en_US"}} {
		r.DeliveryLocales = locales
		if _, err := s.requestIntent(r); err == nil {
			t.Fatal("invalid effective chain reached request-key custody")
		}
	}
}
