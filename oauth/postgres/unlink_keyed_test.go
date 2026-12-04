package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func keyedUnlinkFixture(t *testing.T) (*UnlinkService, KeyedUnlinkRequest, kernel.RequestKeyPreparationBinding) {
	t.Helper()
	start, clock, _ := rpOutputFixture(t)
	c := start.service.config()
	c.PolicyID, c.IntentKey = "policy", [32]byte{33}
	start.service.config = func() LinkServiceConfig { return c }
	start.service.profile = sha256.Sum256([]byte("native-unlink-profile"))
	start.service.requestKey.Namespace = "test.rp"
	s := &UnlinkService{link: start.service, config: identity.AccountUnlinkConfig{Query: identity.UserQueryConfig{PolicyID: "policy", PolicyVersion: 1}}}
	csrf, err := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{41}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	r := KeyedUnlinkRequest{TenantID: "tenant", UserID: "user", AccountID: "social-account", ExpectedVersion: 2,
		Session: bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{40}, 32))), CSRF: csrf,
		Network: "192.0.2.1", ActorScope: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
			Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}, Action: accountUnlinkOperation,
			Resource: authorization.Resource{Type: "identity.user", ID: "user"}, Environment: authorization.Environment{Time: *clock}}},
		Primary: auth.ReauthenticationProof{Proof: auth.Proof{ID: "committed-password-proof", Tenant: "tenant", Subject: "user", Method: "password",
			Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.verify", Audience: "unlink-management", IssuedAt: *clock, ExpiresAt: clock.Add(time.Minute)},
			SessionID: "original-session", SessionVersion: 3, Action: accountUnlinkOperation}}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	k := kernel.RequestKeyPreparationBinding{Namespace: "test.rp", Scope: kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: accountUnlinkOperation},
		Feature:       kernel.FeatureRegistration{Contributor: (&rpUnlinkPhase{}).Descriptor(), Operation: identity.FeatureOperation{Owner: "identity", OperationID: accountUnlinkOperation, SchemaID: "identity-account-unlink-key", SchemaVersion: 1}},
		PolicyVersion: 1, IntentDigest: sha256.Sum256([]byte("original unlink intent")), Admission: kernel.RequestKeyAdmission{CommandID: id, FingerprintKeyVersion: 1}}
	return s, r, k
}

func TestKeyedUnlinkIntentRetainsOriginalOperationAcrossCurrentBrowsers(t *testing.T) {
	s, request, _ := keyedUnlinkFixture(t)
	original, err := s.keyedUnlinkIntent(request, false)
	if err != nil {
		t.Fatal(err)
	}
	successor := request
	successor.Session = bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{44}, 32)))
	successor.CSRF, err = session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{45}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	successor.Network = "192.0.2.2"
	successor.ActorScope.Request.Environment.Time = request.ActorScope.Request.Environment.Time.Add(time.Minute)
	retry, err := s.keyedUnlinkIntent(successor, false)
	want, _ := original.Fields()
	got, _ := retry.Fields()
	if err != nil || !sameRPFields(want, got) {
		t.Fatal("current browser or admission time changed the original operation", err)
	}
	otherAccount := request
	otherAccount.AccountID = "other-account"
	nextAccountVersion := request
	nextAccountVersion.ExpectedVersion++
	nextPasswordVerification := request
	nextPasswordVerification.Primary.Proof.ID = "next-password-proof"
	for name, changed := range map[string]KeyedUnlinkRequest{
		"other account":             otherAccount,
		"next account version":      nextAccountVersion,
		"new password verification": nextPasswordVerification,
	} {
		t.Run(name, func(t *testing.T) {
			intent, err := s.keyedUnlinkIntent(changed, false)
			fields, _ := intent.Fields()
			if err != nil || sameRPFields(want, fields) {
				t.Fatal("distinct operation did not have its own canonical intent", err)
			}
		})
	}
	s.revocation = &unlinkProviderRevocation{profile: [32]byte{1}}
	remote, err := s.keyedUnlinkIntent(request, true)
	fields, _ := remote.Fields()
	if err != nil || sameRPFields(want, fields) {
		t.Fatal("explicit remote revocation matched the local-only keyed intent", err)
	}
	s.revocation = &unlinkProviderRevocation{profile: [32]byte{2}}
	changed, err := s.keyedUnlinkIntent(request, true)
	newFields, _ := changed.Fields()
	if err != nil || sameRPFields(fields, newFields) {
		t.Fatal("a replacement profile matched the original deferred intent", err)
	}
}

func TestKeyedUnlinkCustodyPreservesOriginalFencesAndDeadline(t *testing.T) {
	s, request, key := keyedUnlinkFixture(t)
	intent, err := s.keyedUnlinkIntent(request, false)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := intent.Fields()
	input := keyedUnlinkInput{Schema: 1, Binding: rpStoredBinding(s.binding(key.Admission.CommandID, request.TenantID, request.UserID, request.AccountID, request.ActorScope, "")),
		Change: identity.AccountUnlinkChange{TenantID: request.TenantID, UserID: request.UserID, AccountID: request.AccountID, ExpectedUserVersion: 7,
			ExpectedAccountVersion: request.ExpectedVersion, ExpectedSocialLinkVersion: 9, ExpectedCredentialVersion: 4},
		FactorVersion: 5, CounterKeys: []uint32{3, 2}, CSRFCommitment: [32]byte{11}, Network: request.Network,
		Deadline: request.Primary.Proof.IssuedAt.Add(15 * time.Second), Intent: fields}
	phase := &keyedUnlinkPhase{service: s, request: request}
	aad, err := phase.aad(key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	wire, err := s.link.sealRP(t.Context(), aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	phase.request.Network = "192.0.2.2"
	restored, err := phase.open(t.Context(), key, wire)
	if err != nil || !reflect.DeepEqual(restored, input) {
		t.Fatal("current request replaced original versions, attribution, or expiry", err)
	}
	if bytes.Contains(plain, []byte(request.Session.Token())) || bytes.Contains(plain, []byte("committed-password-proof")) {
		t.Fatal("retained metadata included browser credentials or password proof")
	}
}

func TestKeyedUnlinkRequestRedactsNativeCustody(t *testing.T) {
	_, request, _ := keyedUnlinkFixture(t)
	if got := fmt.Sprintf("%+v", request); got != "postgres.KeyedUnlinkRequest(redacted)" {
		t.Fatal("native request exposed its custody")
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("native request was serialized")
	}
}
